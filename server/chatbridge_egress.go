package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// Egress approvals of the chat bridges. Two things open sandbox egress from a
// chat: "Allow + Egress" on a target-gate request (chatbridge_approvals.go),
// and the prompts of this file, one per destination the sandbox proxy refused.
//
// The source of the prompts is the task's egress audit log, the same records
// the planner's egress_denials block is built from. That log is writable by the
// worker's container user, so a record is only a claim: every field is checked
// before it is shown, and a grant is never wider than the one destination the
// message named (an exact host or a single address, on the refused port). What
// a chat may open at all is narrower than in the web UI: never a private or
// local address, and nothing a block rule covers. The checks run when a prompt
// is sent and again when its button is pressed.
//
// Committing the task_scope row is what opens the egress: the sandbox re-reads
// the approved scope on every exec, so nothing has to be restarted.

const (
	// chatBridgeEgressScanEvery is how often the audit logs are read.
	chatBridgeEgressScanEvery = 15 * time.Second
	// chatBridgeEgressFresh is how old a denial may be and still be asked about.
	chatBridgeEgressFresh = 30 * time.Minute
	// chatBridgeEgressClockSkew is how far in the future a record may be dated.
	chatBridgeEgressClockSkew = 5 * time.Minute
	// chatBridgeEgressCooldown is how long a chat is not asked again after a
	// prompt expired or could not be sent.
	chatBridgeEgressCooldown = 6 * time.Hour
	// chatBridgeEgressOpenPerTask caps the open prompts of one task in one chat.
	chatBridgeEgressOpenPerTask = 5
	// chatBridgeEgressSweep caps the open prompts compared with the task scope.
	chatBridgeEgressSweep = 500
	// callback data: "eg:<nonce>:<a|x>"
	egressPromptDataPrefix = "eg"

	egressPromptAllow   byte = 'a'
	egressPromptDismiss byte = 'x'
)

// --- what a chat may open ---

// chatEgressEntryCheck refuses a scope entry that a press in a chat must never
// grant: a private, local or metadata address, more than a single address, a
// name that is not a plain host name, and anything a block rule covers.
func chatEgressEntryCheck(rules []db.AssetInterceptRule, kind, value string) error {
	var domains, ips []string
	switch kind {
	case "ip", "cidr":
		addr, err := netip.ParseAddr(value)
		if err != nil {
			pfx, perr := netip.ParsePrefix(value)
			if perr != nil {
				return fmt.Errorf("%q is not an address", value)
			}
			if !pfx.IsSingleIP() || sandbox.IsNeverAllowedPrefix(pfx) {
				return fmt.Errorf("%s is not a single public address", value)
			}
			addr = pfx.Addr()
		}
		if sandbox.IsNeverAllowedIP(addr) || intercept.IsNonPublicAddr(addr) {
			return fmt.Errorf("%s is not a public address", value)
		}
		ips = []string{addr.Unmap().String()}
	case "exact_host":
		host, ok := agent.EgressDenialHost(value)
		if !ok || host != value || !chatEgressHostName(host) {
			return fmt.Errorf("%q is not a plain host name", value)
		}
		domains = []string{host}
	default:
		return fmt.Errorf("a chat cannot grant %s scope", kind)
	}
	if rule, _, hit := db.MatchAssetInterceptRules(rules, domains, ips, nil); hit {
		return fmt.Errorf("%s matches block rule %d", value, rule.ID)
	}
	return nil
}

// chatEgressHostName reports whether host names a machine that DNS can place on
// a public address. It refuses IP literals, a last label that is a number (some
// resolvers read "127.1" or "0x7f000001" as an address), and the names of the
// local host and of the cloud metadata service.
func chatEgressHostName(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	if _, err := strconv.ParseUint(last, 0, 64); err == nil || strings.Trim(last, "0123456789") == "" {
		return false
	}
	return last != "localhost" && host != "metadata.google.internal"
}

// egressScopePreview is the scope "Allow + Egress" would write for a pending
// target: what egressScopeFromTarget returns for the target the decision hands
// to the grant (forGrant in db/target_pins.go), whose addresses are the ones
// the request displays.
func egressScopePreview(t db.InterceptTarget) []egressScopeEntry {
	t.Outcome, t.PinnedIPs = "pinned", append([]string(nil), t.ResolvedIPs...)
	return egressScopeFromTarget(t)
}

// egressOfferLine is the line of an approval message that names what
// "Allow + Egress" opens. chatEgressTargetGuard looks for it at press time.
func egressOfferLine(values []string) string {
	return "Allow + Egress also opens this task's sandbox egress to: " + strings.Join(values, ", ")
}

// chatEgressTargetOffer returns what "Allow + Egress" would open for a pushed
// request, or nil when that button is withheld. Allow and Block do not depend
// on it.
func (s *Server) chatEgressTargetOffer(ctx context.Context, p db.ChatBridgePush) []string {
	if s.sandboxMode != sandbox.ModeRequired || p.TargetKey == "" || p.Audit == nil || len(p.Audit.Targets) != 1 {
		return nil
	}
	t := p.Audit.Targets[0]
	if len(t.PinnedIPs) > 0 {
		return nil // the host moved away from its pinned addresses
	}
	taskID, err := strconv.ParseInt(p.TaskID, 10, 64)
	if err != nil {
		return nil
	}
	rules, err := s.m.Assets().ActiveBlockRulesContext(ctx, taskID)
	if err != nil {
		log.Printf("[chatbridge] read block rules of task %s: %v", p.TaskID, err)
		return nil
	}
	values, err := chatEgressTargetValues(rules, t, egressScopePreview(t))
	if err != nil {
		return nil
	}
	return values
}

// chatEgressTargetValues checks every scope entry of a target and returns their
// values. One refused entry refuses the target.
func chatEgressTargetValues(rules []db.AssetInterceptRule, t db.InterceptTarget, entries []egressScopeEntry) ([]string, error) {
	if t.ExemptVoid || t.Reason == "new_ip" {
		return nil, errors.New("the request carries an address warning")
	}
	if len(entries) == 0 {
		return nil, errors.New("the request names nothing to grant")
	}
	values := make([]string, 0, len(entries))
	for _, e := range entries {
		if err := chatEgressEntryCheck(rules, e.kind, e.value); err != nil {
			return nil, err
		}
		values = append(values, e.value)
	}
	return values, nil
}

// chatEgressTargetGuard re-checks a target on the decision transaction, before
// "Allow + Egress" grants it: a block rule added since the push refuses it, and
// so does a request that no longer lists what the pressed message showed.
func (s *Server) chatEgressTargetGuard(ctx context.Context, tx *sql.Tx, taskID int64, t db.InterceptTarget, messageText string) error {
	rules, err := s.m.Assets().WithTx(tx).ActiveBlockRulesContext(ctx, taskID)
	if err != nil {
		return err
	}
	values, err := chatEgressTargetValues(rules, t, egressScopeFromTarget(t))
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Split(messageText, "\n"), egressOfferLine(values)) {
		return errors.New("the request changed after it was sent to the chat")
	}
	return nil
}

// --- refused destinations ---

// egressPromptCandidate is a destination whose last connection attempt the
// sandbox proxy refused.
type egressPromptCandidate struct {
	TaskID     int64
	Host       string // agent.EgressDenialHost form; an address in canonical form
	Port       int    // 0 when the record names no usable port
	Protocol   string // "" when the record's is not a plain word
	Decision   string
	ResolvedIP string // as logged, may be empty
	LastDeny   time.Time
	Count      int // refusals of the destination among the records read
}

func (c egressPromptCandidate) destination() string {
	if c.Port == 0 {
		return c.Host
	}
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

// egressPromptScanner caches the refused destinations of the active tasks, so
// the audit logs are not read on every tick. It keeps no cursor: after a
// restart the logs are read again, chatBridgeEgressFresh bounds how far back
// that reaches, and the stored prompts prevent asking twice.
type egressPromptScanner struct {
	mu    sync.Mutex
	last  time.Time
	stamp map[string]string // "<size>:<mtime>" of the log at the last read, by task id
	cands map[string][]egressPromptCandidate
	swept map[string]time.Time // when each job of due last ran
}

// due reports whether a job that reads the scope of the tasks should run now,
// at most once per chatBridgeEgressScanEvery, and records that it does.
func (e *egressPromptScanner) due(job string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.Sub(e.swept[job]) < chatBridgeEgressScanEvery {
		return false
	}
	if e.swept == nil {
		e.swept = map[string]time.Time{}
	}
	e.swept[job] = now
	return true
}

// lookup returns the cached candidate for a destination.
func (e *egressPromptScanner) lookup(taskID int64, host string, port int) (egressPromptCandidate, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.cands[strconv.FormatInt(taskID, 10)] {
		if c.Host == host && c.Port == port {
			return c, true
		}
	}
	return egressPromptCandidate{}, false
}

// egressPromptCandidates lists the recently refused destinations of the active
// tasks, most recent first.
func (s *Server) egressPromptCandidates(now time.Time) []egressPromptCandidate {
	e := &s.egressPrompts
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.last.IsZero() || now.Sub(e.last) >= chatBridgeEgressScanEvery {
		e.last = now
		stamp, cands := map[string]string{}, map[string][]egressPromptCandidate{}
		for _, t := range s.m.List() {
			id, err := strconv.ParseInt(t.ID, 10, 64)
			if err != nil || isTerminalStatus(t.lifecycleSnapshot().Status) {
				continue
			}
			written, size, mtime, entries, _ := tailEgressLogN(s.m.dir, t.ID, egressDenialScanEntries)
			if !written {
				continue
			}
			st := fmt.Sprintf("%d:%s", size, mtime)
			if old, ok := e.cands[t.ID]; ok && e.stamp[t.ID] == st {
				cands[t.ID] = old
			} else {
				cands[t.ID] = egressPromptReduce(id, entries)
			}
			stamp[t.ID] = st
		}
		e.stamp, e.cands = stamp, cands
	}
	var out []egressPromptCandidate
	for _, list := range e.cands {
		for _, c := range list {
			if age := now.Sub(c.LastDeny); age <= chatBridgeEgressFresh && age >= -chatBridgeEgressClockSkew {
				out = append(out, c)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.LastDeny.Equal(b.LastDeny) {
			return a.LastDeny.After(b.LastDeny)
		}
		if a.TaskID != b.TaskID {
			return a.TaskID > b.TaskID
		}
		return a.destination() < b.destination()
	})
	return out
}

var egressProtocolRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// egressPromptReduce reduces audit records (oldest first) to the destinations
// whose last decision is a refusal, by the rule of egressDenials. A name that
// did not resolve is left out: approving it would open nothing.
func egressPromptReduce(taskID int64, entries []sandbox.EgressLogEntry) []egressPromptCandidate {
	type destKey struct {
		host string
		port int
	}
	latest := map[destKey]egressPromptCandidate{}
	for _, e := range entries {
		host, ok := agent.EgressDenialHost(e.Host)
		if !ok {
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			host = ip.Unmap().String()
		}
		port := e.Port
		if port < 0 || port > 65535 {
			port = 0
		}
		k := destKey{host, port}
		c := latest[k]
		c.TaskID, c.Host, c.Port, c.Decision, c.ResolvedIP = taskID, host, port, e.Decision, strings.TrimSpace(e.ResolvedIP)
		c.Protocol = ""
		if egressProtocolRe.MatchString(e.Protocol) {
			c.Protocol = e.Protocol
		}
		c.LastDeny, _ = time.Parse(time.RFC3339, e.TS) // zero when invalid: never fresh
		if egressPromptDenied(e.Decision) {
			c.Count++
		}
		latest[k] = c
	}
	var out []egressPromptCandidate
	for _, c := range latest {
		if egressPromptDenied(c.Decision) {
			out = append(out, c)
		}
	}
	return out
}

func egressPromptDenied(decision string) bool {
	return decision == "deny" || decision == sandbox.EgressDecisionDenyPort
}

// egressVerdict is what a chat may do about a refused destination.
type egressVerdict int

const (
	egressSkip        egressVerdict = iota // ask nothing: approving could not help, or is not a chat's decision
	egressGrantedNow                       // the approved scope covers it already
	egressDismissOnly                      // show it, decide in ARTEX
	egressAllow
)

// egressTaskView is what a verdict depends on besides the destination.
type egressTaskView struct {
	rules   []db.AssetInterceptRule
	grants  []db.ScopeEgress
	secrets []db.TaskSecret
}

func (s *Server) egressTaskView(ctx context.Context, taskID int64) (*egressTaskView, error) {
	id := strconv.FormatInt(taskID, 10)
	rules, err := s.m.Assets().ActiveBlockRulesContext(ctx, taskID)
	if err != nil {
		return nil, err
	}
	grants, err := s.taskEgressGrantsNow(id)
	if err != nil {
		return nil, err
	}
	return &egressTaskView{rules: rules, grants: grants, secrets: s.bridgeTaskSecrets(id)}, nil
}

// verdict decides what a chat may do about c. It is used when the prompt is
// sent and when its Allow is pressed. note says why Allow is withheld.
func (v *egressTaskView) verdict(c egressPromptCandidate) (verdict egressVerdict, note string) {
	if h, ok := agent.EgressDenialHost(c.Host); !ok || h != c.Host {
		return egressSkip, "The destination is not a host name."
	}
	var domains, ips []string
	nonPublic := false
	addAddr := func(raw string) (never bool) {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			nonPublic = true // unreadable: treat like an address that is not public
			return false
		}
		ips = append(ips, addr.Unmap().WithZone("").String())
		nonPublic = nonPublic || intercept.IsNonPublicAddr(addr)
		return sandbox.IsNeverAllowedIP(addr)
	}
	never := false
	if _, err := netip.ParseAddr(c.Host); err == nil {
		never = addAddr(c.Host)
	} else {
		domains = []string{c.Host}
		never = !chatEgressHostName(c.Host)
	}
	if c.ResolvedIP != "" {
		never = addAddr(c.ResolvedIP) || never
	}
	if never {
		return egressSkip, "The sandbox never connects to this address."
	}
	if _, _, hit := db.MatchAssetInterceptRules(v.rules, domains, ips, nil); hit {
		return egressSkip, "A block rule covers this destination."
	}
	if egressGrantedPort(c.Host, c.Port, v.grants) {
		return egressGrantedNow, ""
	}
	if nonPublic {
		return egressDismissOnly, "This is a private or local address."
	}
	if c.Port == 0 {
		return egressDismissOnly, "The port is unknown."
	}
	if _, changed := chatbridge.SafeTextCheck(c.Host, v.secrets, 0); changed {
		return egressDismissOnly, "The host name contains a stored credential."
	}
	return egressAllow, ""
}

// --- prompts ---

// egressPromptMessage is the text of a prompt and whether it may offer Allow. A
// message that does not fit offers only Dismiss.
func (s *Server) egressPromptMessage(tr chatbridge.Transport, c egressPromptCandidate, v *egressTaskView, verdict egressVerdict, note, title string) (string, bool) {
	return formatEgressPrompt(c, v.secrets, verdict == egressAllow, note, title, s.bridgeTaskLink(strconv.FormatInt(c.TaskID, 10)), chatbridge.TextLimit(tr))
}

func formatEgressPrompt(c egressPromptCandidate, secrets []db.TaskSecret, allow bool, note, title, link string, limit int) (string, bool) {
	build := func(allow bool, note string) string {
		shown := c
		shown.Host = chatbridge.SafeText(c.Host, secrets, 0)
		var b strings.Builder
		fmt.Fprintf(&b, "Egress blocked · task #%d · %s", c.TaskID, title)
		fmt.Fprintf(&b, "\nDestination (named by the sandboxed worker): %s", shown.destination())
		if c.Protocol != "" {
			fmt.Fprintf(&b, " (%s)", c.Protocol)
		}
		if ip, err := netip.ParseAddr(c.ResolvedIP); err == nil {
			fmt.Fprintf(&b, "\nResolved: %s", ip.Unmap().WithZone(""))
		}
		fmt.Fprintf(&b, "\nBlocked at least %d time(s) · last %s", c.Count, c.LastDeny.UTC().Format(time.RFC3339))
		if c.Decision == sandbox.EgressDecisionDenyPort {
			b.WriteString("\nReason: this port is not in the task's approved egress scope")
		} else {
			b.WriteString("\nReason: not in the task's approved egress scope")
		}
		if allow {
			fmt.Fprintf(&b, "\nAllow Egress adds exactly %s to this task's approved scope. The task keeps running.", shown.destination())
		} else {
			fmt.Fprintf(&b, "\n%s Review and approve in ARTEX.", note)
		}
		if link != "" {
			fmt.Fprintf(&b, "\nDetails: %s", link)
		}
		minutes := int(chatBridgeApprovalTTL / time.Minute)
		if allow {
			fmt.Fprintf(&b, "\nThe buttons work once and expire in %d minutes.", minutes)
		} else {
			fmt.Fprintf(&b, "\nOnly Dismiss is available here; the button works once and expires in %d minutes.", minutes)
		}
		return b.String()
	}
	text := build(allow, note)
	if chatbridge.UTF16Len(text) <= limit {
		return text, allow
	}
	if allow {
		text = build(false, "The message is too long for this chat.")
	}
	return chatbridge.TruncateUTF16(text, limit), false
}

func egressPromptNonceHash(nonce string) string {
	sum := sha256.Sum256([]byte("eg:" + nonce))
	return hex.EncodeToString(sum[:])
}

func egressPromptDismissOnlyNonceHash(nonce string) string {
	sum := sha256.Sum256([]byte("eg-x:" + nonce))
	return hex.EncodeToString(sum[:])
}

// egressPromptSpendableHashes lists the stored hashes a press may spend, as
// approvalSpendableHashes does: Dismiss spends either prompt, Allow only one
// that offered it. The hash domains differ from those of the approval buttons,
// so a nonce of one kind is worthless as the other.
func egressPromptSpendableHashes(action byte, nonce string) []string {
	switch action {
	case egressPromptAllow:
		return []string{egressPromptNonceHash(nonce)}
	case egressPromptDismiss:
		return []string{egressPromptNonceHash(nonce), egressPromptDismissOnlyNonceHash(nonce)}
	}
	return nil
}

func egressPromptData(nonce string, action byte) string {
	return egressPromptDataPrefix + ":" + nonce + ":" + string(rune(action))
}

func parseEgressPromptData(data string) (nonce string, action byte, ok bool) {
	return parseButtonData(data, egressPromptDataPrefix, "ax")
}

// egressPromptMuted reports whether chatID must not be asked about c again:
// it still has an open prompt, any chat dismissed the destination (for the
// lifetime of the task), or this chat's last prompt expired or was not
// delivered a short time ago. state is ordered oldest first.
func egressPromptMuted(state []db.ChatBridgeEgressPrompt, chatID string, c egressPromptCandidate, now time.Time) bool {
	muted := false
	for _, p := range state {
		if p.TaskID != c.TaskID || p.Host != c.Host || p.Port != c.Port {
			continue
		}
		if p.Outcome == db.EgressPromptDismissed || (p.Open && p.ChatID == chatID) {
			return true
		}
		if p.ChatID == chatID {
			muted = (p.Outcome == db.EgressPromptExpired || p.Outcome == db.EgressPromptSendFailed) &&
				now.Sub(p.CreatedAt) < chatBridgeEgressCooldown
		}
	}
	return muted
}

func (s *Server) pushChatBridgeEgressPrompts(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, b *db.ChatBridge, chats []db.ChatBridgeTarget) {
	now := time.Now()
	if len(chats) == 0 || !s.egressPrompts.due("push "+kind, now) {
		return
	}
	cands := s.egressPromptCandidates(now)
	if len(cands) == 0 {
		return
	}
	tag := chatBridgeLogTag(kind)
	var taskIDs []int64
	for _, c := range cands {
		if !slices.Contains(taskIDs, c.TaskID) {
			taskIDs = append(taskIDs, c.TaskID)
		}
	}
	state, err := s.m.PG().ChatBridgeEgressPromptState(ctx, kind, taskIDs, chatBridgeEgressCooldown)
	if err != nil {
		log.Printf("%s list egress prompts: %v", tag, err)
		return
	}
	type chatTask struct {
		chat string
		task int64
	}
	open := map[chatTask]int{}
	for _, p := range state {
		if p.Open {
			open[chatTask{p.ChatID, p.TaskID}]++
		}
	}
	views := map[int64]*egressTaskView{} // nil: could not be read, skip the task this round
	sent := 0
	for _, c := range cands {
		var targets []string
		for _, chat := range chats {
			if open[chatTask{chat.ChatID, c.TaskID}] < chatBridgeEgressOpenPerTask && !egressPromptMuted(state, chat.ChatID, c, now) {
				targets = append(targets, chat.ChatID)
			}
		}
		if len(targets) == 0 {
			continue
		}
		view, seen := views[c.TaskID]
		if !seen {
			if view, err = s.egressTaskView(ctx, c.TaskID); err != nil {
				log.Printf("%s read the egress scope of task %d: %v", tag, c.TaskID, err)
				view = nil
			}
			views[c.TaskID] = view
		}
		task, ok := s.m.Task(strconv.FormatInt(c.TaskID, 10))
		if view == nil || !ok {
			continue
		}
		verdict, note := view.verdict(c)
		if verdict != egressAllow && verdict != egressDismissOnly {
			continue
		}
		text, allow := s.egressPromptMessage(tr, c, view, verdict, note, s.bridgeTaskTitle(task, b.ShareText))
		for _, chatID := range targets {
			if sent >= chatBridgeApprovalBatch {
				return
			}
			created, err := s.sendEgressPrompt(ctx, kind, tr, cfg, chatID, c, text, allow)
			if err != nil {
				log.Printf("%s egress prompt for %s of task %d to chat %s: %v", tag, c.destination(), c.TaskID, chatID, err)
			}
			if created {
				open[chatTask{chatID, c.TaskID}]++
				sent++
			}
		}
	}
}

// sendEgressPrompt records and sends one prompt. The row is written first, so
// the same prompt cannot be sent twice; created is false when it already was.
func (s *Server) sendEgressPrompt(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, chatID string, c egressPromptCandidate, text string, allow bool) (created bool, err error) {
	nonce, err := newApprovalNonce()
	if err != nil {
		return false, err
	}
	hash := egressPromptDismissOnlyNonceHash(nonce)
	row := []chatbridge.Button{{Text: "Dismiss", Data: egressPromptData(nonce, egressPromptDismiss)}}
	if allow {
		hash = egressPromptNonceHash(nonce)
		row = append([]chatbridge.Button{{Text: "Allow Egress", Data: egressPromptData(nonce, egressPromptAllow)}}, row...)
	}
	id, created, err := s.m.PG().CreateChatBridgeEgressPrompt(ctx, kind, chatID, c.TaskID, c.Host, c.Port, hash, text, time.Now().Add(chatBridgeApprovalTTL))
	if err != nil || !created {
		return false, err
	}
	sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
	msgID, err := tr.SendButtons(sendCtx, cfg, chatID, text, [][]chatbridge.Button{row})
	cancel()
	if err != nil {
		_, _ = s.m.PG().CloseChatBridgeEgressPrompt(ctx, id, db.EgressPromptSendFailed)
		return true, fmt.Errorf("not sent: %w", err)
	}
	if err := s.m.PG().SetChatBridgeEgressPromptMessage(ctx, id, msgID); err != nil {
		return true, fmt.Errorf("store message: %w", err)
	}
	log.Printf("%s egress prompt for %s of task %d sent to chat %s", chatBridgeLogTag(kind), c.destination(), c.TaskID, chatID)
	return true, nil
}

// closeChatBridgeEgressPrompts removes the buttons of prompts that stopped
// being actionable: expired, answered in another chat, approved in ARTEX, or
// the task ended.
func (s *Server) closeChatBridgeEgressPrompts(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any) {
	tag := chatBridgeLogTag(kind)
	rows, err := s.m.PG().ChatBridgeEgressPromptsToClose(ctx, kind, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list egress prompts to close: %v", tag, err)
		return
	}
	for _, p := range rows {
		s.closeEgressPrompt(ctx, kind, tr, cfg, p, p.CloseReason)
	}
	if !s.egressPrompts.due("close "+kind, time.Now()) {
		return
	}
	open, err := s.m.PG().ChatBridgeEgressPromptsOpen(ctx, kind, chatBridgeEgressSweep)
	if err != nil {
		log.Printf("%s list open egress prompts: %v", tag, err)
		return
	}
	grants := map[int64][]db.ScopeEgress{}
	for _, p := range open {
		g, seen := grants[p.TaskID]
		if !seen {
			if g, err = s.taskEgressGrantsNow(strconv.FormatInt(p.TaskID, 10)); err != nil {
				log.Printf("%s read the egress scope of task %d: %v", tag, p.TaskID, err)
				g = nil
			}
			grants[p.TaskID] = g
		}
		if egressGrantedPort(p.Host, p.Port, g) {
			s.closeEgressPrompt(ctx, kind, tr, cfg, p, db.EgressPromptGranted)
		}
	}
}

func (s *Server) closeEgressPrompt(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, p db.ChatBridgeEgressPrompt, reason string) {
	line := map[string]string{
		db.EgressPromptExpired:   "The buttons expired. Approve in ARTEX.",
		db.EgressPromptGranted:   "Egress approved elsewhere.",
		db.EgressPromptDismissed: "Dismissed in another chat.",
		db.EgressPromptEnded:     "The task ended.",
	}[reason]
	closed, err := s.m.PG().CloseChatBridgeEgressPrompt(ctx, p.ID, reason)
	if err != nil {
		log.Printf("%s close egress prompt %d: %v", chatBridgeLogTag(kind), p.ID, err)
		return
	}
	if !closed || line == "" || p.MessageID == "" {
		return // a press was first, or there is no message to edit
	}
	sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
	defer cancel()
	if err := tr.EditText(sendCtx, cfg, p.ChatID, p.MessageID, p.MessageText+"\n\n"+line); err != nil {
		log.Printf("%s close egress prompt %s in chat %s: %v", chatBridgeLogTag(kind), p.MessageID, p.ChatID, err)
	}
}

// --- presses ---

// bridgeCallback dispatches a button press by the prefix of its data.
func (s *Server) bridgeCallback(ctx context.Context, req chatbridge.Request) chatbridge.CallbackReply {
	if strings.HasPrefix(req.Args, egressPromptDataPrefix+":") {
		return s.bridgeEgressPromptPress(ctx, req)
	}
	return s.bridgeApprovalPress(ctx, req)
}

// bridgeEgressPromptPress handles a press on Allow Egress or Dismiss, with the
// access checks of bridgeApprovalPress.
func (s *Server) bridgeEgressPromptPress(ctx context.Context, req chatbridge.Request) chatbridge.CallbackReply {
	tag := chatBridgeLogTag(req.Kind)
	const gone = "This button no longer works. Decide in ARTEX."
	nonce, action, ok := parseEgressPromptData(req.Args)
	if !ok {
		return chatbridge.CallbackReply{Toast: "This button is not recognized."}
	}
	b, err := s.m.PG().ChatBridgeByKind(ctx, req.Kind)
	if err != nil || !b.Enabled || !stillAllowed(b, req) {
		log.Printf("%s refused egress press in chat %s from user %s: bridge access changed", tag, req.ChatID, req.UserID)
		return chatbridge.CallbackReply{Toast: gone}
	}
	by := bridgeApprover(req)
	outcome := db.EgressPromptAllowing
	if action == egressPromptDismiss {
		outcome = db.EgressPromptDismissed
	}
	p, err := s.m.PG().UseChatBridgeEgressPrompt(ctx, req.Kind, req.ChatID, req.MessageID, egressPromptSpendableHashes(action, nonce), by, outcome, b.ConfigVersion)
	if err != nil {
		log.Printf("%s check egress button in chat %s: %v", tag, req.ChatID, err)
		return chatbridge.CallbackReply{Toast: "Could not check the button. Try again."}
	}
	if p == nil {
		// Unknown, used, expired, or pressed in another chat or message.
		return chatbridge.CallbackReply{Toast: gone}
	}
	dest := egressPromptCandidate{Host: p.Host, Port: p.Port}.destination()
	var line string
	if action == egressPromptDismiss {
		line = "Dismissed by " + bridgeUserLabel(req) + ". This destination will not be asked about again for this task."
	} else {
		var result string
		if result, line = s.grantEgressPrompt(ctx, p, by); result == db.EgressPromptAllowed {
			line = "Egress to " + dest + " allowed by " + bridgeUserLabel(req) + ". No restart needed."
		}
		if err := s.m.PG().SetChatBridgeEgressPromptOutcome(ctx, p.ID, result); err != nil {
			log.Printf("%s record the outcome of egress prompt %d: %v", tag, p.ID, err)
		}
		outcome = result
	}
	log.Printf("%s user %s in chat %s: egress to %s of task %d %s", tag, req.UserID, req.ChatID, dest, p.TaskID, outcome)
	return chatbridge.CallbackReply{Toast: line, Edit: p.MessageText + "\n\n" + line}
}

// grantEgressPrompt opens the destination of a pressed prompt, as taskScopeAdd
// does for an operator in the web UI, after checking again that a chat may. The
// destination is the one stored with the prompt, never one from the callback.
// It returns the outcome to record and, unless allowed, the text for the chat.
func (s *Server) grantEgressPrompt(ctx context.Context, p *db.ChatBridgeEgressPrompt, by string) (outcome, line string) {
	refuse := func(why string) (string, string) {
		return db.EgressPromptRefused, "Could not allow from chat: " + why + " Approve in ARTEX."
	}
	taskID := strconv.FormatInt(p.TaskID, 10)
	t, ok := s.m.Task(taskID)
	if !ok || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return db.EgressPromptRefused, "The task is no longer active."
	}
	view, err := s.egressTaskView(ctx, p.TaskID)
	if err != nil {
		log.Printf("[chatbridge] read the egress scope of task %s: %v", taskID, err)
		return refuse("the task's scope could not be read.")
	}
	c := egressPromptCandidate{TaskID: p.TaskID, Host: p.Host, Port: p.Port}
	if latest, ok := s.egressPrompts.lookup(p.TaskID, p.Host, p.Port); ok {
		c.ResolvedIP = latest.ResolvedIP
	}
	switch verdict, note := view.verdict(c); verdict {
	case egressAllow:
	case egressGrantedNow:
		return db.EgressPromptGranted, "Already approved."
	default:
		return refuse(note)
	}
	kind := "exact_host"
	if _, err := netip.ParseAddr(p.Host); err == nil {
		kind = "ip"
	}
	if err := chatEgressEntryCheck(view.rules, kind, p.Host); err != nil {
		log.Printf("[chatbridge] egress grant of task %s refused: %v", taskID, err)
		return refuse("this destination cannot be granted here.")
	}
	ts, err := s.m.Assets().AddOperatorScopeWithPort(p.TaskID, kind, p.Host, p.Port, "chat egress approval ("+by+")")
	if err != nil {
		log.Printf("[chatbridge] egress grant of task %s: %v", taskID, err)
		return db.EgressPromptFailed, "Could not write the egress grant. Approve in ARTEX."
	}
	if err := s.m.refreshTaskCompanies(t); err != nil {
		log.Printf("[tasks] refresh companies of task %s: %v", taskID, err)
	}
	s.resetTaskFrontierGate(taskID)
	if !notifyScopeApproval(t, ts) {
		// No agent request was waiting for it: still tell the planner to retry.
		t.NotifyApproval(approvalText("egress to "+scopeApprovalTarget(ts), true))
	}
	return db.EgressPromptAllowed, ""
}
