package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// --- without a database ---

func TestApprovalNonceTiers(t *testing.T) {
	t.Parallel()
	const nonce = "AAAAAAAAAAAAAAAAAAAAAA"
	hashes := []string{
		approvalNonceHash(nonce), approvalBlockOnlyNonceHash(nonce), approvalEgressNonceHash(nonce),
		egressPromptNonceHash(nonce), egressPromptDismissOnlyNonceHash(nonce),
	}
	if u := slices.Compact(slices.Sorted(slices.Values(hashes))); len(u) != len(hashes) {
		t.Fatalf("hash domains overlap: %v", hashes)
	}
	// Every push offers actions; exactly those may spend the hash it stores.
	for _, c := range []struct {
		allow, egress bool
		buttons       []string
		spend         string
	}{
		{false, false, []string{"Block"}, "d"},
		{false, true, []string{"Block"}, "d"}, // no egress without Allow
		{true, false, []string{"Allow", "Block"}, "ad"},
		{true, true, []string{"Allow", "Block", "Allow + Egress"}, "ade"},
	} {
		stored, rows := approvalButtons(nonce, c.allow, c.egress)
		var labels []string
		for _, row := range rows {
			for _, btn := range row {
				labels = append(labels, btn.Text)
				_, action, ok := parseApprovalData(btn.Data)
				if !ok || !slices.Contains(approvalSpendableHashes(action, nonce), stored) {
					t.Errorf("allow=%v egress=%v: the %s button does not work", c.allow, c.egress, btn.Text)
				}
			}
		}
		if !slices.Equal(labels, c.buttons) {
			t.Errorf("allow=%v egress=%v: buttons %v, want %v", c.allow, c.egress, labels, c.buttons)
		}
		for _, action := range []byte("adex") {
			want := strings.ContainsRune(c.spend, rune(action))
			if got := slices.Contains(approvalSpendableHashes(action, nonce), stored); got != want {
				t.Errorf("allow=%v egress=%v: %c spends = %v, want %v", c.allow, c.egress, action, got, want)
			}
		}
	}
	if got := egressPromptSpendableHashes(egressPromptAllow, nonce); !slices.Equal(got, []string{egressPromptNonceHash(nonce)}) {
		t.Errorf("Allow Egress spends %v", got)
	}
	if got := egressPromptSpendableHashes(egressPromptDismiss, nonce); len(got) != 2 {
		t.Errorf("Dismiss spends %v", got)
	}
}

func TestFormatApprovalMessageEgressOffer(t *testing.T) {
	t.Parallel()
	push := db.ChatBridgePush{
		TaskID: "12", ToolName: "WebFetch", TargetKey: "api.example.com:443",
		Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Host: "api.example.com", Port: 443, ResolvedIPs: []string{"93.184.216.34"}, Reason: "no_pin"}}},
	}
	plain, ok := formatApprovalMessage(push, false, nil, "", chatbridge.DefaultTextLimit)
	if !ok || !strings.HasPrefix(plain, "Approval needed · task #12\nTool: WebFetch\n") || strings.Contains(plain, "Egress") {
		t.Fatalf("message without an offer = %v %q", ok, plain)
	}
	push.TaskTitle, push.EgressOffer = "Shop login", []string{"api.example.com", "93.184.216.34"}
	offer, ok := formatApprovalMessage(push, false, nil, "", chatbridge.DefaultTextLimit)
	if !ok || !strings.HasPrefix(offer, "Approval needed · task #12 · Shop login\nTool: WebFetch\n") ||
		!strings.Contains(offer, "\nAllow + Egress also opens this task's sandbox egress to: api.example.com, 93.184.216.34\n") {
		t.Fatalf("message with an offer = %v %q", ok, offer)
	}
	if _, ok := formatApprovalMessage(push, false, nil, "", 200); ok {
		t.Fatal("a truncated offer kept Allow")
	}
}

func TestEgressScopePreviewMatchesGrant(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		target db.InterceptTarget
		want   []egressScopeEntry
	}{
		{db.InterceptTarget{Host: "app.example.com", Outcome: "requested", ResolvedIPs: []string{"93.184.216.34", "2606:2800:220:1::1"}},
			[]egressScopeEntry{{"exact_host", "app.example.com"}, {"ip", "93.184.216.34"}, {"ip", "2606:2800:220:1::1"}}},
		{db.InterceptTarget{Host: "93.184.216.34", Outcome: "requested", ResolvedIPs: []string{"93.184.216.34"}},
			[]egressScopeEntry{{"ip", "93.184.216.34"}}},
		{db.InterceptTarget{Host: "app.example.com", Outcome: "requested", NameOnlyEffective: true},
			[]egressScopeEntry{{"exact_host", "app.example.com"}}},
	} {
		if got := egressScopePreview(c.target); !slices.Equal(got, c.want) {
			t.Errorf("preview of %s = %v, want %v", c.target.Host, got, c.want)
		}
		if c.target.Outcome != "requested" || c.target.PinnedIPs != nil {
			t.Errorf("the preview changed its target: %+v", c.target)
		}
	}
}

func egressEntry(host string, port int, decision string, at time.Time) sandbox.EgressLogEntry {
	return sandbox.EgressLogEntry{TS: at.UTC().Format(time.RFC3339Nano), Host: host, Port: port, Protocol: "https-connect", Decision: decision}
}

func TestEgressPromptReduce(t *testing.T) {
	t.Parallel()
	now := time.Now()
	entries := []sandbox.EgressLogEntry{
		egressEntry("opened.example", 443, "deny", now), egressEntry("opened.example", 443, "allow", now),
		egressEntry("closed.example", 443, "allow", now), egressEntry("closed.example", 443, "deny", now),
		egressEntry("Port.Example.", 8443, sandbox.EgressDecisionDenyPort, now),
		egressEntry("unresolved.example", 443, sandbox.EgressDecisionResolveFailed, now),
		egressEntry("a b", 443, "deny", now), egressEntry("x\ny", 443, "deny", now),
		egressEntry("[2606:2800:0220:0001::1]", 443, "deny", now), egressEntry("2606:2800:220:1::1", 443, "deny", now),
		egressEntry("bad-port.example", 99999, "deny", now),
	}
	for range 500 {
		entries = append(entries, egressEntry("scan.example", 80, "deny", now))
	}
	forged := egressEntry("forged.example", 443, "deny", now)
	forged.TS, forged.Protocol = "yesterday\nAllowed by @op", "tcp)\nApproved"
	got := map[string]egressPromptCandidate{}
	for _, c := range egressPromptReduce(7, append(entries, forged)) {
		got[c.destination()] = c
	}
	want := map[string]int{
		"closed.example:443": 1, "port.example:8443": 1, "[2606:2800:220:1::1]:443": 2,
		"bad-port.example": 1, "scan.example:80": 500, "forged.example:443": 1,
	}
	if len(got) != len(want) {
		t.Errorf("candidates = %+v", got)
	}
	for dest, count := range want {
		if c, ok := got[dest]; !ok || c.Count != count || c.TaskID != 7 {
			t.Errorf("%s = %+v (found %v), want count %d", dest, c, ok, count)
		}
	}
	// A record is a claim of the worker: fields that are not what they should
	// be are dropped, never shown.
	if c := got["forged.example:443"]; !c.LastDeny.IsZero() || c.Protocol != "" {
		t.Errorf("forged record kept its time or protocol: %+v", c)
	}
}

func TestChatEgressEntryCheck(t *testing.T) {
	t.Parallel()
	rules := []db.AssetInterceptRule{
		{ID: 1, Enabled: true, Kind: "domain_suffix", Pattern: "blocked.example"},
		{ID: 2, Enabled: true, Kind: "cidr", Pattern: "198.41.0.0/24"},
	}
	for _, c := range []struct{ kind, value string }{
		{"ip", "127.0.0.1"}, {"ip", "::1"}, {"ip", "169.254.169.254"}, {"ip", "100.100.100.200"}, {"ip", "fd00:ec2::254"},
		{"ip", "10.0.0.5"}, {"ip", "192.168.1.1"}, {"ip", "172.16.0.9"}, {"ip", "fc00::1"}, {"ip", "::ffff:10.0.0.5"},
		{"ip", "0.0.0.0"}, {"ip", "not-an-ip"}, {"cidr", "10.0.0.0/8"}, {"cidr", "93.184.216.0/24"}, {"cidr", "10.0.0.5/32"},
		{"ip", "198.41.0.4"}, {"exact_host", "www.blocked.example"},
		{"exact_host", "93.184.216.34"}, {"exact_host", "*.example.com"}, {"exact_host", "API.example.com"}, {"exact_host", ""},
		{"exact_host", "127.1"}, {"exact_host", "2130706433"}, {"exact_host", "0x7f000001"},
		{"exact_host", "localhost"}, {"exact_host", "app.localhost"}, {"exact_host", "metadata.google.internal"},
		{"domain", "example.com"}, {"company", "1"},
	} {
		if err := chatEgressEntryCheck(rules, c.kind, c.value); err == nil {
			t.Errorf("%s %q accepted", c.kind, c.value)
		}
	}
	for _, c := range []struct{ kind, value string }{
		{"ip", "93.184.216.34"}, {"cidr", "93.184.216.34/32"}, {"ip", "2606:2800:220:1::1"}, {"exact_host", "api.example.com"},
	} {
		if err := chatEgressEntryCheck(rules, c.kind, c.value); err != nil {
			t.Errorf("%s %q refused: %v", c.kind, c.value, err)
		}
	}
}

func TestEgressTaskViewVerdict(t *testing.T) {
	t.Parallel()
	v := &egressTaskView{
		rules:   []db.AssetInterceptRule{{ID: 1, Enabled: true, Kind: "domain_suffix", Pattern: "blocked.example"}, {ID: 2, Enabled: true, Kind: "exact_ip", Pattern: "198.41.0.4"}},
		grants:  []db.ScopeEgress{{Kind: "exact_host", Value: "granted.example", Port: 443}},
		secrets: []db.TaskSecret{{Kind: db.SecretPassword, Value: "hunter2secret"}},
	}
	for _, c := range []struct {
		host     string
		port     int
		resolved string
		want     egressVerdict
	}{
		{"api.example.com", 443, "", egressAllow},
		{"api.example.com", 443, "93.184.216.34", egressAllow},
		{"93.184.216.34", 22, "", egressAllow},
		{"granted.example", 443, "", egressGrantedNow},
		{"granted.example", 8443, "", egressAllow},
		{"www.blocked.example", 443, "", egressSkip},
		{"api.example.com", 443, "198.41.0.4", egressSkip},
		{"169.254.169.254", 80, "", egressSkip},
		{"127.0.0.1", 8080, "", egressSkip},
		{"localhost", 8080, "", egressSkip},
		{"127.1", 80, "", egressSkip},
		{"rebind.example", 80, "127.0.0.1", egressSkip},
		{"API.example.com", 443, "", egressSkip},
		{"10.0.0.5", 22, "", egressDismissOnly},
		{"intranet.example", 443, "192.168.1.9", egressDismissOnly},
		{"api.example.com", 443, "garbage", egressDismissOnly},
		{"api.example.com", 0, "", egressDismissOnly},
		{"hunter2secret.example.com", 443, "", egressDismissOnly},
	} {
		got, note := v.verdict(egressPromptCandidate{TaskID: 1, Host: c.host, Port: c.port, ResolvedIP: c.resolved})
		if got != c.want {
			t.Errorf("%s:%d (%s) = %v, want %v", c.host, c.port, c.resolved, got, c.want)
		}
		if withheld := got == egressSkip || got == egressDismissOnly; withheld != (note != "") {
			t.Errorf("%s:%d: verdict %v with note %q", c.host, c.port, got, note)
		}
	}
}

func TestFormatEgressPrompt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 31, 4, 5, 6, 0, time.UTC)
	c := egressPromptCandidate{TaskID: 12, Host: "api.example.com", Port: 443, Protocol: "https-connect", Decision: "deny", ResolvedIP: "93.184.216.34", LastDeny: at, Count: 37}
	text, allow := formatEgressPrompt(c, nil, true, "", "Shop login", "https://artex.example/t", chatbridge.DefaultTextLimit)
	for _, want := range []string{
		"Egress blocked · task #12 · Shop login\n", "api.example.com:443 (https-connect)", "Resolved: 93.184.216.34",
		"at least 37 time(s) · last 2026-12-31T04:05:06Z", "Allow Egress adds exactly api.example.com:443 to", "Details: https://artex.example/t", "The buttons work once",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("prompt lacks %q:\n%s", want, text)
		}
	}
	if !allow {
		t.Error("Allow withheld")
	}
	// A message that would be cut offers only Dismiss.
	if cut, allow := formatEgressPrompt(c, nil, true, "", "Shop login", "", 120); allow || chatbridge.UTF16Len(cut) > 120 {
		t.Errorf("cut prompt: allow=%v %q", allow, cut)
	}
	// A stored credential in the host is masked.
	c.Host = "hunter2secret.example.com"
	masked, allow := formatEgressPrompt(c, []db.TaskSecret{{Kind: db.SecretPassword, Value: "hunter2secret"}}, false, "The host name contains a stored credential.", "x", "", chatbridge.DefaultTextLimit)
	if allow || strings.Contains(masked, "hunter2secret") || !strings.Contains(masked, "Only Dismiss is available here") {
		t.Errorf("masked prompt: allow=%v %q", allow, masked)
	}
}

func TestEgressPromptMuted(t *testing.T) {
	t.Parallel()
	now := time.Now()
	c := egressPromptCandidate{TaskID: 1, Host: "api.example.com", Port: 443}
	row := func(chat, outcome string, open bool, age time.Duration) db.ChatBridgeEgressPrompt {
		return db.ChatBridgeEgressPrompt{ChatID: chat, TaskID: 1, Host: c.Host, Port: c.Port, Outcome: outcome, Open: open, CreatedAt: now.Add(-age)}
	}
	other := row("100", "", true, 0)
	other.Port = 8443
	for name, tc := range map[string]struct {
		state []db.ChatBridgeEgressPrompt
		want  bool
	}{
		"nothing sent":                      {nil, false},
		"open here":                         {[]db.ChatBridgeEgressPrompt{row("100", "", true, 0)}, true},
		"open in another chat":              {[]db.ChatBridgeEgressPrompt{row("200", "", true, 0)}, false},
		"open for another port":             {[]db.ChatBridgeEgressPrompt{other}, false},
		"dismissed in another chat":         {[]db.ChatBridgeEgressPrompt{row("200", "dismissed", false, 99*time.Hour)}, true},
		"expired a short time ago":          {[]db.ChatBridgeEgressPrompt{row("100", "expired", false, time.Hour)}, true},
		"not delivered a short time ago":    {[]db.ChatBridgeEgressPrompt{row("100", "send-failed", false, time.Hour)}, true},
		"expired long ago":                  {[]db.ChatBridgeEgressPrompt{row("100", "expired", false, 7*time.Hour)}, false},
		"allowed, and since then revoked":   {[]db.ChatBridgeEgressPrompt{row("100", "allowed", false, time.Hour)}, false},
		"the grant failed":                  {[]db.ChatBridgeEgressPrompt{row("100", "failed", false, time.Minute)}, false},
		"expired, then allowed and revoked": {[]db.ChatBridgeEgressPrompt{row("100", "expired", false, 2*time.Hour), row("100", "allowed", false, time.Hour)}, false},
	} {
		if got := egressPromptMuted(tc.state, "100", c, now); got != tc.want {
			t.Errorf("%s: muted = %v, want %v", name, got, tc.want)
		}
	}
}

// --- with PostgreSQL ---

type egressChat struct {
	*testing.T
	s    *Server
	task *Task
	fake *fakeBridgeTransport
	pg   *db.DB
	ctx  context.Context
}

func newEgressChat(t *testing.T) *egressChat {
	s, task, fake := bridgeCommandServer(t)
	s.sandboxMode = sandbox.ModeRequired
	return &egressChat{T: t, s: s, task: task, fake: fake, pg: s.m.PG(), ctx: context.Background()}
}

func (e *egressChat) taskID(task *Task) int64 {
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		e.Fatal(err)
	}
	return id
}

func (e *egressChat) exec(query string, args ...any) {
	e.Helper()
	if _, err := e.pg.Exec(query, args...); err != nil {
		e.Fatal(err)
	}
}

func (e *egressChat) bridge(chats, users []string) {
	e.Helper()
	if _, err := e.pg.SaveChatBridge(e.ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: chats, AllowedUsers: users}, false); err != nil {
		e.Fatal(err)
	}
}

// deny appends records to the egress audit log of a task.
func (e *egressChat) deny(task *Task, entries ...sandbox.EgressLogEntry) {
	e.Helper()
	dir := filepath.Join(e.s.m.dir, "egress-audit", task.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "egress.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		e.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, entry := range entries {
		if err := enc.Encode(entry); err != nil {
			e.Fatal(err)
		}
	}
}

// tick runs one round as if the scan interval had passed, and returns the
// messages it sent.
func (e *egressChat) tick() []fakeButtonMessage {
	before := len(e.fake.buttons)
	e.s.egressPrompts.mu.Lock()
	e.s.egressPrompts.last, e.s.egressPrompts.swept = time.Time{}, nil
	e.s.egressPrompts.mu.Unlock()
	e.s.chatBridgeApprovalTick(e.ctx, fakeBridgeKind)
	return e.fake.buttons[before:]
}

func (e *egressChat) tickOne() fakeButtonMessage {
	e.Helper()
	sent := e.tick()
	if len(sent) != 1 {
		e.Fatalf("sent %d messages, want 1: %+v", len(sent), sent)
	}
	return sent[0]
}

// press presses the button of an action, offered or forged, through the handler
// the poller calls.
func (e *egressChat) press(msg fakeButtonMessage, action string) chatbridge.CallbackReply {
	data := msg.rows[0][0].Data
	typ := chatbridge.ChatTypePrivate
	if strings.HasPrefix(msg.chatID, "-") {
		typ = "group"
	}
	return e.s.chatBridgeHandlers(fakeBridgeKind).Callback(e.ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: msg.chatID, ChatType: typ, UserID: "7", UserName: "op",
		Args: data[:strings.LastIndexByte(data, ':')+1] + action, MessageID: msg.messageID,
	})
}

func (e *egressChat) scope(task *Task) []db.TaskScope {
	e.Helper()
	rows, err := e.s.m.Assets().ListTaskScope(e.taskID(task))
	if err != nil {
		e.Fatal(err)
	}
	return rows
}

func (e *egressChat) block(kind, pattern string) {
	e.Helper()
	if _, err := e.s.m.Assets().CreateTaskInterceptRule(e.taskID(e.task), "block", kind, pattern, "", true); err != nil {
		e.Fatal(err)
	}
}

// approvals lists the approval triggers waiting for the planner of a task.
func (e *egressChat) approvals(task *Task) []string {
	task.trigMu.Lock()
	defer task.trigMu.Unlock()
	var out []string
	for _, ev := range task.pendingTriggers {
		if ev.Kind == "approval" {
			out = append(out, ev.Detail)
		}
	}
	return out
}

func wantButtons(t *testing.T, msg fakeButtonMessage, want ...[]string) {
	t.Helper()
	var got [][]string
	for _, row := range msg.rows {
		var labels []string
		for _, b := range row {
			labels = append(labels, b.Text)
		}
		got = append(got, labels)
	}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("buttons = %v, want %v\n%s", got, want, msg.text)
	}
}

// target opens a target-gate request of the task for host:443.
func (e *egressChat) target(host string, change func(*db.InterceptTarget), ips ...string) int64 {
	e.Helper()
	e.exec(`UPDATE tasks SET target_gate=true WHERE id=$1`, e.taskID(e.task))
	target := db.InterceptTarget{Host: host, Port: 443, ResolvedIPs: ips, Resolver: "system", ResolvedAt: time.Now().UTC(), Reason: "no_pin", Outcome: "requested"}
	if change != nil {
		change(&target)
	}
	id, created, err := e.pg.FindOrCreateTargetRequest(db.TargetRequest{
		Scope: db.TargetScopeRef{TaskID: e.taskID(e.task)}, Host: host, Port: 443, AgentName: "worker-1", ToolName: "WebFetch", Reason: "target " + host + " is not approved",
		Audit: &db.InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", Targets: []db.InterceptTarget{target}},
	})
	if err != nil || !created {
		e.Fatalf("target request: created=%v %v", created, err)
	}
	return id
}

func (e *egressChat) status(id int64) string {
	e.Helper()
	p, err := e.pg.GetInterceptPending(id)
	if err != nil || p == nil {
		e.Fatalf("pending %d: %+v %v", id, p, err)
	}
	return p.Status
}

// secondTask adds another active task to the server of e.
func (e *egressChat) secondTask() *Task {
	e.Helper()
	other, err := e.s.m.CreateTask("chat bridge second fixture", "check the search form", nil, 0, 0)
	if err != nil {
		e.Fatal(err)
	}
	e.Cleanup(func() { _ = e.pg.DeleteTask(e.taskID(other)) })
	return other
}

func TestChatBridgeAllowEgress(t *testing.T) {
	e := newEgressChat(t)
	id := e.target("api.example.com", nil, "93.184.216.34")
	msg := e.tickOne()
	wantButtons(t, msg, []string{"Allow", "Block"}, []string{"Allow + Egress"})
	if !strings.Contains(msg.text, egressOfferLine([]string{"api.example.com", "93.184.216.34"})) {
		t.Fatalf("push = %q", msg.text)
	}
	nonce, _, _ := parseApprovalData(msg.rows[0][0].Data)
	var stored string
	if err := e.pg.QueryRow(`SELECT nonce_hash FROM chat_bridge_approvals WHERE pending_id=$1`, id).Scan(&stored); err != nil || stored != approvalEgressNonceHash(nonce) {
		t.Fatalf("stored hash = %q %v, want the egress tier", stored, err)
	}
	reply := e.press(msg, "e")
	if reply.Toast != "Allowed with egress (api.example.com, 93.184.216.34) by @op." || reply.Edit != msg.text+"\n\n"+reply.Toast {
		t.Fatalf("reply = %+v", reply)
	}
	if got := e.status(id); got != "allowed" {
		t.Fatalf("status = %s", got)
	}
	kinds := map[string]bool{}
	for _, row := range e.scope(e.task) {
		if !row.ApprovedByOperator || row.Reason != egressGrantReason {
			t.Errorf("scope row = %+v", row)
		}
		kinds[row.Kind] = true
	}
	if len(kinds) != 2 || !kinds["exact_host"] || !kinds["ip"] {
		t.Fatalf("scope kinds = %v", kinds)
	}
	info, err := taskSandboxRunInfoChecked(e.pg, e.s.m.dir, e.task.ID)
	if err != nil || !slices.Contains(info.ScopeDomains, "=api.example.com") || !slices.Contains(info.ScopeCIDRs, "93.184.216.34/32") {
		t.Fatalf("sandbox scope = %v %v %v", info.ScopeDomains, info.ScopeCIDRs, err)
	}
	if got := e.approvals(e.task); len(got) != 1 {
		t.Fatalf("planner approvals = %q", got)
	}
	// The nonce is spent.
	if reply := e.press(msg, "d"); !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("second press = %+v", reply)
	}
}

func TestChatBridgeAllowEgressForgedCallback(t *testing.T) {
	t.Run("not offered with the sandbox off", func(t *testing.T) {
		e := newEgressChat(t)
		e.s.sandboxMode = sandbox.ModeOff
		id := e.target("api.example.com", nil, "93.184.216.34")
		msg := e.tickOne()
		wantButtons(t, msg, []string{"Allow", "Block"})
		if reply := e.press(msg, "e"); !strings.Contains(reply.Toast, "no longer works") || e.status(id) != "pending" {
			t.Fatalf("forged egress = %+v, status %s", reply, e.status(id))
		}
		if reply := e.press(msg, "a"); reply.Toast != "Allowed by @op." || e.status(id) != "allowed" || len(e.scope(e.task)) != 0 {
			t.Fatalf("allow after a forged press = %+v, status %s, scope %+v", reply, e.status(id), e.scope(e.task))
		}
	})
	t.Run("block-only push", func(t *testing.T) {
		e := newEgressChat(t)
		// No address and no name-only mode: Allow is withheld.
		id := e.target("api.example.com", nil)
		msg := e.tickOne()
		wantButtons(t, msg, []string{"Block"})
		if strings.Contains(msg.text, "Allow + Egress") {
			t.Fatalf("a withheld button is announced: %q", msg.text)
		}
		for _, action := range []string{"a", "e"} {
			if reply := e.press(msg, action); !strings.Contains(reply.Toast, "no longer works") || e.status(id) != "pending" {
				t.Fatalf("forged %s = %+v, status %s", action, reply, e.status(id))
			}
		}
		if reply := e.press(msg, "d"); reply.Toast != "Blocked by @op." || e.status(id) != "denied" {
			t.Fatalf("block = %+v, status %s", reply, e.status(id))
		}
	})
	for action, want := range map[string]string{"d": "denied", "a": "allowed"} {
		t.Run("action "+action+" of an egress push", func(t *testing.T) {
			e := newEgressChat(t)
			id := e.target("api.example.com", nil, "93.184.216.34")
			e.press(e.tickOne(), action)
			if e.status(id) != want || len(e.scope(e.task)) != 0 {
				t.Fatalf("status %s, scope %+v", e.status(id), e.scope(e.task))
			}
		})
	}
}

func TestChatBridgeAllowEgressWithheld(t *testing.T) {
	e := newEgressChat(t)
	e.block("domain_suffix", "blocked.example")
	for _, c := range []struct {
		host   string
		ip     string
		change func(*db.InterceptTarget)
	}{
		{"private.example.com", "10.0.0.5", nil},
		{"metadata.example.com", "169.254.169.254", nil},
		{"void.example.com", "93.184.216.34", func(t *db.InterceptTarget) { t.ExemptVoid = true }},
		{"moved.example.com", "93.184.216.34", func(t *db.InterceptTarget) { t.Reason, t.PinnedIPs = "new_ip", []string{"93.184.216.35"} }},
		{"www.blocked.example", "93.184.216.34", nil},
	} {
		e.target(c.host, c.change, c.ip)
		msg := e.tickOne()
		if !strings.Contains(msg.text, c.host) {
			t.Fatalf("push = %q, want %s", msg.text, c.host)
		}
		wantButtons(t, msg, []string{"Allow", "Block"})
	}
}

func TestChatBridgeAllowEgressGuardRollsBack(t *testing.T) {
	for name, change := range map[string]func(e *egressChat, id int64){
		"a block rule added after the push": func(e *egressChat, _ int64) {
			e.block("exact_domain", "api.example.com")
		},
		"the request lists another address than the message": func(e *egressChat, id int64) {
			e.exec(`UPDATE intercept_pending SET audit=jsonb_set(audit, '{targets,0,resolved_ips}', '["93.184.216.99"]') WHERE id=$1`, id)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEgressChat(t)
			id := e.target("api.example.com", nil, "93.184.216.34")
			msg := e.tickOne()
			change(e, id)
			if reply := e.press(msg, "e"); !strings.Contains(reply.Toast, "still pending") {
				t.Fatalf("reply = %+v", reply)
			}
			if got := e.status(id); got != "pending" {
				t.Fatalf("status = %s", got)
			}
			if rows := e.scope(e.task); len(rows) != 0 {
				t.Fatalf("scope = %+v", rows)
			}
			var pins int
			if err := e.pg.QueryRow(`SELECT count(*) FROM target_pins WHERE task_id=$1`, e.taskID(e.task)).Scan(&pins); err != nil || pins != 0 {
				t.Fatalf("pins = %d %v", pins, err)
			}
		})
	}
}

func TestChatBridgeApprovalsAllActiveTasks(t *testing.T) {
	e := newEgressChat(t)
	other := e.secondTask()
	finished := e.secondTask()
	e.exec(`UPDATE tasks SET status='done' WHERE id=$1`, e.taskID(finished))
	e.bridge([]string{"100", "-100"}, nil)
	for _, task := range []*Task{e.task, other, finished} {
		id, err := e.pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	}
	// No chat ran /task. The group has nobody who could press.
	sent := e.tick()
	if len(sent) != 2 || sent[0].chatID != "100" || sent[1].chatID != "100" ||
		!strings.Contains(sent[0].text, "task #"+e.task.ID+" · ") || !strings.Contains(sent[1].text, "task #"+other.ID+" · ") {
		t.Fatalf("pushes = %+v", sent)
	}
	// With an allowed user the group gets both, the private chat nothing new.
	e.bridge([]string{"100", "-100"}, []string{"7"})
	if sent := e.tick(); len(sent) != 2 || sent[0].chatID != "-100" || sent[1].chatID != "-100" {
		t.Fatalf("pushes to the group = %+v", sent)
	}
}

func TestChatBridgeEgressPromptPushAndDedup(t *testing.T) {
	e := newEgressChat(t)
	now := time.Now()
	var entries []sandbox.EgressLogEntry
	for range 500 {
		entries = append(entries, egressEntry("api.example.com", 443, "deny", now))
	}
	e.deny(e.task, append(entries, egressEntry("old.example.com", 443, "deny", now.Add(-time.Hour)), egressEntry("future.example.com", 443, "deny", now.Add(time.Hour)))...)
	msg := e.tickOne()
	if msg.chatID != "100" {
		t.Fatalf("sent to %s", msg.chatID)
	}
	for _, want := range []string{"Egress blocked · task #" + e.task.ID + " · ", "api.example.com:443", "at least 500 time(s)"} {
		if !strings.Contains(msg.text, want) {
			t.Errorf("prompt lacks %q:\n%s", want, msg.text)
		}
	}
	wantButtons(t, msg, []string{"Allow Egress", "Dismiss"})
	for _, b := range msg.rows[0] {
		if len(b.Data) > 64 || !strings.HasPrefix(b.Data, "eg:") {
			t.Errorf("callback data = %q", b.Data)
		}
	}
	for range 5 {
		e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
		if sent := e.tick(); len(sent) != 0 {
			t.Fatalf("asked again: %+v", sent)
		}
	}
	// A scanner cannot flood the chat: the open prompts of a task are capped.
	for i := range 20 {
		e.deny(e.task, egressEntry("h"+strconv.Itoa(i)+".example.com", 443, "deny", time.Now()))
	}
	if sent := e.tick(); len(sent) != chatBridgeEgressOpenPerTask-1 {
		t.Fatalf("sent %d more prompts, want %d", len(sent), chatBridgeEgressOpenPerTask-1)
	}
}

func TestChatBridgeEgressPromptAllow(t *testing.T) {
	e := newEgressChat(t)
	e.bridge([]string{"100", "200"}, nil)
	e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
	sent := e.tick()
	if len(sent) != 2 {
		t.Fatalf("sent = %+v", sent)
	}
	reply := e.press(sent[0], "a")
	if reply.Toast != "Egress to api.example.com:443 allowed by @op. No restart needed." {
		t.Fatalf("reply = %+v", reply)
	}
	rows := e.scope(e.task)
	if len(rows) != 1 || rows[0].Kind != "exact_host" || rows[0].Domain != "api.example.com" || rows[0].Port != 443 || !rows[0].ApprovedByOperator || !strings.Contains(rows[0].Reason, fakeBridgeKind+":7") {
		t.Fatalf("scope = %+v", rows)
	}
	// The scope the sandbox reads on its next exec, without a restart.
	info, err := taskSandboxRunInfoChecked(e.pg, e.s.m.dir, e.task.ID)
	if err != nil || !slices.Equal(info.ScopeDomains, []string{"=api.example.com:443"}) || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("sandbox scope = %v %v %v", info.ScopeDomains, info.ScopeCIDRs, err)
	}
	if got := e.approvals(e.task); len(got) != 1 || !strings.HasPrefix(got[0], "egress to ") || !strings.Contains(got[0], "api.example.com:443 was allowed") {
		t.Fatalf("planner approvals = %q", got)
	}
	// The other chat's copy is closed, and nothing is asked again.
	if again := e.tick(); len(again) != 0 {
		t.Fatalf("asked again after the grant: %+v", again)
	}
	if edit := e.fake.edits[sent[1].messageID]; !strings.HasSuffix(edit, "Egress approved elsewhere.") {
		t.Fatalf("edit of the other copy = %q", edit)
	}
	// Revoked and refused again: that is a new question.
	if ok, err := e.s.m.Assets().DeleteTaskScope(e.taskID(e.task), rows[0].ID); err != nil || !ok {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	if again := e.tick(); len(again) != 2 {
		t.Fatalf("after a revoke sent %+v", again)
	}
	if again := e.tick(); len(again) != 0 {
		t.Fatalf("the old grant closed the new prompts: %+v", again)
	}
}

// An agent waiting on its own scope request hears that the request was approved.
func TestChatBridgeEgressPromptAllowPromotesAgentRequest(t *testing.T) {
	e := newEgressChat(t)
	if _, err := e.s.m.Assets().AddAgentScopeWithPort(e.taskID(e.task), "exact_host", "api.example.com", 443, "needs the API", "agent"); err != nil {
		t.Fatal(err)
	}
	e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
	e.press(e.tickOne(), "a")
	if got := e.approvals(e.task); len(got) != 1 || !strings.HasPrefix(got[0], "scope request for ") {
		t.Fatalf("planner approvals = %q", got)
	}
	if rows := e.scope(e.task); len(rows) != 1 || !rows[0].ApprovedByOperator {
		t.Fatalf("scope = %+v", rows)
	}
}

func TestChatBridgeEgressPromptDismiss(t *testing.T) {
	e := newEgressChat(t)
	e.bridge([]string{"100", "200"}, nil)
	e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
	sent := e.tick()
	if len(sent) != 2 {
		t.Fatalf("sent = %+v", sent)
	}
	if reply := e.press(sent[0], "x"); !strings.HasPrefix(reply.Toast, "Dismissed by @op.") {
		t.Fatalf("reply = %+v", reply)
	}
	for range 3 {
		e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
		if again := e.tick(); len(again) != 0 {
			t.Fatalf("asked again after Dismiss: %+v", again)
		}
	}
	if edit := e.fake.edits[sent[1].messageID]; !strings.HasSuffix(edit, "Dismissed in another chat.") {
		t.Fatalf("edit of the other copy = %q", edit)
	}
	if rows := e.scope(e.task); len(rows) != 0 {
		t.Fatalf("scope = %+v", rows)
	}
}

func TestChatBridgeEgressPromptPrivateAndMetadata(t *testing.T) {
	e := newEgressChat(t)
	now := time.Now()
	e.deny(e.task, egressEntry("169.254.169.254", 80, "deny", now), egressEntry("127.0.0.1", 8080, "deny", now), egressEntry("localhost", 8080, "deny", now))
	if sent := e.tick(); len(sent) != 0 {
		t.Fatalf("asked about an address the sandbox never opens: %+v", sent)
	}
	resolved := egressEntry("intranet.example.com", 443, "deny", now)
	resolved.ResolvedIP = "192.168.1.9"
	e.deny(e.task, egressEntry("10.0.0.5", 22, "deny", now), resolved, egressEntry("noport.example.com", 0, "deny", now))
	sent := e.tick()
	if len(sent) != 3 {
		t.Fatalf("sent = %+v", sent)
	}
	for _, msg := range sent {
		wantButtons(t, msg, []string{"Dismiss"})
		if reply := e.press(msg, "a"); !strings.Contains(reply.Toast, "no longer works") {
			t.Fatalf("forged allow = %+v", reply)
		}
		if reply := e.press(msg, "x"); !strings.HasPrefix(reply.Toast, "Dismissed by @op.") {
			t.Fatalf("dismiss after a forged press = %+v", reply)
		}
	}
	if rows := e.scope(e.task); len(rows) != 0 {
		t.Fatalf("scope = %+v", rows)
	}
}

func TestChatBridgeEgressPromptPressRechecks(t *testing.T) {
	t.Run("block rule", func(t *testing.T) {
		e := newEgressChat(t)
		e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
		msg := e.tickOne()
		e.block("exact_domain", "api.example.com")
		if reply := e.press(msg, "a"); !strings.HasPrefix(reply.Toast, "Could not allow from chat: A block rule covers this destination.") {
			t.Fatalf("reply = %+v", reply)
		}
		if rows := e.scope(e.task); len(rows) != 0 {
			t.Fatalf("scope = %+v", rows)
		}
		if sent := e.tick(); len(sent) != 0 {
			t.Fatalf("asked again: %+v", sent)
		}
	})
	t.Run("the name now resolves to a private address", func(t *testing.T) {
		e := newEgressChat(t)
		e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
		msg := e.tickOne()
		moved := egressEntry("api.example.com", 443, "deny", time.Now())
		moved.ResolvedIP = "10.0.0.5"
		e.deny(e.task, moved)
		e.tick()
		if reply := e.press(msg, "a"); !strings.Contains(reply.Toast, "private or local address") || len(e.scope(e.task)) != 0 {
			t.Fatalf("reply = %+v, scope %+v", reply, e.scope(e.task))
		}
	})
	t.Run("removed user", func(t *testing.T) {
		e := newEgressChat(t)
		e.bridge([]string{"-100"}, []string{"7"})
		e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
		msg := e.tickOne()
		e.bridge([]string{"-100"}, []string{"8"})
		if reply := e.press(msg, "a"); !strings.Contains(reply.Toast, "no longer works") || len(e.scope(e.task)) != 0 {
			t.Fatalf("reply = %+v, scope %+v", reply, e.scope(e.task))
		}
		// The button was not spent: a user who is allowed can still use it.
		e.bridge([]string{"-100"}, []string{"7"})
		if reply := e.press(msg, "a"); !strings.Contains(reply.Toast, "allowed by @op") {
			t.Fatalf("reply for a current user = %+v", reply)
		}
	})
	t.Run("finished task", func(t *testing.T) {
		e := newEgressChat(t)
		e.deny(e.task, egressEntry("api.example.com", 443, "deny", time.Now()))
		msg := e.tickOne()
		e.task.updateLifecycle(func(st *taskLifecycleState) { st.Status = "done" })
		if reply := e.press(msg, "a"); reply.Toast != "The task is no longer active." || len(e.scope(e.task)) != 0 {
			t.Fatalf("reply = %+v, scope %+v", reply, e.scope(e.task))
		}
	})
}

func TestChatBridgeEgressPromptClose(t *testing.T) {
	e := newEgressChat(t)
	now := time.Now()
	e.deny(e.task, egressEntry("web.example.com", 443, "deny", now), egressEntry("expired.example.com", 443, "deny", now))
	ids := map[string]string{}
	for _, msg := range e.tick() {
		for _, host := range []string{"web.example.com", "expired.example.com"} {
			if strings.Contains(msg.text, host) {
				ids[host] = msg.messageID
			}
		}
	}
	if len(ids) != 2 {
		t.Fatalf("prompts = %v", ids)
	}
	e.exec(`UPDATE chat_bridge_egress_prompts SET expires_at=NOW()-INTERVAL '1 second' WHERE host='expired.example.com' AND task_id=$1`, e.taskID(e.task))
	if _, err := e.s.m.Assets().AddOperatorScopeWithPort(e.taskID(e.task), "exact_host", "web.example.com", 443, "approved in ARTEX"); err != nil {
		t.Fatal(err)
	}
	if sent := e.tick(); len(sent) != 0 {
		t.Fatalf("asked again: %+v", sent)
	}
	if edit := e.fake.edits[ids["expired.example.com"]]; !strings.HasSuffix(edit, "The buttons expired. Approve in ARTEX.") {
		t.Errorf("expired edit = %q", edit)
	}
	if edit := e.fake.edits[ids["web.example.com"]]; !strings.HasSuffix(edit, "Egress approved elsewhere.") {
		t.Errorf("granted edit = %q", edit)
	}

	e.deny(e.task, egressEntry("ended.example.com", 443, "deny", time.Now()))
	msg := e.tickOne()
	e.exec(`UPDATE tasks SET status='done' WHERE id=$1`, e.taskID(e.task))
	// The live handle still says running here. No prompt may be sent for it,
	// or it would be closed and sent again on every round.
	for range 3 {
		if sent := e.tick(); len(sent) != 0 {
			t.Fatalf("asked about a finished task: %+v", sent)
		}
	}
	if edit := e.fake.edits[msg.messageID]; !strings.HasSuffix(edit, "The task ended.") {
		t.Errorf("ended edit = %q", edit)
	}
}

func TestChatBridgeEgressPromptGlobal(t *testing.T) {
	e := newEgressChat(t)
	other := e.secondTask()
	for _, task := range []*Task{e.task, other} {
		e.deny(task, egressEntry("api.example.com", 443, "deny", time.Now()))
	}
	e.s.sandboxMode = sandbox.ModeOff
	if sent := e.tick(); len(sent) != 0 {
		t.Fatalf("asked with the sandbox off: %+v", sent)
	}
	e.s.sandboxMode = sandbox.ModeRequired
	sent := e.tick()
	if len(sent) != 2 {
		t.Fatalf("sent = %+v", sent)
	}
	all := sent[0].text + sent[1].text
	if !strings.Contains(all, "task #"+e.task.ID+" · ") || !strings.Contains(all, "task #"+other.ID+" · ") {
		t.Fatalf("prompts = %+v", sent)
	}
	// Allowing one task opens nothing for the other.
	e.press(sent[0], "a")
	if len(e.scope(e.task))+len(e.scope(other)) != 1 {
		t.Fatalf("scopes = %+v / %+v", e.scope(e.task), e.scope(other))
	}
}
