package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Sandbox egress prompts of the chat bridges (migration
// chat_bridge_egress_prompts): one row per refused destination of a task sent
// to one chat. As with the approval pushes, every function is scoped by the
// bridge kind and the state changes are single statements, so a button press
// and the server closing the same message cannot both win.

// Outcomes of an egress prompt.
const (
	EgressPromptAllowing   = "allowing" // Allow was pressed, the grant is not written yet
	EgressPromptAllowed    = "allowed"
	EgressPromptDismissed  = "dismissed"
	EgressPromptRefused    = "refused"
	EgressPromptFailed     = "failed"
	EgressPromptGranted    = "granted"
	EgressPromptExpired    = "expired"
	EgressPromptEnded      = "ended"
	EgressPromptSendFailed = "send-failed"
)

// ChatBridgeEgressPrompt is one egress prompt sent to one chat.
type ChatBridgeEgressPrompt struct {
	ID          int64
	Kind        string
	ChatID      string
	TaskID      int64
	Host        string
	Port        int // 0 when the denial named no usable port
	MessageID   string
	MessageText string
	ExpiresAt   time.Time
	CreatedAt   time.Time
	Outcome     string
	ClosedBy    string
	Open        bool
	// CloseReason is filled by ChatBridgeEgressPromptsToClose.
	CloseReason string
}

const chatBridgeEgressPromptCols = `p.id, p.kind, p.chat_id, p.task_id, p.host, p.port, p.message_id, p.message_text,
       p.expires_at, p.created_at, p.outcome, p.closed_by, p.closed_at IS NULL`

func (p *ChatBridgeEgressPrompt) dest() []any {
	return []any{&p.ID, &p.Kind, &p.ChatID, &p.TaskID, &p.Host, &p.Port, &p.MessageID, &p.MessageText,
		&p.ExpiresAt, &p.CreatedAt, &p.Outcome, &p.ClosedBy, &p.Open}
}

func (d *DB) chatBridgeEgressPrompts(ctx context.Context, withReason bool, query string, args ...any) ([]ChatBridgeEgressPrompt, error) {
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatBridgeEgressPrompt
	for rows.Next() {
		var p ChatBridgeEgressPrompt
		dest := p.dest()
		if withReason {
			dest = append(dest, &p.CloseReason)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ChatBridgeEgressPromptState lists the prompts of taskIDs that can suppress a
// new one, oldest first: the open and the dismissed ones, and those closed
// otherwise that were created within cooldown.
func (d *DB) ChatBridgeEgressPromptState(ctx context.Context, kind string, taskIDs []int64, cooldown time.Duration) ([]ChatBridgeEgressPrompt, error) {
	if len(taskIDs) == 0 {
		return nil, nil
	}
	ids, err := json.Marshal(taskIDs)
	if err != nil {
		return nil, err
	}
	return d.chatBridgeEgressPrompts(ctx, false, `
SELECT `+chatBridgeEgressPromptCols+`
FROM chat_bridge_egress_prompts p
WHERE p.kind=$1 AND p.task_id IN (SELECT jsonb_array_elements_text($2::jsonb)::bigint)
  AND (p.closed_at IS NULL OR p.outcome='dismissed' OR p.created_at > NOW() - make_interval(secs => $3))
ORDER BY p.id`, kind, string(ids), cooldown.Seconds())
}

// CreateChatBridgeEgressPrompt records a prompt before it is sent. created is
// false when the chat already has an open prompt for the destination, so a
// second pusher (or a restart) cannot send it twice, and when the task is not
// active: ChatBridgeEgressPromptsToClose would end such a prompt at once, and
// the next round would send it again.
func (d *DB) CreateChatBridgeEgressPrompt(ctx context.Context, kind, chatID string, taskID int64, host string, port int, nonceHash, text string, expires time.Time) (id int64, created bool, err error) {
	err = d.QueryRowContext(ctx, `
INSERT INTO chat_bridge_egress_prompts(kind, chat_id, task_id, host, port, nonce_hash, message_text, expires_at)
SELECT $1, $2, t.id, $4, $5, $6, $7, $8 FROM tasks t
WHERE t.id=$3 AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed','timeout')
ON CONFLICT (kind, chat_id, task_id, host, port) WHERE closed_at IS NULL DO NOTHING
RETURNING id`, kind, chatID, taskID, host, port, nonceHash, text, expires).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// SetChatBridgeEgressPromptMessage stores the chat app's id of the sent message.
func (d *DB) SetChatBridgeEgressPromptMessage(ctx context.Context, id int64, messageID string) error {
	_, err := d.ExecContext(ctx, `UPDATE chat_bridge_egress_prompts SET message_id=$2 WHERE id=$1`, id, messageID)
	return err
}

// UseChatBridgeEgressPrompt spends the nonce of a button press, under the same
// conditions as UseChatBridgeApprovalHashes: once, for the chat and message the
// buttons were sent to, before they expire, while the bridge is enabled and its
// configuration is the one the caller read. It returns nil when the press does
// not count, and leaves the row open.
func (d *DB) UseChatBridgeEgressPrompt(ctx context.Context, kind, chatID, messageID string, nonceHashes []string, by, outcome string, configVersion int64) (*ChatBridgeEgressPrompt, error) {
	if len(nonceHashes) == 0 {
		return nil, nil
	}
	hashes, err := json.Marshal(nonceHashes)
	if err != nil {
		return nil, err
	}
	var p ChatBridgeEgressPrompt
	err = d.QueryRowContext(ctx, `
UPDATE chat_bridge_egress_prompts p SET closed_at=NOW(), closed_by=$5, outcome=$7
FROM chat_bridges b
WHERE p.kind=$1 AND b.kind=p.kind AND b.config_version=$6 AND b.enabled
  AND p.chat_id=$2 AND p.message_id=$3 AND p.message_id<>''
  AND p.nonce_hash IN (SELECT jsonb_array_elements_text($4::jsonb))
  AND p.closed_at IS NULL AND p.expires_at > NOW()
RETURNING `+chatBridgeEgressPromptCols,
		kind, chatID, messageID, string(hashes), by, configVersion, outcome).Scan(p.dest()...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// SetChatBridgeEgressPromptOutcome records how a pressed Allow ended. Only a
// row still in EgressPromptAllowing changes.
func (d *DB) SetChatBridgeEgressPromptOutcome(ctx context.Context, id int64, outcome string) error {
	_, err := d.ExecContext(ctx, `UPDATE chat_bridge_egress_prompts SET outcome=$2 WHERE id=$1 AND outcome='allowing'`, id, outcome)
	return err
}

// ChatBridgeEgressPromptsToClose lists open prompts whose buttons should stop
// working, with the reason: the send never completed, the task ended, another
// chat dismissed or allowed the destination, or the buttons expired. An allowed
// prompt counts only when it was pressed after this one was created: an older
// grant may have been revoked since, and then this prompt is a new question.
func (d *DB) ChatBridgeEgressPromptsToClose(ctx context.Context, kind string, limit int) ([]ChatBridgeEgressPrompt, error) {
	return d.chatBridgeEgressPrompts(ctx, true, `
SELECT * FROM (
SELECT `+chatBridgeEgressPromptCols+`,
       CASE
         WHEN p.message_id='' AND p.created_at < NOW() - INTERVAL '2 minutes' THEN 'send-failed'
         WHEN t.deleted_at IS NOT NULL OR t.archived_at IS NOT NULL OR t.status IN ('done','failed','timeout') THEN 'ended'
         WHEN EXISTS (SELECT 1 FROM chat_bridge_egress_prompts o
                      WHERE o.kind=p.kind AND o.task_id=p.task_id AND o.host=p.host AND o.port=p.port
                        AND o.outcome='dismissed') THEN 'dismissed'
         WHEN EXISTS (SELECT 1 FROM chat_bridge_egress_prompts o
                      WHERE o.kind=p.kind AND o.task_id=p.task_id AND o.host=p.host AND o.port=p.port
                        AND o.outcome='allowed' AND o.closed_at >= p.created_at) THEN 'granted'
         WHEN p.expires_at <= NOW() THEN 'expired'
         ELSE ''
       END AS close_reason
FROM chat_bridge_egress_prompts p
JOIN tasks t ON t.id = p.task_id
WHERE p.kind=$1 AND p.closed_at IS NULL) q
WHERE close_reason <> ''
ORDER BY id
LIMIT $2`, kind, limit)
}

// ChatBridgeEgressPromptsOpen lists the open prompts of a bridge, oldest first.
func (d *DB) ChatBridgeEgressPromptsOpen(ctx context.Context, kind string, limit int) ([]ChatBridgeEgressPrompt, error) {
	return d.chatBridgeEgressPrompts(ctx, false, `
SELECT `+chatBridgeEgressPromptCols+`
FROM chat_bridge_egress_prompts p
WHERE p.kind=$1 AND p.closed_at IS NULL
ORDER BY p.id
LIMIT $2`, kind, limit)
}

// CloseChatBridgeEgressPrompt closes the buttons of a prompt. It reports
// whether this call closed them; false means a press or another closer was
// first.
func (d *DB) CloseChatBridgeEgressPrompt(ctx context.Context, id int64, outcome string) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE chat_bridge_egress_prompts SET closed_at=NOW(), closed_by=$2, outcome=$2 WHERE id=$1 AND closed_at IS NULL`, id, outcome)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
