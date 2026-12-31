-- Chat bridge: sandbox egress denials pushed to chats with Allow Egress and
-- Dismiss buttons.
--
-- One row per prompt sent to one chat for one refused destination of a task.
-- nonce_hash is the SHA-256 of the one-time nonce in the buttons' callback
-- data; the nonce itself is never stored. closed_at records when the buttons
-- stopped working, closed_by the user who pressed, and outcome why: allowing
-- (pressed, the grant is being written), allowed, dismissed, refused, failed,
-- granted, expired, ended or send-failed. A dismissed row mutes the
-- destination for the task in every chat.
CREATE TABLE IF NOT EXISTS chat_bridge_egress_prompts (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL REFERENCES chat_bridges(kind) ON DELETE CASCADE,
    chat_id      TEXT NOT NULL,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host         TEXT NOT NULL,
    port         INTEGER NOT NULL DEFAULT 0 CHECK (port >= 0 AND port <= 65535),
    nonce_hash   TEXT NOT NULL UNIQUE,
    message_id   TEXT NOT NULL DEFAULT '',
    message_text TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ NOT NULL,
    closed_at    TIMESTAMPTZ,
    closed_by    TEXT NOT NULL DEFAULT '',
    outcome      TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- At most one open prompt per chat and destination: the dedup key.
CREATE UNIQUE INDEX IF NOT EXISTS chat_bridge_egress_prompts_open_key
    ON chat_bridge_egress_prompts(kind, chat_id, task_id, host, port) WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS chat_bridge_egress_prompts_dest_idx
    ON chat_bridge_egress_prompts(kind, task_id, host, port);
