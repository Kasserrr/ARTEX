package db

import (
	"context"
	"testing"
	"time"
)

func egressPromptFixture(t *testing.T, kind string) (*DB, *ChatBridge, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	br, err := d.SaveChatBridge(context.Background(), &ChatBridge{Kind: kind, Enabled: true, AllowedChats: []string{"100", "200"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("chat bridge egress prompts", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, br, task
}

func TestChatBridgeEgressPromptLifecycle(t *testing.T) {
	const kind = "t-bridge-egress"
	d, br, task := egressPromptFixture(t, kind)
	ctx := context.Background()
	create := func(hash string, expires time.Time) (int64, bool) {
		t.Helper()
		id, created, err := d.CreateChatBridgeEgressPrompt(ctx, kind, "100", task.ID, "api.example.com", 443, hash, "Egress blocked", expires)
		if err != nil {
			t.Fatal(err)
		}
		return id, created
	}
	use := func(chat, msg, hash string, version int64) *ChatBridgeEgressPrompt {
		t.Helper()
		p, err := d.UseChatBridgeEgressPrompt(ctx, kind, chat, msg, []string{hash}, "telegram:7", EgressPromptAllowing, version)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	id, created := create("eg-hash-1", time.Now().Add(time.Hour))
	if !created {
		t.Fatal("first create reported an existing prompt")
	}
	if _, created := create("eg-hash-2", time.Now().Add(time.Hour)); created {
		t.Fatal("a chat has two open prompts for one destination")
	}
	if p := use("100", "", "eg-hash-1", br.ConfigVersion); p != nil {
		t.Fatalf("press before the message id is known = %+v", p)
	}
	if err := d.SetChatBridgeEgressPromptMessage(ctx, id, "555"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, chat, msg, hash string
		version               int64
	}{
		{"another chat", "200", "555", "eg-hash-1", br.ConfigVersion},
		{"another message", "100", "556", "eg-hash-1", br.ConfigVersion},
		{"another nonce", "100", "555", "eg-hash-x", br.ConfigVersion},
		{"a stale configuration", "100", "555", "eg-hash-1", br.ConfigVersion - 1},
	} {
		if p := use(c.chat, c.msg, c.hash, c.version); p != nil {
			t.Fatalf("press with %s = %+v", c.name, p)
		}
	}
	p := use("100", "555", "eg-hash-1", br.ConfigVersion)
	if p == nil || p.ID != id || p.TaskID != task.ID || p.Host != "api.example.com" || p.Port != 443 || p.MessageText != "Egress blocked" || p.Outcome != EgressPromptAllowing || p.Open {
		t.Fatalf("press = %+v", p)
	}
	if p := use("100", "555", "eg-hash-1", br.ConfigVersion); p != nil {
		t.Fatalf("second press = %+v", p)
	}
	if ok, err := d.CloseChatBridgeEgressPrompt(ctx, id, EgressPromptExpired); err != nil || ok {
		t.Fatalf("close after a press = %v %v", ok, err)
	}
	// Only an unfinished Allow takes an outcome, once.
	for _, outcome := range []string{EgressPromptAllowed, EgressPromptFailed} {
		if err := d.SetChatBridgeEgressPromptOutcome(ctx, id, outcome); err != nil {
			t.Fatal(err)
		}
	}
	state, err := d.ChatBridgeEgressPromptState(ctx, kind, []int64{task.ID}, time.Hour)
	if err != nil || len(state) != 1 || state[0].Outcome != EgressPromptAllowed || state[0].Open || state[0].ClosedBy != "telegram:7" {
		t.Fatalf("state = %+v %v", state, err)
	}

	// Once closed, the same destination can be asked about again. An expired
	// button does not work.
	id2, created := create("eg-hash-3", time.Now().Add(-time.Minute))
	if !created {
		t.Fatal("no new prompt after the first one closed")
	}
	if err := d.SetChatBridgeEgressPromptMessage(ctx, id2, "556"); err != nil {
		t.Fatal(err)
	}
	if p := use("100", "556", "eg-hash-3", br.ConfigVersion); p != nil {
		t.Fatalf("expired press = %+v", p)
	}
	if ok, err := d.CloseChatBridgeEgressPrompt(ctx, id2, EgressPromptExpired); err != nil || !ok {
		t.Fatalf("close = %v %v", ok, err)
	}
	// A closed prompt leaves the state after the cooldown.
	if _, err := d.Exec(`UPDATE chat_bridge_egress_prompts SET created_at=NOW()-INTERVAL '2 hours' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if state, err := d.ChatBridgeEgressPromptState(ctx, kind, []int64{task.ID}, time.Hour); err != nil || len(state) != 0 {
		t.Fatalf("state after the cooldown = %+v %v", state, err)
	}

	// No prompt for a task that ended: it would be closed and sent for ever.
	if _, err := d.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, created := create("eg-hash-4", time.Now().Add(time.Hour)); created {
		t.Fatal("a prompt was created for a finished task")
	}
}

func TestChatBridgeEgressPromptsToClose(t *testing.T) {
	const kind = "t-bridge-egress-close"
	d, br, task := egressPromptFixture(t, kind)
	ctx := context.Background()
	ended, err := d.CreateTask("chat bridge egress prompts, ended", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(ended.ID) })
	prompt := func(chat string, taskID int64, host, msg string, expires time.Duration) int64 {
		t.Helper()
		id, created, err := d.CreateChatBridgeEgressPrompt(ctx, kind, chat, taskID, host, 443, "close-"+chat+host+msg, "text", time.Now().Add(expires))
		if err != nil || !created {
			t.Fatalf("create %s: %v %v", host, created, err)
		}
		if msg != "" {
			if err := d.SetChatBridgeEgressPromptMessage(ctx, id, msg); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	press := func(chat, host, msg, outcome string) {
		t.Helper()
		p, err := d.UseChatBridgeEgressPrompt(ctx, kind, chat, msg, []string{"close-" + chat + host + msg}, "u", outcome, br.ConfigVersion)
		if err != nil || p == nil {
			t.Fatalf("press %s: %+v %v", host, p, err)
		}
	}
	want := map[int64]string{}
	want[prompt("100", task.ID, "unsent.example", "", time.Hour)] = "send-failed"
	if _, err := d.Exec(`UPDATE chat_bridge_egress_prompts SET created_at=NOW()-INTERVAL '3 minutes' WHERE kind=$1`, kind); err != nil {
		t.Fatal(err)
	}
	want[prompt("100", ended.ID, "ended.example", "m1", time.Hour)] = "ended"
	want[prompt("100", task.ID, "expired.example", "m2", -time.Minute)] = "expired"

	prompt("100", task.ID, "dismissed.example", "m3", time.Hour)
	want[prompt("200", task.ID, "dismissed.example", "m4", time.Hour)] = "dismissed"
	press("100", "dismissed.example", "m3", EgressPromptDismissed)

	prompt("100", task.ID, "granted.example", "m5", time.Hour)
	want[prompt("200", task.ID, "granted.example", "m6", time.Hour)] = "granted"
	press("100", "granted.example", "m5", EgressPromptAllowed)

	// Open on purpose: still being sent, still valid, and asked again after an
	// earlier grant (which may have been revoked).
	prompt("100", task.ID, "sending.example", "", time.Hour)
	prompt("100", task.ID, "open.example", "m7", time.Hour)
	prompt("100", task.ID, "again.example", "m8", time.Hour)
	press("100", "again.example", "m8", EgressPromptAllowed)
	prompt("100", task.ID, "again.example", "m9", time.Hour)

	if _, err := d.Exec(`UPDATE tasks SET status='failed' WHERE id=$1`, ended.ID); err != nil {
		t.Fatal(err)
	}
	got, err := d.ChatBridgeEgressPromptsToClose(ctx, kind, 100)
	if err != nil || len(got) != len(want) {
		t.Fatalf("to close = %+v %v, want %v", got, err, want)
	}
	for _, p := range got {
		if want[p.ID] != p.CloseReason {
			t.Errorf("%s in chat %s: reason %q, want %q", p.Host, p.ChatID, p.CloseReason, want[p.ID])
		}
		if ok, err := d.CloseChatBridgeEgressPrompt(ctx, p.ID, p.CloseReason); err != nil || !ok {
			t.Fatalf("close %d = %v %v", p.ID, ok, err)
		}
	}
	if got, err := d.ChatBridgeEgressPromptsToClose(ctx, kind, 100); err != nil || len(got) != 0 {
		t.Fatalf("after close: %+v %v", got, err)
	}
	if open, err := d.ChatBridgeEgressPromptsOpen(ctx, kind, 100); err != nil || len(open) != 3 {
		t.Fatalf("open = %+v %v, want 3", open, err)
	}
}
