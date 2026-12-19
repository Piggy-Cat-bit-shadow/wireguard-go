/* SPDX-License-Identifier: MIT
 *
 * lx: SPEC 041 — a give-up self-heal must not claim a socket reopen for a device that is already
 * down. Device.BindUpdate() returns nil without opening anything while !isUp (the endpoint took
 * the device down because its own bind failed, or an idle suspend did so), so scheduling the
 * self-heal anyway would log success, spend the shared 90s debounce window, and leave the
 * endpoint's own failure state as the only truth. The consumer's recovery owns down -> up.
 */

package device

import (
	"testing"
	"time"
)

func TestGiveUpSelfHealOnDownDeviceDoesNotClaimOrConsumeWindow(t *testing.T) {
	pair := newGiveUpPair(t, false)
	peer := peerOf(t, pair.devA, pair.pkB)

	opensBefore := pair.bindA.openCount()
	if err := pair.devA.Down(); err != nil {
		t.Fatalf("Down: %v", err)
	}
	pair.devA.giveUpRebind.last.Store(0)

	// Drive the give-up branch exactly as an exhausted retry cycle does. The peer is stopped by
	// Down, but the timer callback and this direct drive reach handleHandshakeGiveUp regardless.
	peer.timers.handshakeAttempts.Store(MaxTimerHandshakes + 1)
	expiredRetransmitHandshake(peer)

	// A wrongly scheduled self-heal runs in a goroutine; give it time to reach BindUpdate.
	time.Sleep(200 * time.Millisecond)
	if got := pair.bindA.openCount(); got != opensBefore {
		t.Fatalf("a down device reopened its bind: %d opens, want %d", got, opensBefore)
	}
	if got := pair.devA.giveUpRebind.last.Load(); got != 0 {
		t.Fatalf("a self-heal refused by the down device consumed the debounce window: last=%d, want 0", got)
	}

	// Positive control: after the device is brought back up, the same stale session must still
	// earn its immediate self-heal. This is what the consumed window above would suppress.
	if err := pair.devA.Up(); err != nil {
		t.Fatalf("Up: %v", err)
	}
	opensAfterUp := pair.bindA.openCount()
	if opensAfterUp <= opensBefore {
		t.Fatalf("Up did not reopen the bind: opens=%d, before=%d", opensAfterUp, opensBefore)
	}
	if !pair.devA.RebindIfSessionStale() {
		t.Fatal("the down-trigger consumed the shared window: the up-device stale nudge was refused")
	}
	deadline := time.Now().Add(3 * time.Second)
	for pair.bindA.openCount() <= opensAfterUp && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := pair.bindA.openCount(); got <= opensAfterUp {
		t.Fatalf("up-device self-heal did not reopen the bind: %d opens, want more than %d", got, opensAfterUp)
	}
}
