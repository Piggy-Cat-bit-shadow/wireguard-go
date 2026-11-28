package device

// LX02 step 2: a small packet is copied into a compact buffer and the big slot returns to the pool
// immediately. Two things must hold, and only one of them is about memory:
//
//  1. the GATING is B lane's condition - only a target whose MaxMessageSize exceeds 2048 wastes a slot
//     worth copying out of, and only packets well under the slot are worth the ~15 ns;
//  2. the DATA is unchanged.
//
// Evidence boundary, stated because it is easy to overclaim here: MaxMessageSize is per target - 65,535 on
// the default and Android builds, 2,016 on Windows and 1,700 on iOS - so on THIS host the compact branch is
// compiled but never taken. The AmneziaWG end-to-end suite that passes here exercises the slot-in-place
// path only. It proves the change did not disturb the existing path; it does NOT prove the compact copy is
// byte-exact, and that proof needs a Linux or Android run of the same suite:
// BLOCKED_BY_ENVIRONMENT on Windows.
//
// These tests pin (1) directly and the copy arithmetic in isolation; (2) awaits that run.

import (
	"testing"
)

func TestCompactEligibilityFollowsTheSlotSize(t *testing.T) {
	if MaxMessageSize <= 2048 {
		// Windows (2016) and iOS (1700) keep the slot-in-place path: nothing may be eligible here.
		for _, size := range []int{1, 64, 1400, 2048} {
			if lx02CompactEligible(size) {
				t.Fatalf("a %d-byte packet must not take the compact path on a %d-byte slot", size, MaxMessageSize)
			}
		}
		return
	}
	// The default and Android builds have a 65,535-byte slot, so small packets are eligible...
	if !lx02CompactEligible(1400) {
		t.Fatal("a 1400-byte packet must take the compact path on a large slot")
	}
	// ...but a packet using a large share of the slot is not: the copy would cost more than it saves.
	if lx02CompactEligible(MaxMessageSize) {
		t.Fatal("a full-slot packet must not be copied")
	}
	if lx02CompactEligible(lx02CompactThreshold + 1) {
		t.Fatal("the threshold must be exclusive")
	}
	if !lx02CompactEligible(lx02CompactThreshold) {
		t.Fatal("a packet exactly at the threshold is still worth compacting")
	}
	if lx02CompactEligible(0) || lx02CompactEligible(-1) {
		t.Fatal("a non-positive size is never eligible")
	}
}

// TestTheCompactPathKeepsPayloadBytes is a direct check of the copy the receive loop performs.
func TestTheCompactPathKeepsPayloadBytes(t *testing.T) {
	slot := &[MaxMessageSize]byte{}
	for i := 0; i < 512; i++ {
		slot[i] = byte(i)
	}
	size := 512

	compact := make([]byte, size)
	copy(compact, slot[:size])

	for i := 0; i < size; i++ {
		if compact[i] != byte(i) {
			t.Fatalf("byte %d differs: %d != %d", i, compact[i], byte(i))
		}
	}
	if len(compact) != size {
		t.Fatalf("a compact buffer must be exactly the packet length, got %d for %d", len(compact), size)
	}
}
