package conn

// Round-08 audit, LX04 (donor Leadaxe/wireguard-go-awg2-lx @ e587a0f, SPEC 160).
//
// The original fix stopped putMessages at the first batch entry the syscall had not written,
// instead of clearing every IdealBatchSize entry on every send and receive syscall (1,740-1,795 ns
// vs 24-27 ns for a single packet: 8,121 -> 6,317 ns/packet, -22.2% on the real loopback send
// path, while a chacha20poly1305 seal of a 1440-byte datagram costs 683-760 ns).
//
// Upstream's messagePool carries the same contract structurally: the caller passes usedMsgs and the
// cleanup touches exactly those entries. These tests pin the contract that made the optimisation
// safe - untouched entries must not be reset, and a coalesced entry (several buffers, partial
// write) must have all of its segments cleared when it is reset - against the representation the
// merge left in place. They assert the contract, not the timing, so they stay meaningful on a
// loaded machine.

import (
	"net"
	"testing"

	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

// newTestBind returns a StdNetBind whose message pool is warm.
func newTestBind(t *testing.T) *StdNetBind {
	t.Helper()
	return NewStdNetBind(nil).(*StdNetBind)
}

func TestPutMessagesResetsOnlyUsedEntries(t *testing.T) {
	bind := newTestBind(t)

	msgs := bind.messagePool.getMessages()
	set := *msgs
	// Two sent packets, then an entry the syscall never touched.
	set[0].Buffers[0] = make([]byte, 1400)
	set[0].Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	set[1].Buffers[0] = make([]byte, 1400)
	set[1].Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	set[2].Buffers[0] = make([]byte, 1400)

	bind.messagePool.putMessages(msgs, 2)

	require.Nil(t, set[0].Buffers[0], "a sent entry must be cleared")
	require.Nil(t, set[1].Buffers[0], "a sent entry must be cleared")
	require.NotNil(t, set[2].Buffers[0],
		"an entry beyond usedMsgs was not written by the syscall and must not be reset")

	// Hand the batch back so the pool test does not leak a dirty slice.
	bind.messagePool.putMessages(msgs, 0)
}

func TestPutMessagesClearsEveryFilledEntryOfABatch(t *testing.T) {
	bind := newTestBind(t)

	msgs := bind.messagePool.getMessages()
	set := *msgs
	for i := range set {
		set[i].Buffers[0] = make([]byte, 1400)
	}

	bind.messagePool.putMessages(msgs, len(set))

	for i := range set {
		require.Nil(t, set[i].Buffers[0], "a full batch must clear every entry")
	}
}

func TestPutMessagesKeepsACoalescedMessageClean(t *testing.T) {
	bind := newTestBind(t)

	msgs := bind.messagePool.getMessages()
	set := *msgs
	// A coalesced GSO message: several segments in one entry, then a partial write that leaves the
	// tail behind. Resetting only Buffers[0] would keep the tail segments alive and hand a message
	// with a stale buffer list back to the sender.
	set[0].Buffers = make(net.Buffers, 3)
	set[0].Buffers[0] = make([]byte, 1400)
	set[0].Buffers[1] = make([]byte, 1400)
	set[0].Buffers[2] = make([]byte, 1400)
	set[0].OOB = append(set[0].OOB, 0x00)

	bind.messagePool.putMessages(msgs, 1)

	require.Len(t, set[0].Buffers, 1, "the coalesced entry must be handed back with one buffer")
	require.Nil(t, set[0].Buffers[0], "and that buffer must be cleared")
	require.Zero(t, len(set[0].OOB), "and the OOB slice must be truncated")
	_ = ipv6.Message{}
}
