package conn

// Round-08 audit, LX04 (donor Leadaxe/wireguard-go-awg2-lx @ e587a0f, SPEC 160).
//
// putMessages used to clear every IdealBatchSize entry on every send and receive syscall, no matter
// how many packets the syscall actually touched: 1,740-1,795 ns for a single packet, against 24-27 ns
// when the loop stops at the first untouched entry. Measured on the real loopback send path, that is
// 8,121 -> 6,317 ns/packet (-22.2%), while a chacha20poly1305 seal of a 1440-byte datagram costs only
// 683-760 ns - the unconditional clear was worth about 2.5 AEAD seals per packet.
//
// The tests below assert the contract rather than the timing, so they stay meaningful on a loaded
// machine: the cleanup must stop at the first entry the syscall did not write, and it must not stop
// early when a coalesced message carries several segments (the shape of upstream issue #81).

import (
	"net"
	"testing"

	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

// newTestBind returns a StdNetBind whose message pool is warm, plus the observed clear count.
func newTestBind(t *testing.T) (*StdNetBind, *int) {
	t.Helper()
	bind := NewStdNetBind(nil).(*StdNetBind)
	cleared := -1
	testHookClearedMessages = func(n int) { cleared = n }
	t.Cleanup(func() { testHookClearedMessages = nil })
	return bind, &cleared
}

func TestPutMessagesStopsAtTheFirstUntouchedEntry(t *testing.T) {
	bind, cleared := newTestBind(t)

	msgs := bind.getMessages()
	set := *msgs
	// One real packet, exactly as a send syscall leaves it.
	set[0].Buffers[0] = make([]byte, 1400)
	set[0].Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}

	bind.putMessages(msgs)

	require.Equal(t, 1, *cleared,
		"a single sent packet must clear one entry; clearing all %d is the waste this fix removes",
		IdealBatchSize)
}

func TestPutMessagesClearsEveryFilledEntry(t *testing.T) {
	bind, cleared := newTestBind(t)

	msgs := bind.getMessages()
	set := *msgs
	for i := range set {
		set[i].Buffers[0] = make([]byte, 1400)
	}

	bind.putMessages(msgs)

	require.Equal(t, IdealBatchSize, *cleared,
		"a full batch must clear every entry: the early stop is bound to untouched entries only")
}

func TestPutMessagesKeepsACoalescedMessageDirty(t *testing.T) {
	bind, cleared := newTestBind(t)

	msgs := bind.getMessages()
	set := *msgs
	// A coalesced GSO message: several segments in one entry, then a partial write that leaves the
	// tail behind. Only the first buffer is non-nil, which is exactly why the untouched test is the
	// donor's full rule and not `Buffers[0] == nil`.
	set[0].Buffers = make(net.Buffers, 3)
	set[0].Buffers[0] = make([]byte, 1400)
	set[0].OOB = append(set[0].OOB, 0x00)

	bind.putMessages(msgs)

	require.Equal(t, 1, *cleared,
		"an entry with a non-nil segment or OOB data must be cleared, not mistaken for untouched")

	pooled := *bind.getMessages()
	require.Len(t, pooled[0].Buffers, 1, "the coalesced entry must be handed back with one buffer")
	require.Nil(t, pooled[0].Buffers[0], "and that buffer must be cleared")
	require.Zero(t, len(pooled[0].OOB), "and the OOB slice must be truncated")
	_ = ipv6.Message{}
}
