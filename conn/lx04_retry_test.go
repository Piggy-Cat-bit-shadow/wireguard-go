package conn

// Round-08 review, R1-02. When UDP GSO is disabled mid-send the code retries the same message set as
// plain datagrams. The offload attempt had filled each coalesced message's Buffers with one entry per
// segment, so the retry has to truncate that list: keeping only Buffers[0] in place leaves the tail
// segments to go out again, which is duplicated payload on the wire.
//
// The tests drive preparePlainMessages directly, because the alternative is provoking a real EIO from
// the kernel to reach the branch - and a test that depends on that is neither deterministic nor
// portable.

import (
	"net"
	"testing"

	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

func TestPlainRetryDropsTheCoalescedSegments(t *testing.T) {
	// Two packets, as the sender sees them before coalescing.
	packets := [][]byte{
		make([]byte, 1400),
		make([]byte, 1400),
	}
	for i := range packets {
		for j := range packets[i] {
			packets[i][j] = byte(i + 1)
		}
	}

	// The message set as coalesceMessages leaves it: message 0 carries both packets as two segments,
	// message 1 still holds a stale segment from a previous use.
	msgs := make([]ipv6.Message, IdealBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make(net.Buffers, 1)
	}
	msgs[0].Buffers = net.Buffers{packets[0], packets[1]}
	msgs[1].Buffers = net.Buffers{packets[1], packets[0]}

	ua := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	preparePlainMessages(msgs, packets, 0, ua, nil)

	require.Len(t, msgs[0].Buffers, 1,
		"the retried message must carry exactly its own packet, not the coalesced tail")
	require.Equal(t, packets[0], []byte(msgs[0].Buffers[0]))
	require.Len(t, msgs[1].Buffers, 1,
		"a stale segment from an earlier coalescing must not survive the retry")
	require.Equal(t, packets[1], []byte(msgs[1].Buffers[0]))
}

func TestPlainRetryKeepsOnePacketPerMessage(t *testing.T) {
	packets := [][]byte{make([]byte, 100), make([]byte, 200), make([]byte, 300)}
	msgs := make([]ipv6.Message, IdealBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make(net.Buffers, 1)
	}

	preparePlainMessages(msgs, packets, 8, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil)

	for i := range packets {
		require.Len(t, msgs[i].Buffers, 1)
		require.Len(t, msgs[i].Buffers[0], len(packets[i])-8, "the offset must be applied per packet")
	}
}
