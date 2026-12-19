/* SPDX-License-Identifier: MIT
 *
 * P3-FX/wg-batch: the GSO-offload -> plain-retry transition, driven through
 * the real coalescing entry point rather than from a hand-shaped message set.
 *
 * SendTo fills the pooled message buffers with coalesced segments (GSO),
 * then, if the kernel rejects GSO, truncates every message back to Buffers[0]
 * and calls preparePlainMessages to resend the whole original batch without
 * offload. If that path keeps a stale segment or loses a packet, the bytes on
 * the wire are duplicated or missing. The test runs the coalescing pass over
 * mixed sizes and over the 64-datagram GSO group boundary, asserts the
 * concatenation of every coalesced buffer is byte-exact, then applies the
 * same reset + plain preparation the fallback uses and checks every original
 * datagram is present exactly once with no leaked spare-capacity reference.
 *
 * This does not claim a real-kernel EIO/GSO rejection (that branch needs a
 * Linux socket whose NIC/kernel returns the GSO error); it proves the
 * userspace transition's data/slot contract, complementing the existing
 * preparePlainMessages-only tests.
 */

package conn

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

func fxPayload(index, size int) []byte {
	payload := make([]byte, size)
	for offset := range payload {
		payload[offset] = byte(index*37 + offset*11 + 13)
	}
	return payload
}

func fxWireBuffers(payloads [][]byte, offset int) [][]byte {
	buffers := make([][]byte, len(payloads))
	for i, payload := range payloads {
		buf := make([]byte, offset+len(payload))
		for j := 0; j < offset; j++ {
			buf[j] = 0xEE // poison in the encapsulating headroom
		}
		copy(buf[offset:], payload)
		buffers[i] = buf
	}
	return buffers
}

func fxFlatten(t *testing.T, msgs []ipv6.Message, n int) []byte {
	t.Helper()
	var out []byte
	for i := 0; i < n; i++ {
		require.NotEmpty(t, msgs[i].Buffers, "coalesced message %d has no buffers", i)
		for _, buf := range msgs[i].Buffers {
			out = append(out, buf...)
		}
	}
	return out
}

func fxConcat(payloads [][]byte) []byte {
	var out []byte
	for _, payload := range payloads {
		out = append(out, payload...)
	}
	return out
}

func TestFXCoalesceThenPlainFallbackPreservesAllDatagrams(t *testing.T) {
	ua := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	ep := &StdNetEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:51820")}
	const offset = 8

	t.Run("mixed sizes and tail", func(t *testing.T) {
		sizes := []int{1400, 1400, 100, 1400, 1399, 1399, 10, 1400}
		packets := make([][]byte, len(sizes))
		for i, size := range sizes {
			packets[i] = fxPayload(i, size)
		}
		bufs := fxWireBuffers(packets, offset)
		msgs := make([]ipv6.Message, IdealBatchSize)
		for i := range msgs {
			msgs[i].Buffers = make(net.Buffers, 1, 8)
		}
		var gsoSizes []uint16
		n := coalesceMessages(ua, ep, bufs, offset, msgs, func(control *[]byte, gsoSize uint16) {
			gsoSizes = append(gsoSizes, gsoSize)
			setGSOSize(control, gsoSize)
		})
		require.Equal(t, 4, n, "the small tail must close its GSO group, not merge past it")
		require.Equal(t, []uint16{1400, 1400, 1399}, gsoSizes)
		require.True(t, bytes.Equal(fxConcat(packets), fxFlatten(t, msgs, n)),
			"the coalesced buffers must be the exact concatenation of the original datagrams")

		// Exactly the reset SendTo performs when the kernel rejects GSO.
		for i := 0; i < n; i++ {
			clear(msgs[i].Buffers[1:])
			msgs[i].Buffers = msgs[i].Buffers[:1]
		}
		preparePlainMessages(msgs, bufs, offset, ua, ep)
		for i, want := range packets {
			require.Len(t, msgs[i].Buffers, 1, "plain retry message %d must hold exactly one datagram", i)
			require.Equal(t, want, []byte(msgs[i].Buffers[0]), "plain retry datagram %d differs", i)
			for j := 1; j < cap(msgs[i].Buffers); j++ {
				require.Nil(t, msgs[i].Buffers[:cap(msgs[i].Buffers)][j],
					"message %d slot %d still references a packet after the fallback", i, j)
			}
		}
	})

	t.Run("64 datagram GSO group boundary", func(t *testing.T) {
		packets := make([][]byte, 70)
		for i := range packets {
			packets[i] = fxPayload(100+i, 1000)
		}
		bufs := fxWireBuffers(packets, offset)
		msgs := make([]ipv6.Message, IdealBatchSize)
		for i := range msgs {
			msgs[i].Buffers = make(net.Buffers, 1, 8)
		}
		var gsoSizes []uint16
		n := coalesceMessages(ua, ep, bufs, offset, msgs, func(control *[]byte, gsoSize uint16) {
			gsoSizes = append(gsoSizes, gsoSize)
			setGSOSize(control, gsoSize)
		})
		require.Equal(t, 2, n, "70 datagrams at the 64-datagram segment cap are two GSO groups")
		require.Equal(t, []uint16{1000, 1000}, gsoSizes)
		require.Equal(t, 64, len(msgs[0].Buffers))
		require.Equal(t, 6, len(msgs[1].Buffers))
		require.True(t, bytes.Equal(fxConcat(packets), fxFlatten(t, msgs, n)))

		for i := 0; i < n; i++ {
			clear(msgs[i].Buffers[1:])
			msgs[i].Buffers = msgs[i].Buffers[:1]
		}
		preparePlainMessages(msgs, bufs, offset, ua, ep)
		for i, want := range packets {
			require.Len(t, msgs[i].Buffers, 1)
			require.Equal(t, want, []byte(msgs[i].Buffers[0]), "plain retry datagram %d differs", i)
		}
	})
}
