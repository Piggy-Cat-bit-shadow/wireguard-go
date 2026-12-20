/* SPDX-License-Identifier: MIT
 *
 * Round 9 native data plane: fillReceivedPackets is the only in-tree producer
 * of a (n>0, err!=nil) ReceiveFunc result. When one UDP_GRO datagram splits
 * into more segments than the caller's packets slice can describe, it returns
 * the already-filled prefix together with io.ErrShortBuffer. The receiver fix
 * (device/r9_partial_receive_test.go) depends on this exact shape.
 */

package conn

import (
	"io"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

func TestR9FillReceivedPacketsReturnsPartialPrefixWithShortBuffer(t *testing.T) {
	msgs := make([]ipv6.Message, 1)
	msgs[0].N = 1000
	msgs[0].NN = 0
	msgs[0].Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	packets := make([]ReceivedPacket, 8)
	n, err := fillReceivedPackets(msgs, 65535, packets, true, func([]byte) (int, error) {
		return 100, nil // 1000 bytes / 100-byte GSO size = 10 segments > 8
	})
	require.ErrorIs(t, err, io.ErrShortBuffer)
	require.Equal(t, 8, n, "the packets slice is filled completely before the overflow is reported")
	for i := 0; i < n; i++ {
		require.Equal(t, i*100, packets[i].Offset)
		require.Equal(t, 100, packets[i].Size)
		endpoint := packets[i].Endpoint.(*StdNetEndpoint).AddrPort
		require.Equal(t, uint16(51820), endpoint.Port())
		require.Equal(t, netip.MustParseAddr("127.0.0.1"), endpoint.Addr().Unmap())
	}
}
