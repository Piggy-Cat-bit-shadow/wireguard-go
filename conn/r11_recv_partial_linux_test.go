//go:build linux

/* SPDX-License-Identifier: MIT
 *
 * Round 11 native data plane: same partial-success chain as the GSO send fix,
 * now on recvmmsg. x/net ReadBatch/sendmmsg style syscalls can return a
 * positive message count together with an error. receiveIP used to discard
 * the already-filled messages on any ReadBatch error instead of handing the
 * valid prefix to RoutineReceiveIncoming (which now processes count before
 * handling a non-nil error).
 */

package conn

import (
	"net"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

type r11PartialRecvSocket struct {
	filled bool
	count  int
	err    error
}

func (s *r11PartialRecvSocket) ReadBatch(msgs []ipv6.Message, flags int) (int, error) {
	if s.filled {
		return 0, net.ErrClosed
	}
	s.filled = true
	copy(msgs[0].Buffers[0], []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x7A})
	msgs[0].N = 5
	msgs[0].NN = 0
	msgs[0].Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	return s.count, s.err
}

func (s *r11PartialRecvSocket) WriteBatch(msgs []ipv6.Message, flags int) (int, error) {
	return len(msgs), nil
}

func TestR11PartialReadBatchKeepsValidPrefixWithError(t *testing.T) {
	bind := NewStdNetBind(nil).(*StdNetBind)
	fake := &r11PartialRecvSocket{count: 1, err: &net.OpError{Op: "read", Net: "udp", Err: syscall.EIO}}
	sock := &stdNetSocket{pc: fake, messagePool: &bind.messagePool}
	slab := make([]byte, 2*maxDatagramSize)
	packets := make([]ReceivedPacket, 8)
	n, err := sock.receiveIP(slab, packets)
	require.Error(t, err)
	require.ErrorIs(t, err, syscall.EIO, "ReadBatch's error must still reach the receiver after the valid prefix")
	require.Equal(t, 1, n, "the message accepted before the recvmmsg error must not be discarded")
	require.Equal(t, 5, packets[0].Size)
	require.Equal(t, 0, packets[0].Offset)
	require.Equal(t, []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x7A}, packets[0].Bytes(slab))
	endpoint := packets[0].Endpoint.(*StdNetEndpoint).AddrPort
	require.Equal(t, uint16(51820), endpoint.Port())
	require.Equal(t, netip.MustParseAddr("127.0.0.1"), endpoint.Addr().Unmap())
}

func TestR11NegativeReadBatchCountIsAnErrorNotASlice(t *testing.T) {
	bind := NewStdNetBind(nil).(*StdNetBind)
	// x/net's Linux ReadBatch returns the raw recvmmsg result: -1 with errno
	// on a syscall error. receiveIP must not slice msgs[:-1].
	fake := &r11PartialRecvSocket{count: -1, err: &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}}
	sock := &stdNetSocket{pc: fake, messagePool: &bind.messagePool}
	n, err := sock.receiveIP(make([]byte, 2*maxDatagramSize), make([]ReceivedPacket, 8))
	require.Zero(t, n)
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
}
