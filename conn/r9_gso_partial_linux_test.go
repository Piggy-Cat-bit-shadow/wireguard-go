//go:build linux

/* SPDX-License-Identifier: MIT
 *
 * Round 9 native data plane: a UDP GSO batch can partially succeed before the
 * kernel rejects a later GSO segment with EIO. sendmmsg returns the number of
 * messages already sent together with the error. SendTo then disables GSO and
 * retries the batch without offload; retrying ALL original datagrams duplicates
 * those that were already accepted.
 *
 * The fake batchWriter below is the fault-injection seam at the exact syscall
 * adapter (stdNetSocket.pc). It accepts the first coalesced message (a plain
 * one-datagram group) and returns (1, EIO) on the second (the GSO group), the
 * shape a NIC without TX checksum offload produces after accepting an earlier
 * non-GSO message. The original datagrams are distinct and sized so coalescing
 * produces exactly those two messages.
 */

package conn

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

type r9PartialGSOBatchWriter struct {
	t        *testing.T
	calls    int
	sent     [][]byte
	gsoGroup bool
}

func (w *r9PartialGSOBatchWriter) ReadBatch([]ipv6.Message, int) (int, error) {
	return 0, os.ErrClosed
}

func (w *r9PartialGSOBatchWriter) record(msgs []ipv6.Message, gso bool) {
	for _, msg := range msgs {
		for _, buf := range msg.Buffers {
			w.sent = append(w.sent, append([]byte(nil), buf...))
		}
	}
}

func (w *r9PartialGSOBatchWriter) WriteBatch(msgs []ipv6.Message, flags int) (int, error) {
	w.calls++
	if w.calls == 1 {
		// Fault injection: the first coalesced message (one datagram) is sent,
		// then the kernel rejects the GSO group with EIO.
		require.Len(w.t, msgs, 2, "coalescing must produce one plain message + one GSO group")
		require.Len(w.t, msgs[0].Buffers, 1, "first coalesced message must be a single datagram")
		require.Greater(w.t, len(msgs[1].Buffers), 1, "second coalesced message must be a GSO group")
		w.gsoGroup = true
		w.record(msgs[:1], false)
		return 1, &os.SyscallError{Syscall: "sendmmsg", Err: syscall.EIO}
	}
	w.record(msgs, false)
	return len(msgs), nil
}

func TestR9PartialGSOFailureDoesNotDuplicateAlreadySentDatagrams(t *testing.T) {
	bind := NewStdNetBind(nil).(*StdNetBind)
	fake := &r9PartialGSOBatchWriter{t: t}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = udpConn.Close() })
	sock := &stdNetSocket{conn: udpConn, pc: fake, messagePool: &bind.messagePool}
	sock.txOffload.Store(true)
	bind.v4 = []*stdNetSocket{sock}

	endpoint := &StdNetEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:54321")}
	packets := [][]byte{
		bytes.Repeat([]byte{0xA1}, 500),
		bytes.Repeat([]byte{0xB2}, 1400),
		bytes.Repeat([]byte{0xC3}, 1400),
	}
	err = bind.SendTo(0, packets, endpoint, 0)
	require.Error(t, err, "the kernel's GSO rejection is still reported as ErrUDPGSODisabled")
	var gsoErr ErrUDPGSODisabled
	require.ErrorAs(t, err, &gsoErr)
	require.NoError(t, gsoErr.RetryErr, "the plain retry of the remaining datagrams succeeded")

	require.True(t, fake.gsoGroup)
	require.Equal(t, 3, len(fake.sent), "each original datagram must reach the kernel exactly once")
	for i, want := range packets {
		require.True(t, bytes.Equal(want, fake.sent[i]),
			"datagram %d differs: got %d bytes with first byte %#x, want %d bytes %#x",
			i, len(fake.sent[i]), firstByte(fake.sent[i]), len(want), want[0])
	}
}

func firstByte(b []byte) byte {
	if len(b) == 0 {
		return 0
	}
	return b[0]
}
