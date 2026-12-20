/* SPDX-License-Identifier: MIT
 *
 * Round 9 native data plane: a ReceiveFunc may return valid packets together
 * with a non-nil error (fillReceivedPackets returns the packets it already
 * split, plus io.ErrShortBuffer, when one GRO datagram splits into more
 * segments than the caller's slice can hold; other binds can return a partial
 * count with an error too). RoutineReceiveIncoming used to `continue` on any
 * error before looking at `count`, silently throwing away every valid packet
 * in that batch.
 *
 * The wrapper bind here injects exactly that shape on a real loopback UDP
 * receive: the first armed ReceiveFunc call returns its real (1 packet) result
 * together with io.ErrShortBuffer. The device must still process the packet
 * (and then report/continue), not lose it. A follow-up packet proves the
 * receiver is still healthy.
 */

package device

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

type r9PartialErrorBind struct {
	conn.Bind
	armed atomic.Bool
}

func (b *r9PartialErrorBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i := range fns {
		receive := fns[i]
		wrapped[i] = func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
			count, receiveErr := receive(slab, packets)
			if count > 0 && b.armed.CompareAndSwap(true, false) {
				return count, io.ErrShortBuffer
			}
			return count, receiveErr
		}
	}
	return wrapped, actual, nil
}

func TestR9PartialReceiveWithErrorStillDeliversValidPackets(t *testing.T) {
	skA := fxbKey(t)
	skB := fxbKey(t)
	pkA := skA.publicKey()
	pkB := skB.publicKey()
	tunA := newFXBBatchTUN(1420, 8)
	tunB := newFXBBatchTUN(1420, 8)
	bindA := conn.NewStdNetBind(nil)
	bindB := &r9PartialErrorBind{Bind: conn.NewStdNetBind(nil)}
	logger := func(name string) *Logger { return NewLogger(LogLevelError, "r9-"+name+": ") }
	devA := NewDevice(context.Background(), tunA, bindA, logger("A"), 2)
	devB := NewDevice(context.Background(), tunB, bindB, logger("B"), 2)
	t.Cleanup(func() {
		devA.Close()
		devB.Close()
	})
	cfgA := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(skA[:]), hex.EncodeToString(pkB[:]), testIPB)
	cfgB := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(skB[:]), hex.EncodeToString(pkA[:]), testIPA)
	if err := devA.IpcSet(cfgA); err != nil {
		t.Fatal("IpcSet A:", err)
	}
	if err := devB.IpcSet(cfgB); err != nil {
		t.Fatal("IpcSet B:", err)
	}
	if err := devA.Up(); err != nil {
		t.Fatal("Up A:", err)
	}
	if err := devB.Up(); err != nil {
		t.Fatal("Up B:", err)
	}
	portB := fxbListenPort(t, devB)
	if err := devA.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=127.0.0.1:%d\n",
		hex.EncodeToString(pkB[:]), portB)); err != nil {
		t.Fatal("set endpoint:", err)
	}

	// Establish the session over the real UDP bind.
	probe := fxbIPv4Packet(1, testIPB, 64)
	tunA.inject(t, [][]byte{probe})
	fxbExpectPackets(t, tunB, [][]byte{probe}, 10*time.Second)

	// The next receive returns its real packet plus io.ErrShortBuffer. The
	// packet is valid and must not be dropped just because err != nil.
	bindB.armed.Store(true)
	partial := fxbIPv4Packet(2, testIPB, 128)
	tunA.inject(t, [][]byte{partial})
	fxbExpectPackets(t, tunB, [][]byte{partial}, 2*time.Second)

	// The receiver survives the error and carries the next packet normally.
	after := fxbIPv4Packet(3, testIPB, 200)
	tunA.inject(t, [][]byte{after})
	fxbExpectPackets(t, tunB, [][]byte{after}, 10*time.Second)
}
