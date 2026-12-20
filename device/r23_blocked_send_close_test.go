/* SPDX-License-Identifier: MIT
 *
 * Round 23 Codex gap review: blocked Bind.Send while Close/Down.
 *
 * SendBuffers and sendHandshakeBuffers used to hold device.net.RLock across
 * Bind.Send. BindUpdate/BindClose take device.net.Lock to invoke Bind.Close;
 * a send that is waiting for socket writability (a real UDP send buffer can
 * block) therefore prevented Close/Down from ever reaching the Bind.Close
 * that is supposed to unblock it. The controlled real Bind below blocks in
 * Send until Bind.Close (or test release), and proves that Close/Down must
 * reach Bind.Close and finish while the send was blocked.
 */

package device

import (
	"context"
	"encoding/hex"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

type r23SendGate struct {
	entered      chan struct{}
	unblocked    chan struct{}
	closeReached chan struct{}
	unblockOnce  sync.Once
	closeOnce    sync.Once
}

func (g *r23SendGate) unblock() {
	g.unblockOnce.Do(func() { close(g.unblocked) })
}

func (g *r23SendGate) markClose() {
	g.closeOnce.Do(func() { close(g.closeReached) })
	g.unblock()
}

type r23GateBind struct {
	conn.Bind

	mu    sync.Mutex
	armed bool
	gate  *r23SendGate

	release     chan struct{}
	releaseOnce sync.Once

	closeCalls atomic.Int32
	sendCalls  atomic.Int32
}

func newR23GateBind() *r23GateBind {
	return &r23GateBind{
		Bind:    conn.NewStdNetBind(nil),
		release: make(chan struct{}),
	}
}

// arm makes the next Send block until Bind.Close or releaseSend.
func (b *r23GateBind) arm() *r23SendGate {
	g := &r23SendGate{
		entered:      make(chan struct{}),
		unblocked:    make(chan struct{}),
		closeReached: make(chan struct{}),
	}
	b.mu.Lock()
	b.armed = true
	b.gate = g
	b.mu.Unlock()
	return g
}

func (b *r23GateBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	b.sendCalls.Add(1)
	b.mu.Lock()
	armed, gate := b.armed, b.gate
	if armed {
		b.armed = false
	}
	b.mu.Unlock()
	if armed && gate != nil {
		close(gate.entered)
		select {
		case <-gate.unblocked:
			return net.ErrClosed
		case <-b.release:
			// Test-side escape hatch for the baseline red run (Close cannot
			// reach Bind.Close while the RLock is held there).
		}
	}
	return b.Bind.Send(bufs, ep, offset)
}

func (b *r23GateBind) Close() error {
	b.closeCalls.Add(1)
	b.mu.Lock()
	gate := b.gate
	b.mu.Unlock()
	if gate != nil {
		gate.markClose()
	}
	return b.Bind.Close()
}

func (b *r23GateBind) releaseSend() {
	b.releaseOnce.Do(func() { close(b.release) })
}

func newR23Device(t *testing.T) (*Device, *r23GateBind, NoisePublicKey) {
	t.Helper()
	bind := newR23GateBind()
	dev := NewDevice(context.Background(), newFXBBatchTUN(1420, 1), bind, NewLogger(LogLevelError, "r23: "), 1)
	t.Cleanup(dev.Close)
	priv := make([]byte, 32)
	for i := range priv {
		priv[i] = byte(0x20 + i)
	}
	var pub NoisePublicKey
	for i := range pub {
		pub[i] = byte(0x70 + i)
	}
	cfg := "private_key=" + hex.EncodeToString(priv) + "\nlisten_port=0\n" +
		"public_key=" + hex.EncodeToString(pub[:]) + "\n" +
		"endpoint=127.0.0.1:9\nallowed_ip=10.0.0.0/24\n"
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal("IpcSet:", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal("Up:", err)
	}
	peer := dev.LookupPeer(pub)
	if peer == nil {
		t.Fatal("peer was not created")
	}
	if peer.endpoint.val == nil {
		t.Fatal("peer endpoint was not parsed")
	}
	return dev, bind, pub
}

func TestR23BlockedSendReachesBindCloseDuringDownOrClose(t *testing.T) {
	sendOps := []struct {
		name string
		call func(*Peer) error
	}{
		{"SendBuffers", func(peer *Peer) error {
			return peer.SendBuffers([][]byte{make([]byte, 48)})
		}},
		{"sendHandshakeBuffers", func(peer *Peer) error {
			return peer.sendHandshakeBuffers([][]byte{make([]byte, 148)}, nil)
		}},
	}
	lifecycles := []struct {
		name string
		stop func(*Device) error
	}{
		{"Close", func(device *Device) error { device.Close(); return nil }},
		{"Down", func(device *Device) error { return device.Down() }},
	}
	for _, op := range sendOps {
		for _, lifecycle := range lifecycles {
			t.Run(op.name+"_"+lifecycle.name, func(t *testing.T) {
				dev, bind, pub := newR23Device(t)
				peer := dev.LookupPeer(pub)
				gate := bind.arm()
				sendDone := make(chan error, 1)
				go func() { sendDone <- op.call(peer) }()
				select {
				case <-gate.entered:
				case <-time.After(2 * time.Second):
					t.Fatal("Send never entered the armed controlled Bind")
				}
				select {
				case err := <-sendDone:
					t.Fatalf("armed Send returned before Close/Down: %v", err)
				default:
				}
				stopDone := make(chan error, 1)
				start := time.Now()
				go func() { stopDone <- lifecycle.stop(dev) }()
				select {
				case <-gate.closeReached:
				case <-time.After(500 * time.Millisecond):
					bind.releaseSend()
					select {
					case <-stopDone:
					case <-time.After(2 * time.Second):
					}
					t.Fatalf("%s did not reach Bind.Close while Send was blocked (gate.closeReached not closed; Close/Down is stuck at device.net.Lock held by the sender's RLock)", lifecycle.name)
				}
				select {
				case err := <-sendDone:
					if err == nil {
						t.Fatal("blocked Send returned nil after Bind.Close")
					}
					t.Logf("blocked Send returned after Bind.Close: %v", err)
				case <-time.After(2 * time.Second):
					t.Fatal("Bind.Close did not unblock the controlled Send")
				}
				select {
				case err := <-stopDone:
					if err != nil {
						t.Fatalf("%s returned error: %v", lifecycle.name, err)
					}
					t.Logf("%s completed %s after Bind.Close reached blocked Send", lifecycle.name, time.Since(start))
				case <-time.After(2 * time.Second):
					t.Fatalf("%s did not finish after Bind.Close unblocked Send", lifecycle.name)
				}
				if bind.closeCalls.Load() == 0 {
					t.Fatal("Bind.Close was never called")
				}
				if lifecycle.name == "Close" {
					if !dev.isClosed() {
						t.Fatal("device is not closed after Close")
					}
				} else if dev.isUp() {
					t.Fatal("device is still up after Down")
				}
			})
		}
	}
}
