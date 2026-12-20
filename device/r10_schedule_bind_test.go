/* SPDX-License-Identifier: MIT
 *
 * Round 10 bind ownership: an ErrRebindRequired reported while a BindUpdate is
 * already reopening the bind must coalesce into that update, not schedule a
 * second BindUpdate that would replace the fresh socket after it is installed.
 *
 * The first Open's receiver returns ErrRebindRequired when the bind is closed
 * by the direct BindUpdate (the shape of a receiver that raced the close with
 * the rebind error); without coalescing the scheduled goroutine blocks on
 * device.net.Lock and runs after the update, producing a third Open. The
 * positive control triggers Receiver #2 on demand (no BindUpdate active) and
 * requires its ErrRebindRequired to still reopen the bind.
 */

package device

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

type r10ScheduleBind struct {
	mu        sync.Mutex
	opens     int
	ports     []uint16
	nextPort  uint16
	closeChs  []chan struct{}
	triggers  []chan struct{}
	closed    []bool
	triggered []bool
}

func newR10ScheduleBind() *r10ScheduleBind { return &r10ScheduleBind{nextPort: 42000} }

func (b *r10ScheduleBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	b.opens++
	index := b.opens
	actual := port
	if actual == 0 {
		b.nextPort++
		actual = b.nextPort
	}
	b.ports = append(b.ports, actual)
	closeCh := make(chan struct{})
	trigger := make(chan struct{})
	b.closeChs = append(b.closeChs, closeCh)
	b.triggers = append(b.triggers, trigger)
	b.closed = append(b.closed, false)
	b.triggered = append(b.triggered, false)
	b.mu.Unlock()
	receive := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-closeCh:
			if index == 1 {
				return 0, conn.ErrRebindRequired
			}
			return 0, net.ErrClosed
		case <-trigger:
			return 0, conn.ErrRebindRequired
		}
	}
	return []conn.ReceiveFunc{receive}, actual, nil
}

func (b *r10ScheduleBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, ch := range b.closeChs {
		if !b.closed[i] {
			close(ch)
			b.closed[i] = true
		}
	}
	return nil
}

func (b *r10ScheduleBind) SetMark(mark uint32) error { return nil }
func (b *r10ScheduleBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	return nil
}
func (b *r10ScheduleBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return nil, fmt.Errorf("unused endpoint %q", s)
}
func (b *r10ScheduleBind) BatchSize() int { return 8 }
func (b *r10ScheduleBind) SetReservedForEndpoint(destination netip.AddrPort, reserved [3]byte) {
}

func (b *r10ScheduleBind) trigger(index int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if index >= 1 && index <= len(b.triggers) && !b.triggered[index-1] {
		b.triggered[index-1] = true
		close(b.triggers[index-1])
	}
}

func (b *r10ScheduleBind) openCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.opens
}

func TestR10ErrRebindRequiredDuringBindUpdateCoalesces(t *testing.T) {
	bind := newR10ScheduleBind()
	dev := NewDevice(context.Background(), newFXBBatchTUN(1420, 1), bind, NewLogger(LogLevelError, "r10-sched: "), 1)
	t.Cleanup(dev.Close)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	if err := dev.IpcSet("private_key=" + hex.EncodeToString(key) + "\nlisten_port=0\n"); err != nil {
		t.Fatal("IpcSet:", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal("Up:", err)
	}
	if got := bind.openCount(); got != 1 {
		t.Fatalf("initial opens=%d", got)
	}

	// Direct update closes Open #1; its receiver returns ErrRebindRequired
	// while the update is in progress and must be coalesced into this update.
	if err := dev.BindUpdate(); err != nil {
		t.Fatal("BindUpdate:", err)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && bind.openCount() < 3 {
		time.Sleep(time.Millisecond)
	}
	if got := bind.openCount(); got != 2 {
		t.Fatalf("opens=%d after direct BindUpdate, want 2: the in-progress ErrRebindRequired scheduled a second update", got)
	}

	// Positive control: an error from the new receiver with no BindUpdate in
	// progress must still reopen the bind.
	bind.trigger(2)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && bind.openCount() < 3 {
		time.Sleep(time.Millisecond)
	}
	if got := bind.openCount(); got != 3 {
		t.Fatalf("opens=%d after standalone ErrRebindRequired, want 3", got)
	}
}
