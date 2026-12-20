/* SPDX-License-Identifier: MIT
 *
 * Round 10 bind ownership: Device.BindUpdate opens a new bind, starts the
 * route listener, then calls Bind.SetMark(fwmark) before installing receive
 * routines. If SetMark fails the function returned with the new socket and
 * route listener still owned by nobody (no receivers were started); the next
 * Close/retry depended on the caller noticing and calling Down. A counting
 * real-UDP Bind pins the ownership contract:
 *
 *   - after the failed BindUpdate the socket it opened must already be closed
 *     (no leaked fd/listener), the device remains Up, and the opened port is
 *     free;
 *   - retry must request the SAME port and succeed once SetMark works;
 *   - both real responder peers must keep carrying traffic afterwards.
 */

package device

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

type r10CountingBind struct {
	conn.Bind
	mu        sync.Mutex
	opens     int
	closes    int
	active    bool
	lastPort  uint16
	openPorts []uint16
	setMarks  int
	failMark  atomic.Bool
}

func (b *r10CountingBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		b.opens++
		b.active = true
		b.lastPort = actual
		b.openPorts = append(b.openPorts, actual)
	}
	return fns, actual, err
}

func (b *r10CountingBind) Close() error {
	err := b.Bind.Close()
	b.mu.Lock()
	b.closes++
	b.active = false
	b.mu.Unlock()
	return err
}

func (b *r10CountingBind) SetMark(mark uint32) error {
	b.mu.Lock()
	b.setMarks++
	fail := b.failMark.Load()
	b.mu.Unlock()
	if fail {
		return errors.New("injected SetMark failure")
	}
	// Same-port retry/later traffic below tests the device's ownership path, not
	// kernel SO_MARK privileges (unprivileged WSL returns EPERM for a real
	// fwmark). The fault is cleared here, so the Bind reports success.
	return nil
}

func (b *r10CountingBind) snapshot() (opens, closes int, active bool, lastPort uint16, ports []uint16, setMarks int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.opens, b.closes, b.active, b.lastPort, append([]uint16(nil), b.openPorts...), b.setMarks
}

type r10World struct {
	sender *Device
	r1, r2 *Device
	tunS   *fxbBatchTUN
	tunR1  *fxbBatchTUN
	tunR2  *fxbBatchTUN
	bind   *r10CountingBind
}

func newR10World(t *testing.T) *r10World {
	t.Helper()
	skS := fxbKey(t)
	sk1 := fxbKey(t)
	sk2 := fxbKey(t)
	pkS := skS.publicKey()
	pk1 := sk1.publicKey()
	pk2 := sk2.publicKey()
	tunS := newFXBBatchTUN(1420, 8)
	tunR1 := newFXBBatchTUN(1420, 8)
	tunR2 := newFXBBatchTUN(1420, 8)
	bind := &r10CountingBind{Bind: conn.NewStdNetBind(nil)}
	logger := func(name string) *Logger { return NewLogger(LogLevelError, "r10-"+name+": ") }
	r1 := NewDevice(context.Background(), tunR1, conn.NewStdNetBind(nil), logger("r1"), 2)
	r2 := NewDevice(context.Background(), tunR2, conn.NewStdNetBind(nil), logger("r2"), 2)
	sender := NewDevice(context.Background(), tunS, bind, logger("sender"), 2)
	t.Cleanup(func() {
		sender.Close()
		r2.Close()
		r1.Close()
	})
	responderConfig := func(sk NoisePrivateKey) string {
		return "private_key=" + hex.EncodeToString(sk[:]) + "\nreplace_peers=true\n" +
			"public_key=" + hex.EncodeToString(pkS[:]) + "\n" +
			"allowed_ip=10.0.0.1/32\nallowed_ip=fd00::1/128\n"
	}
	if err := r1.IpcSet(responderConfig(sk1)); err != nil {
		t.Fatal("IpcSet r1:", err)
	}
	if err := r2.IpcSet(responderConfig(sk2)); err != nil {
		t.Fatal("IpcSet r2:", err)
	}
	if err := r1.Up(); err != nil {
		t.Fatal("Up r1:", err)
	}
	if err := r2.Up(); err != nil {
		t.Fatal("Up r2:", err)
	}
	port1 := fxbListenPort(t, r1)
	port2 := fxbListenPort(t, r2)
	senderConfig := "private_key=" + hex.EncodeToString(skS[:]) + "\nreplace_peers=true\n" +
		"public_key=" + hex.EncodeToString(pk1[:]) + "\n" +
		fmt.Sprintf("endpoint=127.0.0.1:%d\n", port1) +
		"allowed_ip=10.0.0.2/32\nallowed_ip=fd00::2/128\n" +
		"public_key=" + hex.EncodeToString(pk2[:]) + "\n" +
		fmt.Sprintf("endpoint=127.0.0.1:%d\n", port2) +
		"allowed_ip=10.0.0.3/32\nallowed_ip=fd00::3/128\n"
	if err := sender.IpcSet(senderConfig); err != nil {
		t.Fatal("IpcSet sender:", err)
	}
	if err := sender.Up(); err != nil {
		t.Fatal("Up sender:", err)
	}
	return &r10World{sender: sender, r1: r1, r2: r2, tunS: tunS, tunR1: tunR1, tunR2: tunR2, bind: bind}
}

func TestR10SetMarkFailureReleasesBindAndSamePortRetryKeepsBothPeers(t *testing.T) {
	world := newR10World(t)
	probe1 := fxbIPv4Packet(1, fxbIPR1, 64)
	probe2 := fxbIPv4Packet(2, fxbIPR2, 64)
	world.tunS.inject(t, [][]byte{probe1})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe1}, 10*time.Second)
	world.tunS.inject(t, [][]byte{probe2})
	fxbExpectPackets(t, world.tunR2, [][]byte{probe2}, 10*time.Second)

	opens, _, active, port, _, _ := world.bind.snapshot()
	if opens != 1 || !active || port == 0 {
		t.Fatalf("precondition: opens=%d active=%v port=%d, want one active bind", opens, active, port)
	}

	// Setting fwmark on the live bind fails at Bind.SetMark, but the device
	// records fwmark before the call; the next BindUpdate will open and then
	// fail SetMark again.
	world.bind.failMark.Store(true)
	if err := world.sender.IpcSet("fwmark=123\n"); err == nil {
		t.Fatal("SetMark was expected to fail")
	}
	if err := world.sender.BindUpdate(); err == nil {
		t.Fatal("BindUpdate was expected to fail at SetMark")
	}
	opens, _, active, openedPort, ports, _ := world.bind.snapshot()
	if opens != 2 {
		t.Fatalf("opens=%d after failed BindUpdate, want 2 (initial + failed open)", opens)
	}
	if active {
		t.Fatalf("SetMark failure leaked its freshly opened bind: active=%v opens=%d ports=%v", active, opens, ports)
	}
	if openedPort != port {
		t.Fatalf("opened port changed: got %d want %d", openedPort, port)
	}
	// The kernel port must actually be free before a retry can bind the same port.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(openedPort)})
	if err != nil {
		t.Fatalf("freshly failed-open port %d is still held: %v", openedPort, err)
	}
	_ = probe.Close()
	if !world.sender.isUp() {
		t.Fatal("a SetMark failure must not silently take the device down")
	}

	// Retry on the same port after clearing the SetMark failure.
	world.bind.failMark.Store(false)
	if err := world.sender.BindUpdate(); err != nil {
		t.Fatalf("retry BindUpdate: %v", err)
	}
	opens, _, active, retryPort, ports, _ := world.bind.snapshot()
	if !active || opens != 3 {
		t.Fatalf("retry: active=%v opens=%d ports=%v, want active with 3 opens", active, opens, ports)
	}
	if retryPort != openedPort {
		t.Fatalf("retry must request the same port: got %d want %d (requested=%v)", retryPort, openedPort, ports)
	}

	after1 := fxbIPv4Packet(11, fxbIPR1, 128)
	after2 := fxbIPv4Packet(12, fxbIPR2, 160)
	world.tunS.inject(t, [][]byte{after1, after2})
	fxbExpectPackets(t, world.tunR1, [][]byte{after1}, 10*time.Second)
	fxbExpectPackets(t, world.tunR2, [][]byte{after2}, 10*time.Second)
}
