/* SPDX-License-Identifier: MIT
 *
 * P3-FX/wg-batch: an end-to-end batch path witness for WireGuard and AWG3.
 *
 * The existing unit tests cover one layer each: conn coalescing / message
 * pool reuse, device TUN-reader sizing, the B7 parked-writer wake, and the
 * framing table over loopback. This file drives the assembled path instead:
 *
 *   fxBatchTUN (multi-packet Read and Write)
 *     -> RoutineReadFromTUN -> per-peer staging -> encryption container
 *     -> RoutineSequentialSender -> conn.StdNetBind.Send over real loopback UDP
 *     -> a real responder Device per peer -> decryption -> TUN Write.
 *
 * Two peers share the sender's real socket, so a batch is split across
 * containers and a peer's packets interleave with another peer's on the wire.
 * Every received inner packet is compared byte-for-byte and in per-peer order;
 * full batches are followed by short ones to catch stale slots / lengths.
 * The plain-WireGuard run also pins the outer framing at the MTU boundary
 * (inner MTU packet -> MTU + 32-byte transport message).
 *
 * The second test drives Peer.WritePackets - the exact call the core's
 * MemoryTun peerRouter uses from its outbound-drain goroutine - with a real
 * blocking Send. It fills the 1024-packet queue, proves the writer parked,
 * releases the Send and requires (a) the parked writer to wake, (b) all 1152
 * payloads to arrive byte-exact, and (c) a follow-up packet to both peers to
 * work afterwards.
 *
 * The AWG3 run also pinned a real defect found by this harness: the TUN
 * reader computed awgTransportLayout() BEFORE blocking in Read. NewDevice
 * starts the reader before IpcSet configures AWG, so the first outbound batch
 * was stored in the shared slab as non-owned elements with padding 0; when the
 * handshake completed RoutineEncryption saw the current s4 padding and dropped
 * the batch ("no room to relocate under transport padding"). The harness waits
 * for the TUN reader to enter its first Read before configuring the sender, so
 * the old code fails deterministically; send.go now computes the layout after
 * Read returns (the batch that was actually read).
 */

package device

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/tun"
)

var (
	fxbIPR1   = netip.MustParseAddr("10.0.0.2")
	fxbIPR2   = netip.MustParseAddr("10.0.0.3")
	fxbIPv6R1 = netip.MustParseAddr("fd00::2")
	fxbIPv6R2 = netip.MustParseAddr("fd00::3")
)

// fxbBatchTUN is a real tun.Device implementation that returns batches as one
// Read and records every Write call. It does not perform GRO/GSO splitting:
// this is a test TUN, not a kernel offload claim.
type fxbBatchTUN struct {
	mtu   int
	batch int

	batches  chan [][]byte
	received chan []byte
	events   chan tun.Event
	closed   chan struct{}
	once     sync.Once
	// readStarted is closed when the TUN reader first enters Read. This is
	// after it has taken any pre-Read layout decision, so waiting for it makes
	// the startup ordering deterministic (NewDevice starts the reader before
	// IpcSet configures AWG).
	readStarted chan struct{}
	readOnce    sync.Once

	mu           sync.Mutex
	readCalls    int
	maxRead      int
	writeCalls   int
	maxWrite     int
	writeBatches []int
}

var _ tun.Device = (*fxbBatchTUN)(nil)

func newFXBBatchTUN(mtu, batch int) *fxbBatchTUN {
	return &fxbBatchTUN{
		mtu:         mtu,
		batch:       batch,
		batches:     make(chan [][]byte, 256),
		received:    make(chan []byte, 16384),
		events:      make(chan tun.Event, 1),
		closed:      make(chan struct{}),
		readStarted: make(chan struct{}),
	}
}

func (t *fxbBatchTUN) File() *os.File { return nil }

func (t *fxbBatchTUN) BatchSize() int           { return t.batch }
func (t *fxbBatchTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *fxbBatchTUN) Name() (string, error)    { return "fx-batch", nil }
func (t *fxbBatchTUN) Events() <-chan tun.Event { return t.events }

func (t *fxbBatchTUN) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

// inject chunks a packet list into TUN-batch-sized Read results (and therefore
// exercises the TUN reader's own batch path, not just Peer.WritePackets).
func (t *fxbBatchTUN) inject(tb testing.TB, packets [][]byte) {
	tb.Helper()
	for start := 0; start < len(packets); start += t.batch {
		end := min(start+t.batch, len(packets))
		batch := make([][]byte, end-start)
		copy(batch, packets[start:end])
		select {
		case t.batches <- batch:
		case <-t.closed:
			tb.Fatal("fx batch TUN is closed")
		case <-time.After(5 * time.Second):
			tb.Fatal("the TUN reader did not take the injected batch")
		}
	}
}

func (t *fxbBatchTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	t.readOnce.Do(func() { close(t.readStarted) })
	var batch [][]byte
	select {
	case batch = <-t.batches:
	case <-t.closed:
		return 0, os.ErrClosed
	}
	if len(batch) > len(packets) {
		return 0, tun.ErrTooManySegments
	}
	offset := tun.ReadPacketSpacing
	needed := offset
	for _, packet := range batch {
		needed += len(packet) + tun.ReadPacketSpacing
	}
	if needed > len(slab) {
		return 0, tun.ErrTooManySegments
	}
	for i, packet := range batch {
		copy(slab[offset:], packet)
		packets[i] = tun.ReadPacket{Offset: offset, Size: len(packet)}
		offset += len(packet) + tun.ReadPacketSpacing
	}
	t.mu.Lock()
	t.readCalls++
	if len(batch) > t.maxRead {
		t.maxRead = len(batch)
	}
	t.mu.Unlock()
	return len(batch), nil
}

func (t *fxbBatchTUN) Write(bufs [][]byte, offset int) (int, error) {
	t.mu.Lock()
	t.writeCalls++
	if len(bufs) > t.maxWrite {
		t.maxWrite = len(bufs)
	}
	t.writeBatches = append(t.writeBatches, len(bufs))
	t.mu.Unlock()
	for _, buf := range bufs {
		packet := append([]byte(nil), buf[offset:]...)
		select {
		case t.received <- packet:
		case <-t.closed:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (t *fxbBatchTUN) snapshot() (readCalls, maxRead, writeCalls, maxWrite int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.readCalls, t.maxRead, t.writeCalls, t.maxWrite
}

// fxbObserveBind wraps the real UDP Bind: every send is forwarded to the real
// StdNetBind after recording its batch and payload sizes. It can block exactly
// one Send (the first after armBlock) to hold the 1024-packet queue full while
// the writer parks.
type fxbObserveBind struct {
	conn.Bind

	mu            sync.Mutex
	sends         int
	totalPackets  int
	maxBatch      int
	maxDatagram   int
	blockArmed    atomic.Bool
	blocked       chan struct{}
	release       chan struct{}
	releaseClosed sync.Once
}

var _ conn.Bind = (*fxbObserveBind)(nil)

func newFXBObserveBind(inner conn.Bind) *fxbObserveBind {
	return &fxbObserveBind{
		Bind:    inner,
		blocked: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
}

func (b *fxbObserveBind) Send(bufs [][]byte, endpoint conn.Endpoint, offset int) error {
	b.mu.Lock()
	b.sends++
	b.totalPackets += len(bufs)
	if len(bufs) > b.maxBatch {
		b.maxBatch = len(bufs)
	}
	for _, buf := range bufs {
		if length := len(buf) - offset; length > b.maxDatagram {
			b.maxDatagram = length
		}
	}
	b.mu.Unlock()
	if b.blockArmed.CompareAndSwap(true, false) {
		select {
		case b.blocked <- struct{}{}:
		default:
		}
		<-b.release
	}
	return b.Bind.Send(bufs, endpoint, offset)
}

func (b *fxbObserveBind) armBlock() { b.blockArmed.Store(true) }

func (b *fxbObserveBind) unblock() {
	b.releaseClosed.Do(func() { close(b.release) })
}

func (b *fxbObserveBind) snapshot() (sends, totalPackets, maxBatch, maxDatagram int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sends, b.totalPackets, b.maxBatch, b.maxDatagram
}

type fxbWorld struct {
	sender *Device
	r1, r2 *Device
	tunS   *fxbBatchTUN
	tunR1  *fxbBatchTUN
	tunR2  *fxbBatchTUN
	bindS  *fxbObserveBind
	pk1    NoisePublicKey
	pk2    NoisePublicKey
}

func fxbListenPort(t *testing.T, dev *Device) uint16 {
	t.Helper()
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	for _, line := range strings.Split(config, "\n") {
		if !strings.HasPrefix(line, "listen_port=") {
			continue
		}
		var port uint16
		if _, err := fmt.Sscanf(line, "listen_port=%d", &port); err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		if port == 0 {
			t.Fatal("device reported listen_port=0")
		}
		return port
	}
	t.Fatal("IpcGet reported no listen_port")
	return 0
}

func fxbKey(t *testing.T) NoisePrivateKey {
	t.Helper()
	key, err := newPrivateKey()
	if err != nil {
		t.Fatalf("newPrivateKey: %v", err)
	}
	return key
}

func newFXBWorld(t *testing.T, awgLines string) *fxbWorld {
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
	bindS := newFXBObserveBind(conn.NewStdNetBind(nil))

	logger := func(name string) *Logger {
		if os.Getenv("FXB_VERBOSE") != "" {
			return NewLogger(LogLevelVerbose, "fxb-"+name+": ")
		}
		return NewLogger(LogLevelError, "fxb-"+name+": ")
	}
	// Responders first, so the sender can be configured with their real ports.
	r1 := NewDevice(context.Background(), tunR1, conn.NewStdNetBind(nil), logger("r1"), 2)
	r2 := NewDevice(context.Background(), tunR2, conn.NewStdNetBind(nil), logger("r2"), 2)
	sender := NewDevice(context.Background(), tunS, bindS, logger("sender"), 2)
	t.Cleanup(func() {
		bindS.unblock()
		sender.Close()
		r2.Close()
		r1.Close()
	})

	responderConfig := func(sk NoisePrivateKey) string {
		return "private_key=" + hex.EncodeToString(sk[:]) + "\n" + awgLines +
			"replace_peers=true\n" +
			"public_key=" + hex.EncodeToString(pkS[:]) + "\n" +
			"allowed_ip=10.0.0.1/32\n" +
			"allowed_ip=fd00::1/128\n"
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

	// Let the sender's TUN reader enter its first blocked Read while the
	// device is still unconfigured. NewDevice starts it before IpcSet, so any
	// pre-Read layout decision has seen the default (non-AWG) layout.
	select {
	case <-tunS.readStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the sender TUN reader never entered Read")
	}

	senderConfig := "private_key=" + hex.EncodeToString(skS[:]) + "\n" + awgLines +
		"replace_peers=true\n" +
		"public_key=" + hex.EncodeToString(pk1[:]) + "\n" +
		fmt.Sprintf("endpoint=127.0.0.1:%d\n", port1) +
		"allowed_ip=10.0.0.2/32\n" +
		"allowed_ip=fd00::2/128\n" +
		"public_key=" + hex.EncodeToString(pk2[:]) + "\n" +
		fmt.Sprintf("endpoint=127.0.0.1:%d\n", port2) +
		"allowed_ip=10.0.0.3/32\n" +
		"allowed_ip=fd00::3/128\n"
	if err := sender.IpcSet(senderConfig); err != nil {
		t.Fatal("IpcSet sender:", err)
	}
	if err := sender.Up(); err != nil {
		t.Fatal("Up sender:", err)
	}
	return &fxbWorld{
		sender: sender, r1: r1, r2: r2,
		tunS: tunS, tunR1: tunR1, tunR2: tunR2,
		bindS: bindS, pk1: pk1, pk2: pk2,
	}
}

func fxbIPv4Packet(index int, dst netip.Addr, total int) []byte {
	if total < 20 {
		panic("IPv4 packet must include its 20-byte header")
	}
	packet := make([]byte, total)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(total))
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], netip.MustParseAddr("10.0.0.1").AsSlice())
	copy(packet[16:20], dst.AsSlice())
	for i := 20; i < total; i++ {
		packet[i] = byte(index*37 + i*11 + 13)
	}
	return packet
}

func fxbIPv6Packet(index int, dst netip.Addr, total int) []byte {
	if total < 40 {
		panic("IPv6 packet must include its 40-byte header")
	}
	packet := make([]byte, total)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(total-40))
	packet[6] = 17
	packet[7] = 64
	copy(packet[8:24], netip.MustParseAddr("fd00::1").AsSlice())
	copy(packet[24:40], dst.AsSlice())
	for i := 40; i < total; i++ {
		packet[i] = byte(index*53 + i*7 + 29)
	}
	return packet
}

func fxbExpectPackets(t *testing.T, from *fxbBatchTUN, expected [][]byte, timeout time.Duration) {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for index, want := range expected {
		select {
		case got := <-from.received:
			if !bytes.Equal(got, want) {
				t.Fatalf("packet %d/%d differs: want %d bytes, got %d bytes", index, len(expected), len(want), len(got))
			}
		case <-deadline.C:
			t.Fatalf("timed out after receiving %d/%d packets", index, len(expected))
		}
	}
}

func fxbExpectQuiet(t *testing.T, from *fxbBatchTUN, wait time.Duration) {
	t.Helper()
	select {
	case got := <-from.received:
		t.Fatalf("unexpected extra packet of %d bytes", len(got))
	case <-time.After(wait):
	}
}

// TestFXBatchPathOverLoopbackTwoPeers drives a real batched TUN -> Device ->
// StdNetBind -> real loopback UDP -> two responder Devices -> batched TUNs, for
// plain WireGuard and AWG3.
func TestFXBatchPathOverLoopbackTwoPeers(t *testing.T) {
	for _, tc := range []struct {
		name string
		awg  bool
	}{
		{name: "wireguard"},
		{name: "awg3", awg: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var awgLines string
			if tc.awg {
				awgLines = awg3DeviceLines(newHeaderKey(t))
			}
			world := newFXBWorld(t, awgLines)

			// Establish both real sessions (also proves the two peers really share one socket).
			probe1 := fxbIPv4Packet(1, fxbIPR1, 64)
			world.tunS.inject(t, [][]byte{probe1})
			fxbExpectPackets(t, world.tunR1, [][]byte{probe1}, 10*time.Second)
			probe2 := fxbIPv4Packet(2, fxbIPR2, 64)
			world.tunS.inject(t, [][]byte{probe2})
			fxbExpectPackets(t, world.tunR2, [][]byte{probe2}, 10*time.Second)

			// A full TUN-batch run to one peer (128 packets, 16 TUN reads of 8).
			// Sizes include the MTU boundary and the 1-byte-payload floor; each
			// packet has index-dependent bytes, so a slot mixup cannot pass.
			sizes := []int{28, 33, 64, 100, 512, 1400, 1419, 1420}
			full := make([][]byte, 0, 128)
			for i := 0; i < 128; i++ {
				full = append(full, fxbIPv4Packet(100+i, fxbIPR1, sizes[i%len(sizes)]))
			}
			world.tunS.inject(t, full)
			fxbExpectPackets(t, world.tunR1, full, 30*time.Second)

			// One TUN batch split across both peers, interleaved on the wire.
			mixed := make([][]byte, 0, 8)
			var wantR1, wantR2 [][]byte
			for i := 0; i < 8; i++ {
				if i%2 == 0 {
					packet := fxbIPv4Packet(300+i, fxbIPR1, 100+i)
					mixed = append(mixed, packet)
					wantR1 = append(wantR1, packet)
				} else {
					packet := fxbIPv4Packet(300+i, fxbIPR2, 100+i)
					mixed = append(mixed, packet)
					wantR2 = append(wantR2, packet)
				}
			}
			world.tunS.inject(t, mixed)
			fxbExpectPackets(t, world.tunR1, wantR1, 20*time.Second)
			fxbExpectPackets(t, world.tunR2, wantR2, 20*time.Second)

			// Short batch after a full one: pool/slot reuse cannot leave a stale tail.
			shortR2 := fxbIPv4Packet(400, fxbIPR2, 64)
			world.tunS.inject(t, [][]byte{shortR2})
			fxbExpectPackets(t, world.tunR2, [][]byte{shortR2}, 10*time.Second)
			three := [][]byte{
				fxbIPv4Packet(401, fxbIPR1, 33),
				fxbIPv4Packet(402, fxbIPR1, 512),
				fxbIPv4Packet(403, fxbIPR1, 1400),
			}
			world.tunS.inject(t, three)
			fxbExpectPackets(t, world.tunR1, three, 10*time.Second)

			// IPv6 in a batch, split across the same shared socket and peers.
			var v6R1, v6R2 [][]byte
			v6 := make([][]byte, 0, 6)
			for i := 0; i < 6; i++ {
				if i%2 == 0 {
					packet := fxbIPv6Packet(500+i, fxbIPv6R1, 48+i*100)
					v6 = append(v6, packet)
					v6R1 = append(v6R1, packet)
				} else {
					packet := fxbIPv6Packet(500+i, fxbIPv6R2, 48+i*100)
					v6 = append(v6, packet)
					v6R2 = append(v6R2, packet)
				}
			}
			world.tunS.inject(t, v6)
			fxbExpectPackets(t, world.tunR1, v6R1, 20*time.Second)
			fxbExpectPackets(t, world.tunR2, v6R2, 20*time.Second)

			// A follow-up packet after the batch shrink is still carried.
			follow := fxbIPv4Packet(600, fxbIPR2, 1400)
			world.tunS.inject(t, [][]byte{follow})
			fxbExpectPackets(t, world.tunR2, [][]byte{follow}, 10*time.Second)

			_, maxRead, _, _ := world.tunS.snapshot()
			if maxRead < 2 {
				t.Fatalf("the sender TUN never returned a multi-packet Read: maxRead=%d", maxRead)
			}
			_, _, maxBatch, maxDatagram := world.bindS.snapshot()
			if maxBatch < 8 {
				t.Fatalf("the bind never received an 8-packet Send batch: maxBatch=%d", maxBatch)
			}
			if !tc.awg {
				const mtu = 1420
				want := mtu + MessageTransportSize
				if maxDatagram != want {
					t.Fatalf("largest plain WireGuard datagram at MTU %d: got %d, want %d", mtu, maxDatagram, want)
				}
			}
			fxbExpectQuiet(t, world.tunR1, 100*time.Millisecond)
			fxbExpectQuiet(t, world.tunR2, 100*time.Millisecond)
		})
	}
}

// TestFXWritePacketsPressureWakesParkedWriter is the B7 full-path witness.
// WritePackets is the exact method transport/wireguard/device_peer_router.go
// calls for each MemoryTun OutboundQueue batch. The wrapper blocks a real Send
// inside the sequential sender; the writer fills the 1024-packet backlog and
// parks in waitOutboundSpace. Releasing Send must wake it and every one of the
// 1152 packets must arrive byte-exact, followed by working traffic to both
// peers.
func TestFXWritePacketsPressureWakesParkedWriter(t *testing.T) {
	for _, tc := range []struct {
		name string
		awg  bool
	}{
		{name: "wireguard"},
		{name: "awg3", awg: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var awgLines string
			if tc.awg {
				awgLines = awg3DeviceLines(newHeaderKey(t))
			}
			world := newFXBWorld(t, awgLines)
			probe := fxbIPv4Packet(1, fxbIPR1, 64)
			world.tunS.inject(t, [][]byte{probe})
			fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)

			peer := world.sender.LookupPeer(world.pk1)
			if peer == nil {
				t.Fatal("sender has no peer 1")
			}
			world.bindS.armBlock()

			total := (int(maxQueuedOutboundPackets)/conn.IdealBatchSize + 1) * conn.IdealBatchSize
			packets := make([][]byte, total)
			for i := range packets {
				packets[i] = fxbIPv4Packet(1000+i, fxbIPR1, 256)
			}
			done := make(chan struct{})
			go func() {
				peer.WritePackets(packets)
				close(done)
			}()

			select {
			case <-world.bindS.blocked:
			case <-time.After(10 * time.Second):
				t.Fatal("no data Send reached the controlled bind; cannot hold the queue full")
			}
			requireEventually := func(what string, condition func() bool, timeout time.Duration) {
				t.Helper()
				deadline := time.Now().Add(timeout)
				for time.Now().Before(deadline) {
					if condition() {
						return
					}
					time.Sleep(time.Millisecond)
				}
				t.Fatalf("condition not met within %s: %s", timeout, what)
			}
			requireEventually("the writer parks at the 1024-packet cap", func() bool {
				peer.outboundSpace.Lock()
				parked := peer.outboundSpace.ready != nil
				peer.outboundSpace.Unlock()
				return parked && peer.queuedOutboundPackets.Load() >= maxQueuedOutboundPackets
			}, 5*time.Second)
			select {
			case <-done:
				t.Fatal("WritePackets returned before the blocked Send was released")
			default:
			}

			world.bindS.unblock()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("B7 regression: the parked writer was not woken after the backlog drained")
			}
			fxbExpectPackets(t, world.tunR1, packets, 30*time.Second)
			requireEventually("the queued-packet accounting returns to zero", func() bool {
				return peer.queuedOutboundPackets.Load() == 0
			}, 5*time.Second)
			_, _, maxBatch, _ := world.bindS.snapshot()
			if maxBatch != conn.IdealBatchSize {
				t.Fatalf("WritePackets must hand the bind full %d-packet batches, largest was %d", conn.IdealBatchSize, maxBatch)
			}

			// Follow-up: the previously pressured peer and the healthy other peer still work.
			after1 := fxbIPv4Packet(10000, fxbIPR1, 128)
			peer.WritePackets([][]byte{after1})
			fxbExpectPackets(t, world.tunR1, [][]byte{after1}, 10*time.Second)
			after2 := fxbIPv4Packet(10001, fxbIPR2, 128)
			world.tunS.inject(t, [][]byte{after2})
			fxbExpectPackets(t, world.tunR2, [][]byte{after2}, 10*time.Second)
		})
	}
}
