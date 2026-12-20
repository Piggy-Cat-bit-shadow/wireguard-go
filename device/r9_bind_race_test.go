/* SPDX-License-Identifier: MIT
 *
 * Round 9 native data plane: BindUpdate and Close races.
 *
 * - A batched sender keeps injecting real loopback traffic while another
 *   goroutine calls Device.BindUpdate repeatedly (shared socket closed and
 *   reopened underneath). Packets may be lost during the window, but every
 *   packet that does arrive must be byte-exact, no corrupted/duplicated
 *   datagram may appear, and a final packet on the settled bind must arrive.
 * - Device.Close racing Peer.WritePackets with a full backlog must return
 *   promptly and must not deadlock on the parked writer.
 */

package device

import (
	"sync"
	"testing"
	"time"
)

func TestR9BindUpdateDuringLoopbackTrafficKeepsPacketIntegrity(t *testing.T) {
	world := newFXBWorld(t, "")
	probe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{probe})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)

	const batches = 20
	const perBatch = 8
	sent := make([][]byte, 0, batches*perBatch)
	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		for i := 0; i < batches; i++ {
			batch := make([][]byte, perBatch)
			for j := range batch {
				batch[j] = fxbIPv4Packet(100+i*perBatch+j, fxbIPR1, 64+(i*perBatch+j)%300)
			}
			sent = append(sent, batch...)
			world.tunS.inject(t, batch)
		}
	}()

	// Close/open the shared socket while the TUN reader is staging those batches.
	for i := 0; i < 10; i++ {
		if err := world.sender.BindUpdate(); err != nil {
			t.Fatalf("BindUpdate %d: %v", i, err)
		}
	}
	wait.Wait()

	seen := make(map[string]bool)
	allowed := make(map[string]bool, len(sent))
	for _, packet := range sent {
		allowed[string(packet)] = true
	}
	drainUntil := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(drainUntil) {
		select {
		case got := <-world.tunR1.received:
			key := string(got)
			if !allowed[key] {
				t.Fatalf("received a corrupted/unexpected packet of %d bytes", len(got))
			}
			if seen[key] {
				t.Fatalf("duplicate packet of %d bytes after BindUpdate", len(got))
			}
			seen[key] = true
		case <-time.After(20 * time.Millisecond):
		}
	}
	if len(seen) == 0 {
		t.Fatal("no packet survived the BindUpdate storm; fixture is broken")
	}
	if len(seen) == len(sent) {
		// All arrived; fine. A packet loss is allowed only because BindUpdate closes
		// the bind while sends are in flight.
	}
	t.Logf("received %d/%d packets byte-exact during BindUpdate storm", len(seen), len(sent))

	final := fxbIPv4Packet(9999, fxbIPR1, 256)
	world.tunS.inject(t, [][]byte{final})
	fxbExpectPackets(t, world.tunR1, [][]byte{final}, 10*time.Second)
}

func TestR9CloseWhileParkedWriterFinishesPromptly(t *testing.T) {
	world := newFXBWorld(t, "")
	probe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{probe})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)
	peer := world.sender.LookupPeer(world.pk1)
	if peer == nil {
		t.Fatal("no peer")
	}
	// Let the probe's own releaseOutboundPackets finish before we set the cap,
	// otherwise that release can lower the counter below max and the writer
	// would not park.
	settled := time.Now().Add(2 * time.Second)
	for peer.queuedOutboundPackets.Load() != 0 && time.Now().Before(settled) {
		time.Sleep(time.Millisecond)
	}
	if q := peer.queuedOutboundPackets.Load(); q != 0 {
		t.Fatalf("queuedOutboundPackets=%d after probe did not settle", q)
	}
	// Park the writer at the documented cap directly. Building the backlog
	// with a blocked Bind.Send would hold device.net.RLock inside SendBuffers
	// on Linux and block Device.Close at BindClose's net.Lock before it can
	// reach Peer.Stop; that is an artifact of a synchronously blocked fake
	// Send, not the shutdown path under test.
	peer.queuedOutboundPackets.Store(maxQueuedOutboundPackets)
	packets := [][]byte{fxbIPv4Packet(1000, fxbIPR1, 256)}
	done := make(chan struct{})
	go func() {
		peer.WritePackets(packets)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		peer.outboundSpace.Lock()
		parked := peer.outboundSpace.ready != nil
		peer.outboundSpace.Unlock()
		if parked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("writer never parked")
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() {
		world.sender.Close()
		close(closed)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not wake the parked WritePackets writer (or Close deadlocked)")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Device.Close did not finish")
	}
}
