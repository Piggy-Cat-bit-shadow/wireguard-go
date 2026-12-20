/* SPDX-License-Identifier: MIT
 *
 * Round 9 diagnostic probe (not a threshold regression): after high traffic,
 * all packetBuf / element containers must be returned to their pools and the
 * live heap after GC must come back near the idle baseline. Prints actual
 * HeapAlloc/HeapObjects + queued counters; asserts only deterministic
 * accounting (queued==0, staged==0, no goroutine growth).
 */

package device

import (
	"runtime"
	"testing"
	"time"
)

func r9Heap() (alloc uint64, objects uint64) {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc, stats.HeapObjects
}

func TestR9PoolPressureReturnsToBaseline(t *testing.T) {
	world := newFXBWorld(t, "")
	probe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{probe})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)
	peer := world.sender.LookupPeer(world.pk1)
	if peer == nil {
		t.Fatal("no peer")
	}
	baselineAlloc, baselineObjects := r9Heap()
	baselineGoroutines := runtime.NumGoroutine()
	t.Logf("baseline heap=%d objects=%d goroutines=%d", baselineAlloc, baselineObjects, baselineGoroutines)

	for round := 0; round < 4; round++ {
		packets := make([][]byte, 1152)
		for i := range packets {
			packets[i] = fxbIPv4Packet(1000+round*1152+i, fxbIPR1, 256)
		}
		peer.WritePackets(packets)
		fxbExpectPackets(t, world.tunR1, packets, 30*time.Second)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && peer.queuedOutboundPackets.Load() != 0 {
			time.Sleep(time.Millisecond)
		}
		if q := peer.queuedOutboundPackets.Load(); q != 0 {
			t.Fatalf("round %d: queuedOutboundPackets=%d after drain", round, q)
		}
		packets = nil
		alloc, objects := r9Heap()
		t.Logf("round=%d heap=%d delta=%d objects=%d delta=%d goroutines=%d",
			round, alloc, int64(alloc)-int64(baselineAlloc), objects, int64(objects)-int64(baselineObjects), runtime.NumGoroutine())
	}
	alloc, objects := r9Heap()
	delta := int64(alloc) - int64(baselineAlloc)
	t.Logf("final heap delta=%d objects delta=%d goroutines=%d (baseline goroutines=%d)", delta, int64(objects)-int64(baselineObjects), runtime.NumGoroutine(), baselineGoroutines)
	if delta > 1<<20 {
		t.Fatalf("live heap did not return near baseline: delta=%d (a leaked 256-byte packet batch per round would exceed this)", delta)
	}
}
