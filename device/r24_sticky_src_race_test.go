/* SPDX-License-Identifier: MIT
 *
 * Round 24 independent-review regression: after Round23 released net.RLock
 * across Bind.Send, concurrent SendBuffers calls can read StdNetEndpoint.src
 * in setSrcControl while another SendBuffers observes clearSrcOnTx set by a
 * concurrent BindUpdate and writes the src slice header via ClearSrc. Keep two
 * real loopback senders plus BindUpdate running long enough for -race to see
 * the sticky-source access.
 */

package device

import (
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestR24ConcurrentSendAndBindUpdateStickySrcRace(t *testing.T) {
	world := newFXBWorld(t, "")
	probe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{probe})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)
	peer := world.sender.LookupPeer(world.pk1)
	if peer == nil {
		t.Fatal("peer missing")
	}
	peer.endpoint.Lock()
	ep := peer.endpoint.val
	peer.endpoint.Unlock()
	if ep == nil {
		t.Fatal("endpoint missing")
	}
	src := ep.SrcToString()
	t.Logf("R24_STICKY_SRC src=%q", src)
	if runtime.GOOS == "linux" && src == "" {
		t.Fatal("linux loopback endpoint has no sticky src; race probe would not exercise setSrcControl")
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 48)
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = peer.SendBuffers([][]byte{buf})
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = world.sender.BindUpdate()
		}
	}()
	time.Sleep(800 * time.Millisecond)
	close(stop)
	wg.Wait()
}
