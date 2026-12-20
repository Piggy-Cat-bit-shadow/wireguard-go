/* SPDX-License-Identifier: MIT
 *
 * Round 11 native data plane: Device Up/Down churn and one peer's
 * remove/re-add must not corrupt the healthy peer's real loopback traffic.
 */

package device

import (
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestR11UpDownChurnKeepsDeviceUsable(t *testing.T) {
	world := newFXBWorld(t, "")
	probe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{probe})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)
	peer := world.sender.LookupPeer(world.pk1)
	if peer == nil {
		t.Fatal("no peer")
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			i++
			peer.WritePackets([][]byte{fxbIPv4Packet(100+i, fxbIPR1, 128)})
			time.Sleep(time.Millisecond)
		}
	}()
	for i := 0; i < 12; i++ {
		if err := world.sender.Down(); err != nil {
			t.Fatalf("Down %d: %v", i, err)
		}
		if err := world.sender.Up(); err != nil {
			t.Fatalf("Up %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()

	// The final Up must leave a usable tunnel: retry the probe while the
	// handshake retry timer does its work.
	final := fxbIPv4Packet(9999, fxbIPR1, 128)
	deadline := time.Now().Add(10 * time.Second)
	for {
		world.tunS.inject(t, [][]byte{final})
		select {
		case got := <-world.tunR1.received:
			if string(got) == string(final) {
				return
			}
		case <-time.After(250 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("tunnel did not recover after repeated Down/Up churn")
		}
	}
}

func TestR11PeerRemoveReAddDoesNotDisturbHealthyPeer(t *testing.T) {
	world := newFXBWorld(t, "")
	probe1 := fxbIPv4Packet(1, fxbIPR1, 64)
	probe2 := fxbIPv4Packet(2, fxbIPR2, 64)
	world.tunS.inject(t, [][]byte{probe1})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe1}, 10*time.Second)
	world.tunS.inject(t, [][]byte{probe2})
	fxbExpectPackets(t, world.tunR2, [][]byte{probe2}, 10*time.Second)
	port2 := fxbListenPort(t, world.r2)

	var wantR1 [][]byte
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			var batch [][]byte
			for j := 0; j < 4; j++ {
				pkt := fxbIPv4Packet(200+i*4+j, fxbIPR1, 80+j*100)
				batch = append(batch, pkt)
				wantR1 = append(wantR1, pkt)
			}
			world.tunS.inject(t, batch)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	removeCfg := "public_key=" + hex.EncodeToString(world.pk2[:]) + "\nremove=true\n"
	addCfg := fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=10.0.0.3/32\nallowed_ip=fd00::3/128\n",
		hex.EncodeToString(world.pk2[:]), port2)
	for i := 0; i < 8; i++ {
		if err := world.sender.IpcSet(removeCfg); err != nil {
			t.Fatalf("remove %d: %v", i, err)
		}
		time.Sleep(time.Millisecond)
		if err := world.sender.IpcSet(addCfg); err != nil {
			t.Fatalf("re-add %d: %v", i, err)
		}
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
	fxbExpectPackets(t, world.tunR1, wantR1, 10*time.Second)

	// The re-added peer must recover with a fresh handshake.
	after2 := fxbIPv4Packet(999, fxbIPR2, 128)
	deadline := time.Now().Add(10 * time.Second)
	for {
		world.tunS.inject(t, [][]byte{after2})
		select {
		case got := <-world.tunR2.received:
			if string(got) == string(after2) {
				return
			}
		case <-time.After(250 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("re-added peer did not recover")
		}
	}
}
