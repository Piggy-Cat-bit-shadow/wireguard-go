/* SPDX-License-Identifier: MIT
 *
 * Round 11 native data plane: malformed/truncated real UDP datagrams on an
 * AWG3 device and worker-goroutine reclamation after Close.
 */

package device

import (
	"net"
	"runtime"
	"testing"
	"time"
)

func TestR11MalformedDatagramsDoNotBreakAWGDevice(t *testing.T) {
	world := newFXBWorld(t, awg3DeviceLines(newHeaderKey(t)))
	probe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{probe})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)

	port := fxbListenPort(t, world.sender)
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	attacker, err := net.DialUDP("udp4", nil, target)
	if err != nil {
		t.Fatal("DialUDP:", err)
	}
	defer attacker.Close()
	_ = attacker.SetWriteDeadline(time.Now().Add(5 * time.Second))

	lengths := []int{0, 1, 2, 3, 4, 11, 12, 15, 16, 31, 32, 33, 47, 48, 49, 91, 92, 148, 149, 300, 1420, 2048, 9000, 65507}
	seed := byte(0x5a)
	for round := 0; round < 6; round++ {
		for _, length := range lengths {
			payload := make([]byte, length)
			for i := range payload {
				seed = seed*37 + byte(i*11+round*17+3)
				payload[i] = seed
			}
			// Mix a few structured short prefixes that hit AWG magic/size
			// branches without a valid MAC or key.
			if length >= 4 {
				switch round % 3 {
				case 0:
					copy(payload, []byte{1, 0, 0, 0})
				case 1:
					copy(payload, []byte{4, 0, 0, 0})
				}
			}
			_, _ = attacker.Write(payload)
		}
	}
	// No valid packet was sent above; the established session must remain
	// healthy and deliver a genuine packet after the malformed spray.
	fxbExpectQuiet(t, world.tunR1, 100*time.Millisecond)
	after := fxbIPv4Packet(999, fxbIPR1, 128)
	deadline := time.Now().Add(10 * time.Second)
	for {
		world.tunS.inject(t, [][]byte{after})
		select {
		case got := <-world.tunR1.received:
			if string(got) == string(after) {
				return
			}
		case <-time.After(200 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("device stopped delivering valid traffic after malformed datagrams")
		}
	}
}

func TestR11CryptoWorkersExitOnClose(t *testing.T) {
	// Let unrelated package test goroutines settle if any.
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	for round := 0; round < 3; round++ {
		world := newFXBWorld(t, "")
		probe := fxbIPv4Packet(1, fxbIPR1, 64)
		world.tunS.inject(t, [][]byte{probe})
		fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)
		world.sender.Close()
		world.r2.Close()
		world.r1.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("worker goroutines did not exit after Close: baseline=%d now=%d", baseline, runtime.NumGoroutine())
}
