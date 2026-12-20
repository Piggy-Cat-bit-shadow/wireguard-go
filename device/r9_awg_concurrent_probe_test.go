/* SPDX-License-Identifier: MIT
 *
 * Round 9 probe: repeatedly switch AWG device parameters through UAPI while a
 * second goroutine pushes real loopback traffic. Individual packets may be
 * dropped while the two ends disagree, but configuration must be race-free
 * and the tunnel must keep carrying a final batch once both ends settle on the
 * same layout.
 */

package device

import (
	"testing"
	"time"
)

func TestR9ConcurrentAWGConfigSwitchLeavesTunnelUsable(t *testing.T) {
	world := newFXBWorld(t, "")
	probe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{probe})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe}, 10*time.Second)

	key := newHeaderKey(t)
	awg := awg3DeviceLines(key)
	plain := "jc=0\njmin=0\njmax=0\ns1=0\ns2=0\ns3=0\ns4=0\n" +
		"content_padding_addition=0\nrandom_trailers=0\n" +
		"header_protection_key=0000000000000000000000000000000000000000000000000000000000000000\n"

	switcherDone := make(chan struct{})
	go func() {
		defer close(switcherDone)
		for i := 0; i < 12; i++ {
			_ = world.sender.IpcSet(awg)
			_ = world.r1.IpcSet(awg)
			_ = world.sender.IpcSet(plain)
			_ = world.r1.IpcSet(plain)
		}
	}()

	for i := 0; i < 6; i++ {
		batch := make([][]byte, 0, 8)
		for j := 0; j < 8; j++ {
			batch = append(batch, fxbIPv4Packet(100+i*8+j, fxbIPR1, 64))
		}
		tunCopy := world.tunS
		tunCopy.inject(t, batch)
	}
	// Wait for the fixed switching iterations before settling the pair.
	<-switcherDone

	// Drain whatever survived the churn and let both ends settle back to plain.
	deadline := time.After(100 * time.Millisecond)
drain:
	for {
		select {
		case <-world.tunR1.received:
		case <-deadline:
			break drain
		}
	}
	if err := world.sender.IpcSet(plain); err != nil {
		t.Fatal(err)
	}
	if err := world.r1.IpcSet(plain); err != nil {
		t.Fatal(err)
	}
	final := fxbIPv4Packet(9999, fxbIPR1, 96)
	world.tunS.inject(t, [][]byte{final})
	fxbExpectPackets(t, world.tunR1, [][]byte{final}, 10*time.Second)
}
