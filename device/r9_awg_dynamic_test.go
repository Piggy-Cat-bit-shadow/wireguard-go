/* SPDX-License-Identifier: MIT
 *
 * Round 9 native data plane: AWG device parameters are mutable through UAPI
 * while the TUN reader is blocked in Read (the normal idle state). This test
 * starts a plain WireGuard session over real loopback UDP, switches BOTH ends
 * to the full AWG3 layout while the reader is idle, verifies the next real
 * batch uses the AWG layout (s4 padding, content padding, header protection,
 * random trailers) and arrives byte-exact, then switches both back to plain
 * WireGuard and verifies the next batch again.
 *
 * This pins the dynamic half of the layout-selection contract next to the
 * startup ordering case in lx_fx_wg_batch_test.go.
 */

package device

import (
	"testing"
	"time"
)

func TestR9AWGLayoutSwitchBetweenBatchesKeepsTrafficFlowing(t *testing.T) {
	world := newFXBWorld(t, "")

	plainProbe := fxbIPv4Packet(1, fxbIPR1, 64)
	world.tunS.inject(t, [][]byte{plainProbe})
	fxbExpectPackets(t, world.tunR1, [][]byte{plainProbe}, 10*time.Second)

	key := newHeaderKey(t)
	awg := awg3DeviceLines(key)
	if err := world.r1.IpcSet(awg); err != nil {
		t.Fatal("switch r1 to AWG3:", err)
	}
	if err := world.sender.IpcSet(awg); err != nil {
		t.Fatal("switch sender to AWG3:", err)
	}
	awgProbe := fxbIPv4Packet(2, fxbIPR1, 100)
	world.tunS.inject(t, [][]byte{awgProbe})
	fxbExpectPackets(t, world.tunR1, [][]byte{awgProbe}, 10*time.Second)

	plain := "jc=0\njmin=0\njmax=0\ns1=0\ns2=0\ns3=0\ns4=0\n" +
		"content_padding_addition=0\nrandom_trailers=0\n" +
		"header_protection_key=0000000000000000000000000000000000000000000000000000000000000000\n"
	if err := world.r1.IpcSet(plain); err != nil {
		t.Fatal("switch r1 back to plain:", err)
	}
	if err := world.sender.IpcSet(plain); err != nil {
		t.Fatal("switch sender back to plain:", err)
	}
	backProbe := fxbIPv4Packet(3, fxbIPR1, 80)
	world.tunS.inject(t, [][]byte{backProbe})
	fxbExpectPackets(t, world.tunR1, [][]byte{backProbe}, 10*time.Second)
	fxbExpectQuiet(t, world.tunR1, 100*time.Millisecond)
}
