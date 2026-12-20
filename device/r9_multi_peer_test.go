/* SPDX-License-Identifier: MIT
 *
 * Round 9 native data plane: one failed peer must not stall the healthy peer
 * sharing the same Device/socket. Establish both peers over real loopback UDP,
 * take peer-2's responder down, then interleave real batches for peer-2 (its
 * handshake can never complete) with batches for healthy peer-1. Peer-1 must
 * receive every byte-exact packet and keep working afterwards.
 */

package device

import (
	"testing"
	"time"
)

func TestR9FailedPeerDoesNotBlockHealthyPeerOnSharedSocket(t *testing.T) {
	world := newFXBWorld(t, "")
	probe1 := fxbIPv4Packet(1, fxbIPR1, 64)
	probe2 := fxbIPv4Packet(2, fxbIPR2, 64)
	world.tunS.inject(t, [][]byte{probe1})
	fxbExpectPackets(t, world.tunR1, [][]byte{probe1}, 10*time.Second)
	world.tunS.inject(t, [][]byte{probe2})
	fxbExpectPackets(t, world.tunR2, [][]byte{probe2}, 10*time.Second)

	// Peer-2's responder goes away: no handshake completion or replies for it.
	world.r2.Close()

	var wantR1 [][]byte
	for i := 0; i < 8; i++ {
		var batch [][]byte
		// peer-2 packets (will be dropped by the dead peer) and peer-1 packets.
		batch = append(batch, fxbIPv4Packet(100+i, fxbIPR2, 80))
		healthy := fxbIPv4Packet(200+i, fxbIPR1, 80+i*50)
		batch = append(batch, healthy)
		wantR1 = append(wantR1, healthy)
		world.tunS.inject(t, batch)
	}
	fxbExpectPackets(t, world.tunR1, wantR1, 20*time.Second)

	// A new healthy batch after the failed peer's handshake series is still intact.
	final := fxbIPv4Packet(999, fxbIPR1, 512)
	world.tunS.inject(t, [][]byte{final})
	fxbExpectPackets(t, world.tunR1, [][]byte{final}, 10*time.Second)
}
