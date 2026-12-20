/* SPDX-License-Identifier: MIT
 *
 * Round 26 AWG 3.1 random_trailers handshake classification.
 *
 * A classical initiation (148 bytes) or response (92 bytes) carrying a legal
 * random trailer can reach the post-quantum hybrid on-wire size. The receiver
 * must unmask the full candidate before choosing the size, use the classical
 * MAC1 boundary as the discriminator when the size is ambiguous, and never
 * unmask the chosen fixed-size message twice. These tests cover both wire
 * directions, an oversized trailer, tampered MAC1, and a real HYBRID handshake
 * with random trailers enabled.
 */

package device

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
	"time"
)

type r26AWGPair struct {
	devA, devB   *Device
	tunA, tunB   *chanTun
	bindA, bindB *chanBind
	pkA, pkB     NoisePublicKey
}

func newR26AWGPair(t *testing.T, key []byte, hybrid bool) *r26AWGPair {
	t.Helper()
	skA, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	skB, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pkA := skA.publicKey()
	pkB := skB.publicKey()
	bindA, bindB := newChanBindPair()
	tunA := newChanTun()
	tunB := newChanTun()
	devA := NewDevice(context.Background(), tunA, bindA, NewLogger(LogLevelError, "r26-A: "), 1)
	devB := NewDevice(context.Background(), tunB, bindB, NewLogger(LogLevelError, "r26-B: "), 1)
	t.Cleanup(devA.Close)
	t.Cleanup(devB.Close)

	peerLine := func(pub NoisePublicKey, endpointPort int, allowed string) string {
		hybridLine := ""
		if hybrid {
			hybridLine = "hybrid=true\n"
		}
		return fmt.Sprintf("replace_peers=true\npublic_key=%s\n%s"+
			"endpoint=127.0.0.1:%d\nallowed_ip=%s/32\n", hex.EncodeToString(pub[:]), hybridLine, endpointPort, allowed)
	}
	cfgA := "private_key=" + hex.EncodeToString(skA[:]) + "\n" + awg3DeviceLines(key) +
		peerLine(pkB, 2, testIPB.String())
	cfgB := "private_key=" + hex.EncodeToString(skB[:]) + "\n" + awg3DeviceLines(key) +
		peerLine(pkA, 1, testIPA.String())
	if err := devA.IpcSet(cfgA); err != nil {
		t.Fatal("IpcSet A:", err)
	}
	if err := devB.IpcSet(cfgB); err != nil {
		t.Fatal("IpcSet B:", err)
	}
	if err := devA.Up(); err != nil {
		t.Fatal("Up A:", err)
	}
	if err := devB.Up(); err != nil {
		t.Fatal("Up B:", err)
	}
	return &r26AWGPair{devA: devA, devB: devB, tunA: tunA, tunB: tunB, bindA: bindA, bindB: bindB, pkA: pkA, pkB: pkB}
}

func r26ProtectMessage(t *testing.T, dev *Device, datagram []byte, padding, messageLen int) {
	t.Helper()
	cip, err := dev.HeaderProtectionCipher(datagram[:padding])
	if err != nil {
		t.Fatal("HeaderProtectionCipher:", err)
	}
	if cip != nil {
		wire := datagram[padding : padding+messageLen]
		cip.XORKeyStream(wire, wire)
	}
}

func r26AwaitKeypair(t *testing.T, peer *Peer, timeout time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for peer.keypairs.Current() == nil {
		if time.Now().After(deadline) {
			t.Fatalf("%s: timed out waiting for a handshake response/keypair", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestR26AWGClassicalInitiationAmbiguousRandomTrailer(t *testing.T) {
	// The classifier returns the HYBRID size once the wire reaches hybrid
	// size. Recovery must therefore use the classical MAC1 at offset 148, and
	// work both at the exact boundary and when the trailer overshoots it.
	for _, extra := range []int{0, 64, 512} {
		t.Run(fmt.Sprintf("extra_%d", extra), func(t *testing.T) {
			key := newHeaderKey(t)
			pair := newR26AWGPair(t, key, false)
			peerB := pair.devB.LookupPeer(pair.pkA)
			if peerB == nil {
				t.Fatal("initiating peer is not configured")
			}
			// A 1500-byte path window is learned from ordinary traffic and
			// permits the classical trailer to reach/overshoot hybrid size.
			peerB.udpWindow.Store(1500)
			msg, err := pair.devB.CreateMessageInitiation(peerB)
			if err != nil {
				t.Fatal(err)
			}
			if msg.HasKEM {
				t.Fatal("test requires a classical initiation")
			}
			message := make([]byte, MessageInitiationSize)
			if err = msg.marshal(message); err != nil {
				t.Fatal(err)
			}
			peerB.cookieGenerator.AddMacs(message)
			trailerLen := MessageHybridInitiationSize - MessageInitiationSize + extra
			datagram := make([]byte, awg3S1+len(message)+trailerLen)
			if _, err = rand.Read(datagram[:awg3S1]); err != nil {
				t.Fatal(err)
			}
			copy(datagram[awg3S1:], message)
			r26ProtectMessage(t, pair.devB, datagram, awg3S1, len(message))
			if _, err = rand.Read(datagram[awg3S1+len(message):]); err != nil {
				t.Fatal(err)
			}
			pair.bindA.rx <- datagram
			r26AwaitKeypair(t, peerB, 2*time.Second, "classical initiation with ambiguous random trailer")
			if kp := peerB.keypairs.Current(); kp == nil || kp.isHybrid {
				t.Fatal("classical initiation was accepted as a hybrid keypair")
			}
		})
	}
}

func TestR26AWGClassicalResponseAmbiguousRandomTrailer(t *testing.T) {
	for _, extra := range []int{0, 128} {
		t.Run(fmt.Sprintf("extra_%d", extra), func(t *testing.T) {
			key := newHeaderKey(t)
			pair := newR26AWGPair(t, key, false)
			peerA := pair.devA.LookupPeer(pair.pkB)
			peerB := pair.devB.LookupPeer(pair.pkA)
			if peerA == nil || peerB == nil {
				t.Fatal("peer missing")
			}
			initMsg, err := pair.devA.CreateMessageInitiation(peerA)
			if err != nil {
				t.Fatal(err)
			}
			if initMsg.HasKEM {
				t.Fatal("test requires a classical initiation")
			}
			rawInit := make([]byte, MessageInitiationSize)
			if err = initMsg.marshal(rawInit); err != nil {
				t.Fatal(err)
			}
			var parsed MessageInitiation
			if err = parsed.unmarshal(rawInit); err != nil {
				t.Fatal(err)
			}
			peerB.endpoint.Lock()
			endpoint := peerB.endpoint.val
			peerB.endpoint.Unlock()
			if endpoint == nil {
				t.Fatal("responder endpoint missing")
			}
			if pair.devB.ConsumeMessageInitiation(&parsed, endpoint) == nil {
				t.Fatal("responder could not consume initiation")
			}
			resp, err := pair.devB.CreateMessageResponse(peerB)
			if err != nil {
				t.Fatal(err)
			}
			if resp.HasKEM {
				t.Fatal("test requires a classical response")
			}
			message := make([]byte, MessageResponseSize)
			if err = resp.marshal(message); err != nil {
				t.Fatal(err)
			}
			peerB.cookieGenerator.AddMacs(message)
			trailerLen := MessageHybridResponseSize - MessageResponseSize + extra
			datagram := make([]byte, awg3S2+len(message)+trailerLen)
			if _, err = rand.Read(datagram[:awg3S2]); err != nil {
				t.Fatal(err)
			}
			copy(datagram[awg3S2:], message)
			r26ProtectMessage(t, pair.devB, datagram, awg3S2, len(message))
			if _, err = rand.Read(datagram[awg3S2+len(message):]); err != nil {
				t.Fatal(err)
			}
			pair.bindA.rx <- datagram
			r26AwaitKeypair(t, peerA, 2*time.Second, "classical response with ambiguous random trailer")
			if peerA.keypairs.Current().isHybrid {
				t.Fatal("classical response was accepted as a hybrid keypair")
			}
		})
	}
}

func TestR26AWGAmbiguousClassicalInitiationWithBadMAC1IsRejected(t *testing.T) {
	key := newHeaderKey(t)
	pair := newR26AWGPair(t, key, false)
	peerB := pair.devB.LookupPeer(pair.pkA)
	if peerB == nil {
		t.Fatal("initiating peer missing")
	}
	msg, err := pair.devB.CreateMessageInitiation(peerB)
	if err != nil {
		t.Fatal(err)
	}
	message := make([]byte, MessageInitiationSize)
	if err = msg.marshal(message); err != nil {
		t.Fatal(err)
	}
	peerB.cookieGenerator.AddMacs(message)
	// Corrupt the first byte of the classical MAC1 after it was computed.
	message[MessageInitiationSize-32] ^= 0x01
	bad := message
	datagram := make([]byte, awg3S1+len(bad)+MessageHybridInitiationSize-MessageInitiationSize)
	if _, err = rand.Read(datagram[:awg3S1]); err != nil {
		t.Fatal(err)
	}
	copy(datagram[awg3S1:], bad)
	r26ProtectMessage(t, pair.devB, datagram, awg3S1, len(bad))
	if _, err = rand.Read(datagram[awg3S1+len(bad):]); err != nil {
		t.Fatal(err)
	}
	pair.bindA.rx <- datagram
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if peerB.keypairs.Current() != nil {
			t.Fatal("handler accepted an ambiguous classical packet with invalid MAC1")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func r26SendAndAwait(t *testing.T, fromTun, toTun *chanTun, want []byte) {
	t.Helper()
	send := func() {
		select {
		case fromTun.toDevice <- append([]byte(nil), want...):
		default:
		}
	}
	send()
	deadline := time.After(5 * time.Second)
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	for {
		select {
		case got := <-toTun.fromDevice:
			if bytes.Equal(got, want) {
				return
			}
			t.Fatalf("unexpected packet on peer tun: len=%d want len=%d", len(got), len(want))
		case <-retry.C:
			send()
		case <-deadline:
			t.Fatal("timed out waiting for a real hybrid packet")
		}
	}
}

func TestR26AWGHybridHandshakeWithRandomTrailers(t *testing.T) {
	for round := 0; round < 3; round++ {
		t.Run(fmt.Sprintf("round_%d", round), func(t *testing.T) {
			key := newHeaderKey(t)
			pair := newR26AWGPair(t, key, true)
			peerA := pair.devA.LookupPeer(pair.pkB)
			peerB := pair.devB.LookupPeer(pair.pkA)
			if peerA == nil || peerB == nil {
				t.Fatal("hybrid peer missing")
			}
			// Make hybrid handshakes carry random trailers at/above the hybrid
			// boundary, so the classical candidate is checked but rejected.
			peerA.udpWindow.Store(1500)
			peerB.udpWindow.Store(1500)
			var tap wireTap
			pair.bindA.tap = tap.record
			pair.bindB.tap = tap.record

			packetAB := buildIPv4Packet(testIPA, testIPB, 64)
			r26SendAndAwait(t, pair.tunA, pair.tunB, packetAB)
			packetBA := buildIPv4Packet(testIPB, testIPA, 48)
			r26SendAndAwait(t, pair.tunB, pair.tunA, packetBA)

			ka, kb := peerA.keypairs.Current(), peerB.keypairs.Current()
			if ka == nil || !ka.isHybrid || kb == nil || !kb.isHybrid {
				t.Fatalf("hybrid route was not authenticated on both sides: ka=%v kb=%v", ka, kb)
			}
			var sawHybridInit, sawHybridResponse bool
			for _, datagram := range tap.snapshot() {
				if len(datagram) >= awg3S1+MessageHybridInitiationSize {
					sawHybridInit = true
				}
				if len(datagram) >= awg3S2+MessageHybridResponseSize {
					sawHybridResponse = true
				}
			}
			if !sawHybridInit || !sawHybridResponse {
				t.Fatalf("hybrid wire sizes not observed: init=%v response=%v", sawHybridInit, sawHybridResponse)
			}
		})
	}
}
