/* SPDX-License-Identifier: MIT
 *
 * lx: unit coverage for the reserved-clear gate that guards the receive side of
 * the bind. The receive paths zero bytes 1-3 (Cloudflare WARP "reserved") only
 * when a non-zero reserved value is set for the datagram's source endpoint;
 * otherwise an AmneziaWG magic header landing in bytes 1-3 (small s1/s2/s4
 * padding) would be corrupted and the packet dropped. The per-endpoint gate is
 * upstream's (StdNetBind.Open wraps every ReceiveFunc, WinRingBind does it in
 * receiveIPv4/6); this test pins the value test that keeps an all-zero entry
 * from arming the clear.
 */

package conn

import (
	"net/netip"
	"testing"
)

func TestReservedClearArmed(t *testing.T) {
	// An all-zero reserved value is indistinguishable from "unset" and must
	// not arm the clear.
	if reservedClearArmed([3]byte{0, 0, 0}) {
		t.Fatal("all-zero reserved must not count as reserved")
	}

	// Any non-zero byte (WARP anycast tag) arms the clear.
	if !reservedClearArmed([3]byte{0, 0, 1}) {
		t.Fatal("non-zero reserved (byte 3) must count as reserved")
	}
	if !reservedClearArmed([3]byte{0xAB, 0, 0}) {
		t.Fatal("non-zero reserved (byte 1) must count as reserved")
	}
}

func TestStdNetBindSetReservedForEndpointIsPerEndpoint(t *testing.T) {
	b := NewStdNetBind(nil).(*StdNetBind)
	ep := netip.MustParseAddrPort("127.0.0.1:51820")
	other := netip.MustParseAddrPort("192.0.2.1:2408")

	b.SetReservedForEndpoint(ep, [3]byte{0, 0, 1})

	b.reservedAccess.RLock()
	defer b.reservedAccess.RUnlock()
	if reserved, loaded := b.reservedForEndpoint[ep]; !loaded || !reservedClearArmed(reserved) {
		t.Fatal("the configured endpoint must be armed for the reserved clear")
	}
	if _, loaded := b.reservedForEndpoint[other]; loaded {
		t.Fatal("an endpoint with no reserved value must not be armed: it would corrupt an AWG magic header in bytes 1-3")
	}
}
