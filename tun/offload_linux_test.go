//go:build linux

package tun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// The GRO path hands [groToWrite] iovecs to writev. Each iovec starts with its own
// [virtioNetHdr] buffer at [iovVirtioNetHdrIdx]; the packet's headroom in the caller's
// buffer is no longer written to the TUN fd. An item removed from the coalescing table is
// never revisited by applyTCPCoalesceAccounting, and a packet that is not a GRO candidate
// is not inserted into the table at all, so both paths must still end up with an all-zero
// virtio header on their output iovec - otherwise a stale header reaches the kernel.
//
// Before the iovec representation the header lived in the packet buffer's headroom and had
// to be cleared explicitly; these tests pin that the property survives the representation
// change. The device tests cannot see this: the function only runs when a Linux TUN
// negotiates GRO.

const (
	groTestIPHeaderLen  = 20
	groTestTCPHeaderLen = 20
	groTestSegmentSize  = 100
)

var (
	groTestSource      = netip.MustParseAddrPort("192.0.2.1:1")
	groTestDestination = netip.MustParseAddrPort("192.0.2.2:1")
)

// tcp4GROPacket builds a syntactically valid IPv4/TCP packet with a virtio headroom, in the
// shape handleGRO reads: the packet starts at virtioNetHdrLen and fills the whole slice.
func tcp4GROPacket(source, destination netip.AddrPort, seq uint32, segmentSize int) []byte {
	totalLen := groTestIPHeaderLen + groTestTCPHeaderLen + segmentSize
	// The capacity is what lets coalescing append in place: a buffer with no growing room is an
	// "insufficient capacity" result, not the invalid-checksum one this fixture is about.
	packet := make([]byte, virtioNetHdrLen+totalLen, 65535)
	ipHeader := packet[virtioNetHdrLen:]
	ipHeader[0] = 0x45 // IPv4, 5 words of header
	binary.BigEndian.PutUint16(ipHeader[2:], uint16(totalLen))
	binary.BigEndian.PutUint16(ipHeader[4:], 1) // identification
	ipHeader[8] = 64                            // TTL
	ipHeader[9] = unix.IPPROTO_TCP
	source4 := source.Addr().As4()
	destination4 := destination.Addr().As4()
	copy(ipHeader[12:16], source4[:])
	copy(ipHeader[16:20], destination4[:])
	binary.BigEndian.PutUint16(ipHeader[10:], 0)
	binary.BigEndian.PutUint16(ipHeader[10:], ^Checksum(ipHeader[:groTestIPHeaderLen], 0))

	tcpHeader := ipHeader[groTestIPHeaderLen:]
	binary.BigEndian.PutUint16(tcpHeader[0:], source.Port())
	binary.BigEndian.PutUint16(tcpHeader[2:], destination.Port())
	binary.BigEndian.PutUint32(tcpHeader[4:], seq)
	binary.BigEndian.PutUint32(tcpHeader[8:], 1) // acknowledgement number
	tcpHeader[12] = 5 << 4                       // data offset
	tcpHeader[13] = tcpFlagACK
	binary.BigEndian.PutUint16(tcpHeader[14:], 3000) // window
	binary.BigEndian.PutUint16(tcpHeader[16:], 0)
	for i := 0; i < segmentSize; i++ {
		tcpHeader[groTestTCPHeaderLen+i] = byte(i)
	}
	pseudoHeader := PseudoHeaderChecksum(unix.IPPROTO_TCP, ipHeader[12:16], ipHeader[16:20], uint16(groTestTCPHeaderLen+segmentSize))
	binary.BigEndian.PutUint16(tcpHeader[16:], ^Checksum(tcpHeader, pseudoHeader))
	return packet
}

// poisonVirtioHeader fills the headroom with a recognisable pattern, the way a buffer that came
// back from an earlier GRO cycle carries one, and fails if the pattern did not land there.
func poisonVirtioHeader(t *testing.T, packet []byte) {
	t.Helper()
	poison := bytes.Repeat([]byte{0xAB}, virtioNetHdrLen)
	copy(packet[:virtioNetHdrLen], poison)
	if !bytes.Equal(packet[:virtioNetHdrLen], poison) {
		t.Fatal("the test failed to poison the virtio header, so the clear below would prove nothing")
	}
}

func requireClearedVirtioHeader(t *testing.T, header []byte) {
	t.Helper()
	if len(header) < virtioNetHdrLen {
		t.Fatalf("the output iovec carries %d bytes of virtio header, want at least %d", len(header), virtioNetHdrLen)
	}
	zero := make([]byte, virtioNetHdrLen)
	if !bytes.Equal(header[:virtioNetHdrLen], zero) {
		t.Fatalf("the virtio header still carries %x after GRO, so the packet would be written to the TUN fd with a stale header", header[:virtioNetHdrLen])
	}
}

// findOutputIov returns the output iovec whose head packet is pkt.
func findOutputIov(t *testing.T, wi *groToWrite, pkt []byte) [][]byte {
	t.Helper()
	for _, iov := range wi.iovs {
		if len(iov) > iovHeadPacketIdx && &iov[iovHeadPacketIdx][0] == &pkt[0] {
			return iov
		}
	}
	t.Fatalf("the packet was not handed to writev (%d output iovecs)", len(wi.iovs))
	return nil
}

// The item dropped from the table because its checksum is invalid is still written back: it
// was appended to the iovecs when it was inserted, and the delete happens on the next packet.
// Its output iovec must carry an empty virtio header whatever the input headroom holds.
func TestHandleGROClearsTheVirtioHeaderOfADroppedItem(t *testing.T) {
	first := tcp4GROPacket(groTestSource, groTestDestination, 1, groTestSegmentSize)
	// A wrong transport checksum is what makes the item invalid when the next segment meets it.
	first[virtioNetHdrLen+groTestIPHeaderLen+16] ^= 0xFF
	if checksumValid(first[virtioNetHdrLen:], groTestIPHeaderLen, unix.IPPROTO_TCP, false) {
		t.Fatal("the first packet must carry an invalid TCP checksum")
	}
	poisonVirtioHeader(t, first)

	second := tcp4GROPacket(groTestSource, groTestDestination, 1+groTestSegmentSize, groTestSegmentSize)
	third := tcp4GROPacket(groTestSource, groTestDestination, 1+2*groTestSegmentSize, groTestSegmentSize)
	if !checksumValid(second[virtioNetHdrLen:], groTestIPHeaderLen, unix.IPPROTO_TCP, false) {
		t.Fatal("the second packet must be valid, otherwise it is rejected instead of meeting the item")
	}

	buffers := [][]byte{first, second, third}
	wi := newGROToWrite()
	err := handleGRO(buffers, virtioNetHdrLen, newTCPGROTable(), newUDPGROTable(), 0, &wi)
	if err != nil {
		t.Fatalf("handleGRO failed: %s", err)
	}
	iov := findOutputIov(t, &wi, first[virtioNetHdrLen:])
	if len(iov) != iovSinglePacketLen {
		t.Fatalf("the dropped item must be written back as a single packet, iovec has %d entries", len(iov))
	}
	requireClearedVirtioHeader(t, iov[iovVirtioNetHdrIdx])
}

// A packet that is not a GRO candidate is a passthrough: it is appended to the write iovecs
// unchanged, and its virtio header must be empty before it is written.
func TestHandleGROClearsTheVirtioHeaderOfAPassthroughPacket(t *testing.T) {
	packet := tcp4GROPacket(groTestSource, groTestDestination, 1, groTestSegmentSize)
	poisonVirtioHeader(t, packet)

	buffers := [][]byte{packet}
	wi := newGROToWrite()
	// TCP GRO disabled makes the packet a passthrough, which is the groResultNoop path.
	err := handleGRO(buffers, virtioNetHdrLen, newTCPGROTable(), newUDPGROTable(), tcpGRODisabled, &wi)
	if err != nil {
		t.Fatalf("handleGRO failed: %s", err)
	}
	if len(wi.iovs) != 1 {
		t.Fatalf("the passthrough packet must produce one write iovec, got %d", len(wi.iovs))
	}
	if len(wi.iovs[0]) != iovSinglePacketLen {
		t.Fatalf("the passthrough packet must be written as a single packet, iovec has %d entries", len(wi.iovs[0]))
	}
	requireClearedVirtioHeader(t, wi.iovs[0][iovVirtioNetHdrIdx])
}
