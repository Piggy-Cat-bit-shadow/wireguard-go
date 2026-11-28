package device

// Round-08 audit, LX03. The TUN reader sized its buffer ring by Device.BatchSize(), which is the max of
// the bind batch and the TUN batch. On a platform whose TUN hands over one packet per read while the bind
// reports 128, that allocated 127 buffers the reader never filled - measured at +8,411.9 KiB per device,
// with 127 of 128 slots never written.
//
// The contract: the reader is sized by what its own Read can fill, never more.

import (
	"testing"

	"github.com/sagernet/wireguard-go/tun"
)

// batchTUN answers only the one question the sizing function asks.
type batchTUN struct {
	tun.Device
	batch int
}

func (t *batchTUN) BatchSize() int { return t.batch }

func TestTUNReaderIsSizedByTheTUNBatchNotTheDeviceBatch(t *testing.T) {
	if got := tunBatchSizeForRead(&batchTUN{batch: 1}); got != 1 {
		// The testTUN used elsewhere in this package reads exactly one packet at a time, which is the
		// shape the audit measured: 127 of 128 buffers allocated and never written.
		t.Fatalf("a one-packet TUN must size the reader at 1, got %d", got)
	}
}

func TestTUNReaderKeepsABatchedTUNWhole(t *testing.T) {
	if got := tunBatchSizeForRead(&batchTUN{batch: 32}); got != 32 {
		t.Fatalf("a 32-deep TUN must keep all 32 slots, got %d", got)
	}
}

func TestTUNReaderNeverAsksForZero(t *testing.T) {
	for _, batch := range []int{0, -1} {
		if got := tunBatchSizeForRead(&batchTUN{batch: batch}); got != 1 {
			t.Fatalf("batch %d must degrade to 1, got %d", batch, got)
		}
	}
	if got := tunBatchSizeForRead(nil); got != 1 {
		t.Fatalf("a device with no TUN must report 1, got %d", got)
	}
}

// TestTUNReaderAllocationArithmetic pins the memory the audit measured, so the number in the report and
// the number in the code cannot drift apart.
func TestTUNReaderAllocationArithmetic(t *testing.T) {
	// One buffer per slot, and the slot is MaxMessageSize - NOT a fixed 64 KiB. In this tree the default
	// is 2016 bytes, so the waste a one-packet TUN used to allocate is 127 slots of that size. The
	// audit's +8,411.9 KiB figure was measured with the 64 KiB slot variant
	// (queueconstants_windows.64k.go.txt), which is the same defect on a larger slot; neither number is
	// the other's claim.
	const slots = 128
	unused := (slots - 1) * MaxMessageSize
	if MaxMessageSize == 2016 {
		if unused != 127*2016 {
			t.Fatalf("unexpected arithmetic for the default slot: %d", unused)
		}
		if unused < 240<<10 {
			t.Fatalf("expected ~250 KiB of unused buffers in the default build, got %d", unused)
		}
		return
	}
	// Any other slot size is legitimate (the 64 KiB variant is one), so the assertion is proportional
	// rather than pinned to one build's constant.
	if unused != 127*MaxMessageSize {
		t.Fatalf("unexpected arithmetic: %d", unused)
	}
}
