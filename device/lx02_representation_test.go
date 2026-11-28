package device

// LX02, step 1: the inbound element carries its payload as a slice and its pool slot as the original
// pointer. Behaviour is deliberately unchanged in this step - every element still comes from one
// MaxMessageSize slot - so these tests pin the REPRESENTATION CONTRACT the next step depends on:
//
//	buffer is the payload storage (sliceable to the packet)
//	slot   is what goes back to the message pool, and is nil when the storage did not come from it
//
// If a later change makes slot optional without teaching the return paths about it, these fail.

import (
	"testing"
)

func TestInboundElementBufferAndSlotAgree(t *testing.T) {
	device := &Device{}
	device.pool.messageBuffers = NewWaitPool(0, func() any { return &[MaxMessageSize]byte{} })

	slot := device.GetMessageBuffer()
	elem := &QueueInboundElement{slot: slot, buffer: slot[:]}
	elem.packet = elem.buffer[16:32]

	if len(elem.buffer) != MaxMessageSize {
		t.Fatalf("a pooled element must expose the whole slot, got %d", len(elem.buffer))
	}
	if &elem.buffer[0] != &elem.slot[0] {
		t.Fatal("buffer and slot must describe the same storage")
	}
	if &elem.packet[0] != &elem.buffer[16] {
		t.Fatal("packet must stay a view into buffer")
	}

	device.PutMessageBuffer(elem.slot)
}

func TestClearPointersDropsBothRepresentations(t *testing.T) {
	slot := &[MaxMessageSize]byte{}
	elem := &QueueInboundElement{slot: slot, buffer: slot[:], packet: slot[:]}

	elem.clearPointers()

	if elem.buffer != nil || elem.slot != nil || elem.packet != nil {
		t.Fatal("clearPointers must drop the slice, the slot and the packet together")
	}
}

// TestACompactElementNeedsNoSlot is the shape step 2 will produce: storage that did not come from the
// message pool has slot == nil, and the pool must not be asked to take a nil pointer. The typed-nil
// guard makes that safe even if a return path forgets the check.
func TestACompactElementNeedsNoSlot(t *testing.T) {
	device := &Device{}
	device.pool.messageBuffers = NewWaitPool(0, func() any { return &[MaxMessageSize]byte{} })

	compact := &QueueInboundElement{buffer: make([]byte, 1400)}
	if compact.slot != nil {
		t.Fatal("a compact element must not claim a pool slot")
	}

	// A return path that ignores the distinction must not poison the pool.
	device.PutMessageBuffer(compact.slot)

	buffer := device.GetMessageBuffer()
	if buffer == nil {
		t.Fatal("the pool handed out a nil buffer after a compact element's return")
	}
	_ = buffer[:]
}
