package device

// Round-08 audit, LX02 prerequisite. The GC-time drain of an inbound queue (device/channels.go
// flushInboundQueue) returns every slot of every container, including slots the container never filled.
// PutMessageBuffer stored those typed nils in the sync.Pool, and the next receiver sliced one:
//
//	device.GetMessageBuffer() -> typed nil -> bufsArrs[i][:] -> panic
//
// These tests pin the pool contract that makes the compact-buffer change (LX02) safe to attempt.

import (
	"testing"
)

func TestPutMessageBufferDropsNil(t *testing.T) {
	device := &Device{}
	device.pool.messageBuffers = NewWaitPool(0, func() any { return &[MaxMessageSize]byte{} })

	// Poison the pool the way the drain does.
	device.PutMessageBuffer(nil)
	device.PutMessageBuffer(nil)

	for i := 0; i < 4; i++ {
		buffer := device.GetMessageBuffer()
		if buffer == nil {
			t.Fatalf("get %d returned a nil buffer: a typed nil from PutMessageBuffer(nil) reached the pool", i)
		}
		// The receive loop slices it immediately; this is the operation that used to panic.
		_ = buffer[:]
	}
}

// TestPutMessageBufferStillReusesARealBuffer proves the guard did not turn the pool into a no-op.
func TestPutMessageBufferStillReusesARealBuffer(t *testing.T) {
	device := &Device{}
	allocations := 0
	device.pool.messageBuffers = NewWaitPool(0, func() any {
		allocations++
		return &[MaxMessageSize]byte{}
	})

	buffer := device.GetMessageBuffer()
	device.PutMessageBuffer(buffer)
	again := device.GetMessageBuffer()

	if allocations != 1 {
		t.Fatalf("the pool allocated %d times; a returned buffer must be reused", allocations)
	}
	if again != buffer {
		t.Fatal("the pool did not hand back the buffer that was put in")
	}
}
