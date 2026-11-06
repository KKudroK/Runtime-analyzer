// A harmless Go 1.27.3 memory-forensics fixture for PodDump.
//
// The only application payload is created inside launch and passed to a
// goroutine. No package-level variable holds the payload, its slice header,
// or its channel. The goroutine parks at a channel receive and KeepAlive after
// that receive forces the slice to remain reachable through its frame. The
// test asks whether an analyzer can find a stack-rooted value that an
// application-global-only traversal cannot name.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"
	"time"
)

// Decoding the fixture bytes at runtime avoids embedding the exact plaintext
// as one contiguous string in the binary. These are test data, not a secret.
//go:noinline
func makePayload() []byte {
	encoded, err := hex.DecodeString("666174767e187a7b796c18677a7a61187e717366180705070304040501")
	if err != nil {
		panic(err)
	}
	for i := range encoded {
		encoded[i] ^= 0x35
	}
	return encoded
}

// The receive never completes in this fixture. KeepAlive lies after it so
// the payload argument remains a live pointer in this goroutine's frame at
// the capture point. The payload's backing bytes may reside on the Go heap;
// "stack-only" here describes its *application root*, not its storage class.
//go:noinline
func holdPayload(payload []byte, gate <-chan struct{}) {
	<-gate
	runtime.KeepAlive(payload)
}

//go:noinline
func launch() {
	payload := makePayload()
	gate := make(chan struct{})
	go holdPayload(payload, gate)
	fmt.Printf("READY fixture=stack-only len=%d sha256=%x\n", len(payload), sha256.Sum256(payload))
}

func main() {
	launch()
	// launch's local frame is gone before this collection point. Force one
	// complete GC so any retained payload must still be reachable somewhere.
	runtime.GC()
	for {
		time.Sleep(3 * time.Second)
	}
}
