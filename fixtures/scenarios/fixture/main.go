// A deliberately harmless, opt-in memory-forensics fixture for K3s/PodDump.
//
// One optimized, stripped Go 1.27.3 binary supports several Pod roles.  The
// roles leave different *kinds* of evidence in memory: decrypted heap data,
// two instances of the same return/local/call chain, buffered network bytes,
// and a child process plus a blocked channel send.  Nothing here is an exploit
// or an actual malware payload; canaries let the analyst score claims against
// known truth after the Core has been collected.
package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"time"
)

// These globals keep selected objects reachable through the capture point.
// A pointer's presence is still not proof of past behavior: the analyst must
// find the object, validate its fields, and connect it to execution context.
var liveConfig *Config
var liveFlow []*FlowRecord
var liveReceiver *ReceiverState
var liveSender *SenderState
var liveCommand *CommandState

// An empty select{} can make the Go runtime report a fatal deadlock when
// every other goroutine is deliberately parked. A timer keeps this fixture
// alive without creating additional application events.
func parkForever() {
	for {
		time.Sleep(3 * time.Second)
	}
}

type Config struct {
	Plaintext []byte
	Key       []byte
	Nonce     []byte
	Digest    [32]byte
}

type FlowRecord struct {
	Instance int
	Decoded  []byte
	Derived  []byte
	Final    []byte
	Digest   [32]byte
}

type ReceiverState struct {
	Conn   net.Conn
	Reader *bufio.Reader
	Writer *bufio.Writer
	Seen   []byte
}

type SenderState struct {
	Conn    net.Conn
	Payload []byte
}

type CommandState struct {
	Cmd     *exec.Cmd
	Output  *bytes.Buffer
	Pending chan []byte
	Payload []byte
}

func mustHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}

// runDecrypt simulates a fileless, decrypted configuration. The plaintext is
// deliberately absent as a string literal from this target binary.  The
// post-hoc ground-truth sidecar is not mounted into any Pod.
func runDecrypt() {
	key := mustHex("3b891633af4480a137d6a975af1fe1577ccdd0967b46a3347b5c85f1a5d28729")
	nonce := mustHex("27a294d1ac735804e9c1b6f2")
	sealed := mustHex("96ed0fc79d2fcd9b1b8c6a7bbb5ddaee8ec6c2978194397a939d78b3cea957cbee0bfe7a18e8947baeff16c169b841896c4403b5d0a2534c2d3299a3d1022d3ee16efccf8734711d86d3a2")
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	plain, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		panic(err)
	}
	liveConfig = &Config{Plaintext: plain, Key: key, Nonce: nonce, Digest: sha256.Sum256(plain)}
	fmt.Printf("READY mode=decrypt plain_len=%d sha256=%x\n", len(plain), liveConfig.Digest)
	for {
		time.Sleep(3 * time.Second)
		runtime.KeepAlive(liveConfig)
	}
}

// Each helper is a separate, non-inlined CALL.  The two iterations in runFlow
// execute the *same call sites* with different values, which tests whether a
// reconstruction algorithm preserves call instances rather than just a
// (caller, callee) pair.  Optimization remains enabled for all other code.
//go:noinline
func decodeToken(input []byte, salt byte) []byte {
	out := make([]byte, len(input))
	for i, b := range input {
		out[i] = (b ^ salt) + byte(i*3)
	}
	return out
}

//go:noinline
func deriveToken(decoded []byte, round byte) []byte {
	out := make([]byte, len(decoded))
	for i := range decoded {
		out[len(decoded)-1-i] = decoded[i] ^ (round + byte(i))
	}
	return out
}

//go:noinline
func buildRecord(instance int, decoded, derived []byte) *FlowRecord {
	final := make([]byte, len(derived))
	for i, b := range derived {
		final[i] = b + byte((i+instance)%13)
	}
	return &FlowRecord{Instance: instance, Decoded: decoded,
		Derived: derived, Final: final, Digest: sha256.Sum256(final)}
}

//go:noinline
func holdFlow(record *FlowRecord, decoded, derived []byte, gate <-chan struct{}) {
	// The receive parks this goroutine.  KeepAlive after the receive means
	// decoded/derived must remain live across the capture point in this frame.
	<-gate
	runtime.KeepAlive(record)
	runtime.KeepAlive(decoded)
	runtime.KeepAlive(derived)
}

func runFlow() {
	inputs := [][]byte{[]byte("FLOW-7N2A-first"), []byte("FLOW-9P5C-second")}
	gate := make(chan struct{})
	for i, input := range inputs {
		decoded := decodeToken(input, byte(0x31+i))
		derived := deriveToken(decoded, byte(0x11+i))
		record := buildRecord(i+1, decoded, derived)
		liveFlow = append(liveFlow, record)
		go holdFlow(record, decoded, derived, gate)
		fmt.Printf("READY mode=flow instance=%d final_len=%d sha256=%x\n",
			record.Instance, len(record.Final), record.Digest)
	}
	parkForever()
}

func runReceiver() {
	listener, err := net.Listen("tcp", ":18081")
	if err != nil {
		panic(err)
	}
	fmt.Println("READY mode=receiver listening=:18081")
	conn, err := listener.Accept()
	if err != nil {
		panic(err)
	}
	reader := bufio.NewReaderSize(conn, 512)
	// Peek fills buf but does not advance r.  The valid unread range is the
	// Reader's buf[r:w], not every byte in its backing array.
	seen, err := reader.Peek(27)
	if err != nil {
		panic(err)
	}
	writer := bufio.NewWriterSize(conn, 512)
	// No Flush call: buf[:n] has not yet been passed to this Writer's lower
	// layer.  It is *not* proof that the peer did or did not receive anything
	// else on this connection.
	n, err := writer.Write(mustHex("5245504c592d334436462d554e464c55534845442d494e2d53454544"))
	if err != nil {
		panic(err)
	}
	liveReceiver = &ReceiverState{Conn: conn, Reader: reader,
		Writer: writer, Seen: append([]byte(nil), seen...)}
	fmt.Printf("READY mode=receiver unread=%d unflushed=%d peer=%s\n",
		len(seen), n, conn.RemoteAddr())
	parkForever()
}

func runSender() {
	address := os.Getenv("SEED_ADDR")
	if address == "" {
		panic("SEED_ADDR is required")
	}
	var conn net.Conn
	var err error
	for tries := 0; tries < 40; tries++ {
		conn, err = net.DialTimeout("tcp", address, 2*time.Second)
		if err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		panic(err)
	}
	payload := mustHex("574952452d384d34422d46524f4d2d504545522d544f2d53454544")
	if _, err = conn.Write(payload); err != nil {
		panic(err)
	}
	liveSender = &SenderState{Conn: conn, Payload: payload}
	fmt.Printf("READY mode=sender sent=%d peer=%s\n", len(payload), conn.RemoteAddr())
	parkForever()
}

func runCommand() {
	// A bounded, harmless shell command gives the analyst a child PID and
	// exec.Cmd fields to correlate.  Deleting the Pod ends the child process.
	command := "printf " + string(mustHex("4b4446532d434d442d39475132")) + "; sleep 120"
	cmd := exec.Command("/bin/sh", "-c", command)
	output := new(bytes.Buffer)
	cmd.Stdout = output
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	pending := make(chan []byte) // intentionally unbuffered
	payload := mustHex("50454e44494e472d4348414e2d34483853")
	liveCommand = &CommandState{Cmd: cmd, Output: output,
		Pending: pending, Payload: payload}
	go func() {
		pending <- payload // blocked: the receiver never consumes it
	}()
	fmt.Printf("READY mode=command child_pid=%d pending_len=%d\n",
		cmd.Process.Pid, len(payload))
	parkForever()
}

func main() {
	switch os.Getenv("SCENARIO") {
	case "decrypt":
		runDecrypt()
	case "flow":
		runFlow()
	case "receiver":
		runReceiver()
	case "sender":
		runSender()
	case "decoy":
		fmt.Println("READY mode=decoy no-connection")
		parkForever()
	case "command":
		runCommand()
	default:
		panic("SCENARIO must be decrypt, flow, receiver, sender, decoy, or command")
	}
}
