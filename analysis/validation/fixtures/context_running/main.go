package main

import (
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"time"
)

type Client struct {
	File     *os.File
	Token    string
	Values   map[string]int
	Buffered chan [8]byte
}

var observed int
var spinCounter atomic.Uint64

//go:noinline
func spinner(ready chan<- string) {
	ready <- "spin"
	for {
		spinCounter.Add(1)
	}
}

//go:noinline
func (c *Client) Handle(ready chan<- string) {
	var input [32]byte
	ready <- "file_read"
	_, _ = c.File.Read(input[:]) // The pipe writer stays open: this goroutine blocks.
	observed += len(c.Token) + c.Values["alpha"] + len(c.Buffered)
	runtime.KeepAlive(c)
}

//go:noinline
func sender(ch chan<- [8]byte, ready chan<- string) {
	ready <- "send"
	ch <- [8]byte{'W', 'A', 'I', 'T', '-', '0', '0', '1'}
}

//go:noinline
func receiver(ch <-chan [8]byte, ready chan<- string) {
	ready <- "receive"
	value := <-ch
	observed += int(value[0])
}

//go:noinline
func selector(a, b <-chan [8]byte, ready chan<- string) {
	ready <- "select"
	select {
	case value := <-a:
		observed += int(value[0])
	case value := <-b:
		observed += int(value[0])
	case <-time.After(24 * time.Hour):
		observed++
	}
}

//go:noinline
func sleeper(ready chan<- string) {
	ready <- "sleep"
	time.Sleep(24 * time.Hour)
	observed++
}

func main() {
	reader, writer, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	client := &Client{
		File: reader, Token: "MEMORY-CONTEXT-TOKEN-8VQ4",
		Values: map[string]int{"alpha": 17, "beta": 29},
		Buffered: make(chan [8]byte, 4),
	}
	client.Buffered <- [8]byte{'B', 'U', 'F', '-', 'A', '0', '0', '1'}
	client.Buffered <- [8]byte{'B', 'U', 'F', '-', 'B', '0', '0', '2'}
	ready := make(chan string)
	go client.Handle(ready)
	go sender(make(chan [8]byte), ready)
	go receiver(make(chan [8]byte), ready)
	go selector(make(chan [8]byte), make(chan [8]byte), ready)
	go sleeper(ready)
	go spinner(ready)
	for i := 0; i < 6; i++ {
		fmt.Println("worker_start", <-ready)
	}
	time.Sleep(3 * time.Second)
	if err := os.WriteFile("/tmp/context_probe_ready", []byte("ready\n"), 0600); err != nil {
		panic(err)
	}
	fmt.Println("ready", "map=alpha:17,beta:29", "buffered=BUF-A001,BUF-B002")
	// Hold the pipe writer and Client's only ordinary owner until capture.
	// The Client's runtime path remains the blocked Handle goroutine.
	runtime.KeepAlive(client)
	runtime.KeepAlive(writer)
	select {}
}
