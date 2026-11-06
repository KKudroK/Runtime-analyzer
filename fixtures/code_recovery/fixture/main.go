package main

import (
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"time"
)

// Case is retained so a Core can contain both compiled code and live values.
type Case struct {
	Label    string
	Input    string
	Salt     byte
	Encoded  []byte
	Blocks   [][]byte
	Digest   uint64
	Verified bool
}

var retained *Case

func normalizeLabel(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ToLower(s)
	return strings.ReplaceAll(s, " ", "-")
}

func checksum(data []byte) uint64 {
	const offset uint64 = 14695981039346656037
	const prime uint64 = 1099511628211
	h := offset
	for i, b := range data {
		h ^= uint64(b) + uint64(i&7)
		h *= prime
		h ^= h >> 29
	}
	return h
}

func transform(data []byte, salt byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		v := b ^ (salt + byte(i*17))
		out[i] = (v << 3) | (v >> 5)
	}
	return out
}

func splitBlocks(data []byte, width int) [][]byte {
	if width <= 0 {
		return nil
	}
	var blocks [][]byte
	for start := 0; start < len(data); start += width {
		end := start + width
		if end > len(data) {
			end = len(data)
		}
		blocks = append(blocks, bytes.Clone(data[start:end]))
	}
	return blocks
}

func makeCase(label, input string, salt byte) *Case {
	clean := normalizeLabel(label)
	encoded := transform([]byte(input), salt)
	return &Case{
		Label:   clean,
		Input:   input,
		Salt:    salt,
		Encoded: encoded,
		Blocks:  splitBlocks(encoded, 7),
		Digest:  checksum(encoded),
	}
}

func verifyCase(c *Case) bool {
	if c == nil || checksum(c.Encoded) != c.Digest {
		return false
	}
	if !bytes.Equal(transform([]byte(c.Input), c.Salt), c.Encoded) {
		return false
	}
	joined := bytes.Join(c.Blocks, nil)
	return bytes.Equal(joined, c.Encoded)
}

//go:noinline
func holdCase(c *Case) {
	for {
		time.Sleep(3 * time.Second)
		runtime.KeepAlive(c)
	}
}

func main() {
	c := makeCase(
		"  Canary Queue  ",
		"route=blue;ticket=Q7K4;operation=archive;batch=23",
		0x5d,
	)
	c.Verified = verifyCase(c)
	retained = c
	fmt.Printf("ready label=%s verified=%t digest=%016x\n", c.Label, c.Verified, c.Digest)
	go holdCase(c)
	select {}
}
