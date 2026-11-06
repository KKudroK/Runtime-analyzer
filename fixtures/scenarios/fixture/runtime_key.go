// A controlled, benign runtime-key case. The decryption key is supplied by
// Kubernetes at process start and is not compiled into this executable.
// The analyst is given only the PodDump Core and manifest, not the Secret.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"time"
)

var retainedPlaintext []byte
var retainedKey []byte

func decodeHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}

func main() {
	keyHex := os.Getenv("RUNTIME_KEY_HEX")
	if len(keyHex) != 64 {
		panic("RUNTIME_KEY_HEX must contain a 256-bit key")
	}
	key := decodeHex(keyHex)
	nonce := decodeHex("27a294d1ac735804e9c1b6f2")
	sealed := decodeHex("96ed0fc79d2fcd9b1b8c6a7bbb5ddaee8ec6c2978194397a939d78b3cea957cbee0bfe7a18e8947baeff16c169b841896c4403b5d0a2534c2d3299a3d1022d3ee16efccf8734711d86d3a2")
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
	retainedPlaintext, retainedKey = plain, key
	fmt.Printf("READY mode=runtime-key plain_len=%d sha256=%x\n", len(plain), sha256.Sum256(plain))
	for {
		time.Sleep(3 * time.Second)
		runtime.KeepAlive(retainedPlaintext)
		runtime.KeepAlive(retainedKey)
	}
}
