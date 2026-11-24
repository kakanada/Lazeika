package main

import (
	"crypto/cipher"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"myproxy/internal/cryptox"
)

func main() {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 0x11
	}
	fmt.Println("hkdf", hex.EncodeToString(cryptox.HKDF(key, "auth")))
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = 0x22
	}
	ct := aead.Seal(nil, nonce, []byte("hello-myproxy"), []byte("ad"))
	fmt.Println("ct", hex.EncodeToString(append(append([]byte{}, nonce...), ct...)))
	_ = cipher.AEAD(aead)
}
