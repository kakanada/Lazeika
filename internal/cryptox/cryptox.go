package cryptox

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const (
	KeySize   = 32
	NonceSize = chacha20poly1305.NonceSize
	KeyPrefix = "mpk1."
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func Random(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(err)
	}
	return b
}

func HKDF(key []byte, info string) []byte {
	out := make([]byte, KeySize)
	r := hkdf.New(sha3.New256, key, nil, []byte(info))
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err)
	}
	return out
}

func Seal(key, ad, plain []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := Random(NonceSize)
	ct := aead.Seal(nil, nonce, plain, ad)
	return append(nonce, ct...), nil
}

func Open(key, ad, blob []byte) ([]byte, error) {
	if len(blob) < NonceSize+16 {
		return nil, errors.New("ciphertext too short")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce, ct := blob[:NonceSize], blob[NonceSize:]
	return aead.Open(nil, nonce, ct, ad)
}

func EncodeKey(raw []byte) string {
	return KeyPrefix + strings.ToLower(b32.EncodeToString(raw))
}

func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, KeyPrefix) {
		return nil, errors.New("unknown key prefix")
	}
	raw, err := b32.DecodeString(strings.ToUpper(strings.TrimPrefix(s, KeyPrefix)))
	if err != nil {
		return nil, err
	}
	if len(raw) != KeySize {
		return nil, errors.New("bad key length")
	}
	return raw, nil
}
