package authblob

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"myproxy/internal/cryptox"
	"myproxy/internal/wire"
)

func Make(slotSecret []byte, slotPub string, chain [16]byte, hop int) (string, error) {
	blob := wire.AuthBlob{
		ChainID:  chain[:],
		HopIndex: hop,
		UnixTs:   time.Now().Unix(),
		Nonce:    cryptox.Random(12),
		SlotPub:  slotPub,
	}
	plain, _ := json.Marshal(blob)
	key := cryptox.HKDF(slotSecret, "auth")
	ct, err := cryptox.Seal(key, chain[:], plain)
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(ct), nil
}

func Open(slotSecret []byte, chain [16]byte, b64 string) (*wire.AuthBlob, error) {
	raw, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	key := cryptox.HKDF(slotSecret, "auth")
	plain, err := cryptox.Open(key, chain[:], raw)
	if err != nil {
		return nil, err
	}
	var blob wire.AuthBlob
	if err := json.Unmarshal(plain, &blob); err != nil {
		return nil, err
	}
	if time.Since(time.Unix(blob.UnixTs, 0)) > 2*time.Minute || time.Until(time.Unix(blob.UnixTs, 0)) > 2*time.Minute {
		return nil, errors.New("auth timestamp skew")
	}
	return &blob, nil
}

func WrapSession(firstHopSlot []byte, chain [16]byte, session []byte) (string, error) {
	key := cryptox.HKDF(firstHopSlot, "sess:"+hex.EncodeToString(chain[:]))
	ct, err := cryptox.Seal(key, chain[:], session)
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(ct), nil
}

func UnwrapSession(firstHopSlot []byte, chain [16]byte, b64 string) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	key := cryptox.HKDF(firstHopSlot, "sess:"+hex.EncodeToString(chain[:]))
	return cryptox.Open(key, chain[:], raw)
}
