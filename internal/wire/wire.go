package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

const (
	Magic     = "MPX1"
	Version   = 1
	ChainSize = 16

	TypeAnnounce    uint8 = 1
	TypeAnnounceAck uint8 = 2
	TypeData        uint8 = 3
	TypeKeepalive   uint8 = 4
	TypeError       uint8 = 5
	TypeControl     uint8 = 6
)

var ErrMagic = errors.New("bad magic")

type Frame struct {
	Type    uint8
	ChainID [ChainSize]byte
	Payload []byte
}

func Encode(f Frame) []byte {
	buf := make([]byte, 4+1+1+ChainSize+4+len(f.Payload))
	copy(buf[0:4], Magic)
	buf[4] = Version
	buf[5] = f.Type
	copy(buf[6:22], f.ChainID[:])
	binary.BigEndian.PutUint32(buf[22:26], uint32(len(f.Payload)))
	copy(buf[26:], f.Payload)
	return buf
}

func Decode(b []byte) (Frame, error) {
	if len(b) < 26 {
		return Frame{}, io.ErrUnexpectedEOF
	}
	if string(b[0:4]) != Magic {
		return Frame{}, ErrMagic
	}
	if b[4] != Version {
		return Frame{}, errors.New("unsupported version")
	}
	var f Frame
	f.Type = b[5]
	copy(f.ChainID[:], b[6:22])
	n := binary.BigEndian.Uint32(b[22:26])
	if int(n) > len(b)-26 {
		return Frame{}, io.ErrUnexpectedEOF
	}
	f.Payload = bytes.Clone(b[26 : 26+n])
	return f, nil
}

type Hop struct {
	ServerID string `json:"server_id"`
	Domain   string `json:"domain"`
	AuthB64  string `json:"auth"`
}

type SkipPolicy struct {
	Mode     string `json:"mode"` // auto|on|off
	MaxSkipN int    `json:"max_skip_n"`
	MaxSkipM int    `json:"max_skip_m"`
}

type Announce struct {
	Hops      []Hop      `json:"hops"`
	HopIndex  int        `json:"hop_index"`
	Skip      SkipPolicy `json:"skip"`
	ClientTag string     `json:"client_tag"`
}

type AnnounceAck struct {
	ChainIDHex    string            `json:"chain_id"`
	SessionB64    string            `json:"session"`
	SessionRawHex string            `json:"session_raw,omitempty"`
	Profiles      map[string]string `json:"profiles"`
	FailedHop     string            `json:"failed_hop,omitempty"`
	Error         string            `json:"error,omitempty"`
}

type AuthBlob struct {
	ChainID  []byte `json:"chain_id"`
	HopIndex int    `json:"hop_index"`
	UnixTs   int64  `json:"ts"`
	Nonce    []byte `json:"nonce"`
	SlotPub  string `json:"slot"` // public slot id, not the secret
}

type StreamMeta struct {
	Proto  string `json:"proto"` // tcp|udp
	Target string `json:"target"`
}

func Marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func Unmarshal(b []byte, v any) error {
	return json.Unmarshal(b, v)
}
