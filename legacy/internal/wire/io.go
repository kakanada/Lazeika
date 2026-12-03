package wire

import (
	"encoding/binary"
	"io"
)

func WriteFrame(w io.Writer, f Frame) error {
	_, err := w.Write(Encode(f))
	return err
}

func ReadFrame(r io.Reader) (Frame, error) {
	hdr := make([]byte, 26)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[22:26])
	if n > 8<<20 {
		return Frame{}, io.ErrUnexpectedEOF
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Decode(append(hdr, payload...))
}
