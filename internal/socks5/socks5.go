package socks5

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"

	"myproxy/internal/engine"
	"myproxy/internal/logx"
)

func Serve(addr string, eng *engine.Engine, log *logx.Ring) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Add("info", "socks5 "+addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go handle(c, eng, log)
	}
}

func handle(c net.Conn, eng *engine.Engine, log *logx.Ring) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	nmethods := int(hdr[1])
	if _, err := io.ReadFull(c, make([]byte, nmethods)); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if req[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	host, err := readAddr(c, req[3])
	if err != nil {
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(c, portB); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	up, err := eng.OpenTCP(target)
	if err != nil {
		log.Add("error", "socks "+target+": "+err.Error())
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	pipe(c, up)
}

func readAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", err
		}
		b := make([]byte, lb[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", fmt.Errorf("bad atyp")
	}
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
}
