package node

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/http2"
	"myproxy/internal/camouflage"
	"myproxy/internal/wire"
)

func (n *Node) dialNext(domain, profile string) (net.Conn, *bufio.ReadWriter, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		ServerName:         domain,
		InsecureSkipVerify: n.InsecureTLS, // until real domains/certs
	}
	raw, err := tls.DialWithDialer(&net.Dialer{Timeout: 12 * time.Second}, "tcp", net.JoinHostPort(domain, n.PeerPort), cfg)
	if err != nil {
		return nil, nil, err
	}
	tr := &http2.Transport{}
	h2c, err := tr.NewClientConn(raw)
	if err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPost, "https://"+domain+camouflage.Path(profile), pr)
	if err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	req.Header = camouflage.Headers(profile)
	res, err := h2c.RoundTrip(req)
	if err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	if res.StatusCode >= 400 {
		_ = raw.Close()
		return nil, nil, fmt.Errorf("next hop status %s", res.Status)
	}
	rw := bufio.NewReadWriter(bufio.NewReader(res.Body), bufio.NewWriter(pw))
	return &pipeConn{c: raw, pw: pw, body: res.Body, h2c: h2c}, rw, nil
}

type pipeConn struct {
	c    net.Conn
	pw   *io.PipeWriter
	body io.ReadCloser
	h2c  *http2.ClientConn
}

func (p *pipeConn) Read(b []byte) (int, error)  { return p.body.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error) { return p.pw.Write(b) }
func (p *pipeConn) Close() error {
	_ = p.pw.Close()
	_ = p.body.Close()
	_ = p.h2c.Close()
	return p.c.Close()
}
func (p *pipeConn) LocalAddr() net.Addr                { return p.c.LocalAddr() }
func (p *pipeConn) RemoteAddr() net.Addr               { return p.c.RemoteAddr() }
func (p *pipeConn) SetDeadline(t time.Time) error      { return p.c.SetDeadline(t) }
func (p *pipeConn) SetReadDeadline(t time.Time) error  { return p.c.SetReadDeadline(t) }
func (p *pipeConn) SetWriteDeadline(t time.Time) error { return p.c.SetWriteDeadline(t) }

func copyFrames(dst io.Writer, src io.Reader, touch func()) error {
	for {
		f, err := wire.ReadFrame(src)
		if err != nil {
			return err
		}
		if touch != nil {
			touch()
		}
		if err := wire.WriteFrame(dst, f); err != nil {
			return err
		}
		if fl, ok := dst.(http.Flusher); ok {
			fl.Flush()
		}
	}
}
