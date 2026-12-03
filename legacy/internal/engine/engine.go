package engine

import (
	"bufio"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"myproxy/internal/authblob"
	"myproxy/internal/camouflage"
	"myproxy/internal/clientcfg"
	"myproxy/internal/cryptox"
	"myproxy/internal/logx"
	"myproxy/internal/wire"
)

type Engine struct {
	Cfg     *clientcfg.File
	Log     *logx.Ring
	APIKey  string
	mu      sync.Mutex
	chainID [16]byte
	sess    []byte
	profs   map[string]string
	ok       bool
	enabled  bool
	degraded bool
	failed   string
	stop     chan struct{}
	wake     chan struct{}
}

func New(cfg *clientcfg.File, log *logx.Ring, apiKey string) *Engine {
	return &Engine{Cfg: cfg, Log: log, APIKey: apiKey, stop: make(chan struct{}), wake: make(chan struct{}, 1)}
}

func (e *Engine) Status() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return map[string]any{
		"connected":  e.ok,
		"enabled":    e.enabled,
		"degraded":   e.degraded,
		"failed_hop": e.failed,
		"chain_id":   hex.EncodeToString(e.chainID[:]),
		"profiles":   e.profs,
	}
}

func (e *Engine) SetEnabled(on bool) {
	e.mu.Lock()
	e.enabled = on
	if !on {
		e.ok = false
		e.degraded = false
		e.failed = ""
	}
	e.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *Engine) Start() {
	go e.loop()
}

func (e *Engine) Stop() {
	select {
	case <-e.stop:
	default:
		close(e.stop)
	}
}

func (e *Engine) loop() {
	for {
		e.mu.Lock()
		on := e.enabled
		e.mu.Unlock()
		if on {
			if err := e.announce(); err != nil {
				e.mu.Lock()
				e.ok = false
				e.mu.Unlock()
				e.Log.Add("error", "announce: "+err.Error())
			}
		}
		sec := e.Cfg.ReannounceSec
		if sec < 15 {
			sec = 15
		}
		if !on {
			sec = 3600
		}
		t := time.NewTimer(time.Duration(sec) * time.Second)
		select {
		case <-e.stop:
			t.Stop()
			return
		case <-e.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

func (e *Engine) announce() error {
	spec := e.activeChain()
	if spec == nil || len(spec.Hops) == 0 {
		return fmt.Errorf("no chain configured")
	}
	var chain [16]byte
	copy(chain[:], cryptox.Random(16))
	hops := make([]wire.Hop, 0, len(spec.Hops))
	var first *clientcfg.Server
	for i, id := range spec.Hops {
		srv := e.server(id)
		if srv == nil {
			return fmt.Errorf("unknown server %s", id)
		}
		if i == 0 {
			first = srv
		}
		secret, err := cryptox.DecodeKey(srv.SlotKey)
		if err != nil {
			return err
		}
		auth, err := authblob.Make(secret, srv.SlotPublic, chain, i)
		if err != nil {
			return err
		}
		dom := "localhost"
		if len(srv.Domains) > 0 {
			dom = srv.Domains[0]
		}
		hops = append(hops, wire.Hop{
			ServerID: srv.ServerID,
			Domain:   dom,
			AuthB64:  srv.SlotPublic + "." + auth,
		})
	}
	an := wire.Announce{
		Hops:     hops,
		HopIndex: 0,
		Skip:     wire.SkipPolicy{Mode: spec.SkipMode, MaxSkipN: spec.MaxSkipN, MaxSkipM: spec.MaxSkipM},
	}
	if an.Skip.Mode == "" {
		an.Skip.Mode = "auto"
	}
	if an.Skip.MaxSkipN == 0 {
		an.Skip.MaxSkipN = 1
	}
	if an.Skip.MaxSkipM == 0 {
		an.Skip.MaxSkipM = 2
	}
	frame := wire.Frame{Type: wire.TypeAnnounce, ChainID: chain, Payload: wire.Marshal(an)}
	conn, rw, err := e.dial(first, camouflage.HTTP2Site)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := wire.WriteFrame(rw.Writer, frame); err != nil {
		return err
	}
	_ = rw.Writer.Flush()
	ackF, err := wire.ReadFrame(rw.Reader)
	if err != nil {
		return err
	}
	var ack wire.AnnounceAck
	if err := wire.Unmarshal(ackF.Payload, &ack); err != nil {
		return err
	}
	if ack.Error != "" {
		return fmt.Errorf(ack.Error)
	}
	secret, _ := cryptox.DecodeKey(first.SlotKey)
	sess, err := authblob.UnwrapSession(secret, chain, ack.SessionB64)
	if err != nil {
		return fmt.Errorf("unwrap session: %w", err)
	}
	e.mu.Lock()
	e.chainID = chain
	e.sess = sess
	e.profs = ack.Profiles
	e.ok = true
	e.degraded = ack.FailedHop != ""
	e.failed = ack.FailedHop
	e.mu.Unlock()
	msg := fmt.Sprintf("chain ready %x hops=%d", chain[:4], len(hops))
	if ack.FailedHop != "" {
		msg += " degraded failed=" + ack.FailedHop
	}
	e.Log.Add("info", msg)
	return nil
}

func (e *Engine) activeChain() *clientcfg.ChainSpec {
	for i := range e.Cfg.Chains {
		if e.Cfg.Chains[i].Name == e.Cfg.Active || e.Cfg.Active == "" {
			return &e.Cfg.Chains[i]
		}
	}
	if len(e.Cfg.Chains) > 0 {
		return &e.Cfg.Chains[0]
	}
	return nil
}

func (e *Engine) server(id string) *clientcfg.Server {
	for i := range e.Cfg.Servers {
		if e.Cfg.Servers[i].ServerID == id {
			return &e.Cfg.Servers[i]
		}
	}
	return nil
}

func (e *Engine) firstServer() *clientcfg.Server {
	spec := e.activeChain()
	if spec == nil || len(spec.Hops) == 0 {
		return nil
	}
	return e.server(spec.Hops[0])
}

func (e *Engine) dial(srv *clientcfg.Server, profile string) (net.Conn, *bufio.ReadWriter, error) {
	domain := "localhost"
	if len(srv.Domains) > 0 {
		domain = srv.Domains[0]
	}
	port := e.Cfg.PeerPort
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		ServerName:         domain,
		InsecureSkipVerify: e.Cfg.InsecureTLS,
	}
	raw, err := tls.DialWithDialer(&net.Dialer{Timeout: 12 * time.Second}, "tcp", net.JoinHostPort(domain, port), cfg)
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
	req, _ := http.NewRequest(http.MethodPost, "https://"+domain+camouflage.Path(profile), pr)
	req.Header = camouflage.Headers(profile)
	res, err := h2c.RoundTrip(req)
	if err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	rw := bufio.NewReadWriter(bufio.NewReader(res.Body), bufio.NewWriter(pw))
	return &clientConn{raw: raw, pw: pw, body: res.Body, h2c: h2c}, rw, nil
}

type clientConn struct {
	raw  net.Conn
	pw   *io.PipeWriter
	body io.ReadCloser
	h2c  *http2.ClientConn
}

func (c *clientConn) Read(b []byte) (int, error)  { return c.body.Read(b) }
func (c *clientConn) Write(b []byte) (int, error) { return c.pw.Write(b) }
func (c *clientConn) Close() error {
	_ = c.pw.Close()
	_ = c.body.Close()
	_ = c.h2c.Close()
	return c.raw.Close()
}
func (c *clientConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *clientConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *clientConn) SetDeadline(t time.Time) error      { return nil }
func (c *clientConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *clientConn) SetWriteDeadline(t time.Time) error { return nil }

func (e *Engine) OpenTCP(target string) (net.Conn, error) {
	e.mu.Lock()
	if !e.ok {
		e.mu.Unlock()
		return nil, fmt.Errorf("no chain")
	}
	chain := e.chainID
	sess := append([]byte(nil), e.sess...)
	e.mu.Unlock()
	srv := e.firstServer()
	if srv == nil {
		return nil, fmt.Errorf("no first hop")
	}
	prof := camouflage.HTTP2Site
	if e.profs != nil {
		if p := e.profs[srv.ServerID]; p != "" {
			prof = p
		}
	}
	conn, rw, err := e.dial(srv, prof)
	if err != nil {
		return nil, err
	}
	meta := wire.StreamMeta{Proto: "tcp", Target: target}
	ct, err := cryptox.Seal(sess, chain[:], wire.Marshal(meta))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := wire.WriteFrame(rw.Writer, wire.Frame{Type: wire.TypeControl, ChainID: chain, Payload: ct}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = rw.Writer.Flush()
	return &tunConn{rw: rw, conn: conn, sess: sess, chain: chain}, nil
}

type tunConn struct {
	rw    *bufio.ReadWriter
	conn  net.Conn
	sess  []byte
	chain [16]byte
	rbuf  []byte
}

func (t *tunConn) Read(p []byte) (int, error) {
	if len(t.rbuf) > 0 {
		n := copy(p, t.rbuf)
		t.rbuf = t.rbuf[n:]
		return n, nil
	}
	f, err := wire.ReadFrame(t.rw.Reader)
	if err != nil {
		return 0, err
	}
	plain, err := cryptox.Open(t.sess, t.chain[:], f.Payload)
	if err != nil {
		return 0, err
	}
	n := copy(p, plain)
	if n < len(plain) {
		t.rbuf = append([]byte{}, plain[n:]...)
	}
	return n, nil
}

func (t *tunConn) Write(p []byte) (int, error) {
	ct, err := cryptox.Seal(t.sess, t.chain[:], p)
	if err != nil {
		return 0, err
	}
	if err := wire.WriteFrame(t.rw.Writer, wire.Frame{Type: wire.TypeData, ChainID: t.chain, Payload: ct}); err != nil {
		return 0, err
	}
	if err := t.rw.Writer.Flush(); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *tunConn) Close() error                       { return t.conn.Close() }
func (t *tunConn) LocalAddr() net.Addr                { return addr{"tcp", "127.0.0.1:0"} }
func (t *tunConn) RemoteAddr() net.Addr               { return addr{"tcp", "0.0.0.0:0"} }
func (t *tunConn) SetDeadline(time.Time) error        { return nil }
func (t *tunConn) SetReadDeadline(time.Time) error    { return nil }
func (t *tunConn) SetWriteDeadline(time.Time) error   { return nil }

type addr struct{ n, s string }

func (d addr) Network() string { return d.n }
func (d addr) String() string  { return d.s }
