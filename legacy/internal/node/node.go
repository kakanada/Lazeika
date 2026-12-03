package node

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
	"myproxy/internal/authblob"
	"myproxy/internal/camouflage"
	"myproxy/internal/cryptox"
	"myproxy/internal/logx"
	"myproxy/internal/session"
	"myproxy/internal/store"
	"myproxy/internal/wire"
)

type Node struct {
	DataDir      string
	Store        *store.Store
	Chains       *session.Table
	Log          *logx.Ring
	InsecureTLS  bool
	PeerPort     string
	MgmtKey      string
	AdminPass    string
	decoy        fs.FS
	panel        fs.FS
	sessMu       sync.Mutex
	cookie       map[string]string // token -> role:user
}

func New(dataDir string, decoy, panel fs.FS) (*Node, error) {
	st, err := store.Open(filepath.Join(dataDir, "node.db"))
	if err != nil {
		return nil, err
	}
	admin, key, err := st.EnsureBootstrap(dataDir)
	if err != nil {
		return nil, err
	}
	n := &Node{
		DataDir:     dataDir,
		Store:       st,
		Chains:      session.New(150 * time.Second),
		Log:         logx.New(2000),
		PeerPort:    "443",
		MgmtKey:     strings.TrimSpace(key),
		AdminPass:   admin,
		cookie:      map[string]string{},
	}
	if sub, err := fs.Sub(decoy, "decoy"); err == nil {
		n.decoy = sub
	} else {
		n.decoy = decoy
	}
	if sub, err := fs.Sub(panel, "panel"); err == nil {
		n.panel = sub
	} else {
		n.panel = panel
	}
	n.Log.Add("info", "node bootstrap server_id="+st.Get("server_id", ""))
	if admin != "" {
		n.Log.Add("info", "initial admin password written to data/admin.password")
	}
	return n, nil
}

func (n *Node) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/assets/", http.FileServer(http.FS(n.decoy)))
	mux.HandleFunc("/admin", n.serveAdmin)
	mux.HandleFunc("/admin/", n.serveAdmin)
	mux.HandleFunc("/portal", n.servePortal)
	mux.HandleFunc("/portal/", n.servePortal)
	mux.HandleFunc("/v1/", n.manage)
	mux.HandleFunc("/", n.root)
	return mux
}

func (n *Node) root(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && camouflage.IsProxyPath(r.URL.Path) {
		n.handleProxy(w, r)
		return
	}
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		http.ServeFileFS(w, r, n.decoy, "index.html")
		return
	}
	http.FileServer(http.FS(n.decoy)).ServeHTTP(w, r)
}

func (n *Node) serveAdmin(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/admin", "/admin/":
		http.ServeFileFS(w, r, n.panel, "admin.html")
	case "/admin/api/login":
		n.adminLogin(w, r)
	case "/admin/api/settings":
		n.adminSettings(w, r)
	case "/admin/api/clients":
		n.adminClients(w, r)
	case "/admin/api/chains":
		n.requireAdmin(w, r, func() { n.writeJSON(w, n.chainView()) })
	case "/admin/api/log":
		n.requireAdmin(w, r, func() { n.writeJSON(w, n.Log.All()) })
	case "/admin/api/slots":
		n.adminAddSlots(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (n *Node) servePortal(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/portal", "/portal/":
		http.ServeFileFS(w, r, n.panel, "portal.html")
	case "/portal/api/login":
		n.portalLogin(w, r)
	case "/portal/api/me":
		n.portalMe(w, r)
	case "/portal/api/config":
		n.portalConfig(w, r)
	case "/portal/api/qr":
		n.portalQR(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (n *Node) handleProxy(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no flush", 500)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(200)
	fl.Flush()

	first, err := wire.ReadFrame(r.Body)
	if err != nil {
		n.Log.Add("error", "read first frame: "+err.Error())
		return
	}
	switch first.Type {
	case wire.TypeAnnounce:
		n.handleAnnounce(w, r.Body, first)
	case wire.TypeControl, wire.TypeData, wire.TypeKeepalive:
		n.handleStream(w, r.Body, first)
	default:
		n.Log.Add("error", "unknown frame type")
	}
}

func (n *Node) handleAnnounce(w http.ResponseWriter, body io.Reader, first wire.Frame) {
	var an wire.Announce
	if err := wire.Unmarshal(first.Payload, &an); err != nil {
		n.writeErr(w, first.ChainID, "bad announce")
		return
	}
	st := n.Store.LoadSettings()
	if an.HopIndex < 0 || an.HopIndex >= len(an.Hops) {
		n.writeErr(w, first.ChainID, "bad hop index")
		return
	}
	me := an.Hops[an.HopIndex]
	if st.ServerID != "" && me.ServerID != "" && me.ServerID != st.ServerID {
		n.writeErr(w, first.ChainID, "wrong server")
		return
	}
	slotPub, authB64 := splitAuth(me.AuthB64)
	slot, err := n.Store.SlotByPublic(slotPub)
	if err != nil {
		n.writeErr(w, first.ChainID, "unknown slot")
		return
	}
	blob, err := authblob.Open(slot.Secret, first.ChainID, authB64)
	if err != nil {
		n.writeErr(w, first.ChainID, "auth failed")
		return
	}
	if blob.SlotPub != slot.PublicID {
		n.writeErr(w, first.ChainID, "slot mismatch")
		return
	}

	origIndex := an.HopIndex
	last := origIndex == len(an.Hops)-1
	prof := camouflage.Pick(splitCSV(st.Profiles))
	ch := &session.Chain{
		ID:       first.ChainID,
		Hops:     hopIDs(an.Hops),
		Skip:     session.Skip{Mode: an.Skip.Mode, MaxSkipN: an.Skip.MaxSkipN, MaxSkipM: an.Skip.MaxSkipM},
		Profile:  prof,
		SlotPub:  slot.PublicID,
		IsExit:   last,
		LastSeen: time.Now(),
	}
	if !last {
		ch.NextDomain = an.Hops[an.HopIndex+1].Domain
	}

	var ack wire.AnnounceAck
	if last {
		if !st.AllowExit {
			n.writeErr(w, first.ChainID, "exit disabled")
			return
		}
		sess := cryptox.Random(cryptox.KeySize)
		ch.SessionKey = sess
		if err := n.Chains.Put(ch); err != nil {
			n.writeErr(w, first.ChainID, err.Error())
			return
		}
		wrapped, err := authblob.WrapSession(slot.Secret, first.ChainID, sess)
		if err != nil {
			n.writeErr(w, first.ChainID, "wrap session")
			return
		}
		ack = wire.AnnounceAck{
			ChainIDHex:     hex.EncodeToString(first.ChainID[:]),
			SessionB64:     wrapped,
			SessionRawHex:  hex.EncodeToString(sess),
			Profiles:       map[string]string{st.ServerID: prof},
		}
	} else {
		if !st.AllowRelay {
			n.writeErr(w, first.ChainID, "relay disabled")
			return
		}
		an.HopIndex++
		nextFrame := wire.Frame{Type: wire.TypeAnnounce, ChainID: first.ChainID, Payload: wire.Marshal(an)}
		fwd, err := n.announceNext(ch.NextDomain, prof, nextFrame)
		if err != nil {
			n.Log.Add("error", "next hop "+ch.NextDomain+": "+err.Error())
			if canExitDegraded(an, st.AllowExit) {
				ch.IsExit = true
				ch.Degraded = true
				ch.Skipped = 1
				sess := cryptox.Random(cryptox.KeySize)
				ch.SessionKey = sess
				if err := n.Chains.Put(ch); err != nil {
					n.writeErr(w, first.ChainID, err.Error())
					return
				}
				wrapped, _ := authblob.WrapSession(slot.Secret, first.ChainID, sess)
				ack = wire.AnnounceAck{
					ChainIDHex:    hex.EncodeToString(first.ChainID[:]),
					SessionB64:    wrapped,
					SessionRawHex: hex.EncodeToString(sess),
					Profiles:      map[string]string{st.ServerID: prof},
					FailedHop:     ch.NextDomain,
				}
			} else {
				n.writeErr(w, first.ChainID, "hop unavailable:"+ch.NextDomain)
				return
			}
		} else {
			ack = *fwd
			if raw, err := hex.DecodeString(ack.SessionRawHex); err == nil && len(raw) == cryptox.KeySize {
				ch.SessionKey = raw
			}
			if err := n.Chains.Put(ch); err != nil {
				n.writeErr(w, first.ChainID, err.Error())
				return
			}
			if ack.Profiles == nil {
				ack.Profiles = map[string]string{}
			}
			ack.Profiles[st.ServerID] = prof
			if origIndex == 0 && ch.SessionKey != nil {
				if wrapped, err := authblob.WrapSession(slot.Secret, first.ChainID, ch.SessionKey); err == nil {
					ack.SessionB64 = wrapped
				}
				ack.SessionRawHex = ""
			}
		}
	}
	_ = blob
	_ = wire.WriteFrame(w, wire.Frame{Type: wire.TypeAnnounceAck, ChainID: first.ChainID, Payload: wire.Marshal(ack)})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	n.Log.Add("info", fmt.Sprintf("chain announced %x hop=%d exit=%v", first.ChainID[:4], an.HopIndex, ch.IsExit))
	_ = body
}

func canExitDegraded(an wire.Announce, allowExit bool) bool {
	if !allowExit {
		return false
	}
	if an.Skip.Mode == "off" {
		return false
	}
	return an.Skip.MaxSkipN >= 1 && an.Skip.MaxSkipM >= 1
}

func (n *Node) announceNext(domain, profile string, frame wire.Frame) (*wire.AnnounceAck, error) {
	conn, rw, err := n.dialNext(domain, profile)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := wire.WriteFrame(rw.Writer, frame); err != nil {
		return nil, err
	}
	if err := rw.Writer.Flush(); err != nil {
		return nil, err
	}
	ackFrame, err := wire.ReadFrame(rw.Reader)
	if err != nil {
		return nil, err
	}
	var ack wire.AnnounceAck
	if err := wire.Unmarshal(ackFrame.Payload, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

func (n *Node) writeErr(w http.ResponseWriter, id [16]byte, msg string) {
	ack := wire.AnnounceAck{Error: msg}
	_ = wire.WriteFrame(w, wire.Frame{Type: wire.TypeError, ChainID: id, Payload: wire.Marshal(ack)})
}

func (n *Node) handleStream(w http.ResponseWriter, body io.Reader, first wire.Frame) {
	ch := n.Chains.Get(first.ChainID)
	if ch == nil {
		n.writeErr(w, first.ChainID, "unknown chain")
		return
	}
	st := n.Store.LoadSettings()
	if ch.IsExit || (ch.NextDomain == "" && st.AllowExit) {
		n.exitStream(w, body, first, ch)
		return
	}
	conn, rw, err := n.dialNext(ch.NextDomain, ch.Profile)
	if err != nil {
		n.Log.Add("error", "relay next failed: "+err.Error())
		if st.AllowExit && ch.Skip.Mode != "off" && ch.Skipped < ch.Skip.MaxSkipN && ch.Skipped < ch.Skip.MaxSkipM {
			ch.IsExit = true
			ch.Degraded = true
			ch.Skipped++
			n.Log.Add("info", "degraded: this node became exit")
			n.exitStream(w, body, first, ch)
			return
		}
		return
	}
	defer conn.Close()
	_ = wire.WriteFrame(rw.Writer, first)
	_ = rw.Writer.Flush()
	go func() {
		_ = copyFrames(rw.Writer, body, func() { n.Chains.Touch(first.ChainID) })
		_ = conn.Close()
	}()
	_ = copyFrames(flushWriter{w}, rw.Reader, func() { n.Chains.Touch(first.ChainID) })
}

type flushWriter struct{ http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.ResponseWriter.Write(p)
	if fl, ok := f.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

func (n *Node) exitStream(w http.ResponseWriter, body io.Reader, first wire.Frame, ch *session.Chain) {
	meta, payload, err := openControl(ch.SessionKey, first)
	if err != nil {
		// first frame might still be control encrypted later; try reading as control json sealed
		n.Log.Add("error", "open stream: "+err.Error())
		return
	}
	_ = payload
	target := meta.Target
	if !n.allowTarget(target) {
		n.Log.Add("error", "blocked target "+target)
		return
	}
	proto := meta.Proto
	if proto == "" {
		proto = "tcp"
	}
	up, err := net.DialTimeout(proto, target, 12*time.Second)
	if err != nil {
		n.Log.Add("error", "dial "+target+": "+err.Error())
		return
	}
	defer up.Close()
	if len(payload) > 0 {
		_, _ = up.Write(payload)
	}
	fw := flushWriter{w}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 16<<10)
		for {
			nr, er := up.Read(buf)
			if nr > 0 {
				ct, e := cryptox.Seal(ch.SessionKey, first.ChainID[:], buf[:nr])
				if e != nil {
					return
				}
				if wire.WriteFrame(fw, wire.Frame{Type: wire.TypeData, ChainID: first.ChainID, Payload: ct}) != nil {
					return
				}
			}
			if er != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		if err := feedUpstream(up, body, ch); err != nil && err != io.EOF {
			n.Log.Add("error", "uplink: "+err.Error())
		}
		_ = up.Close()
	}()
	wg.Wait()
}

func feedUpstream(up net.Conn, body io.Reader, ch *session.Chain) error {
	for {
		cur, err := wire.ReadFrame(body)
		if err != nil {
			return err
		}
		ch.LastSeen = time.Now()
		if cur.Type != wire.TypeData {
			continue
		}
		plain, err := cryptox.Open(ch.SessionKey, cur.ChainID[:], cur.Payload)
		if err != nil {
			return err
		}
		if _, err := up.Write(plain); err != nil {
			return err
		}
	}
}

func openControl(sessionKey []byte, first wire.Frame) (wire.StreamMeta, []byte, error) {
	plain, err := cryptox.Open(sessionKey, first.ChainID[:], first.Payload)
	if err != nil {
		return wire.StreamMeta{}, nil, err
	}
	var meta wire.StreamMeta
	// payload = json meta + 0x00 + optional bytes  OR just json
	if i := indexByte(plain, 0); i >= 0 {
		if err := json.Unmarshal(plain[:i], &meta); err != nil {
			return meta, nil, err
		}
		return meta, plain[i+1:], nil
	}
	if err := json.Unmarshal(plain, &meta); err != nil {
		return meta, nil, err
	}
	return meta, nil, nil
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func (n *Node) allowTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return false
		}
	}
	return true
}

func splitAuth(s string) (slotPub, authB64 string) {
	parts := strings.SplitN(s, ".", 2)
	if len(parts) == 2 && strings.HasPrefix(parts[0], "slt_") {
		return parts[0], parts[1]
	}
	return s, s
}

func hopIDs(h []wire.Hop) []string {
	var o []string
	for _, x := range h {
		o = append(o, x.ServerID)
	}
	return o
}

func splitCSV(s string) []string {
	var o []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			o = append(o, p)
		}
	}
	return o
}

func (n *Node) chainView() any {
	list := n.Chains.List()
	type row struct {
		ID       string `json:"id"`
		Exit     bool   `json:"exit"`
		Degraded bool   `json:"degraded"`
		Profile  string `json:"profile"`
		Slot     string `json:"slot"`
	}
	var out []row
	for _, c := range list {
		out = append(out, row{ID: hex.EncodeToString(c.ID[:]), Exit: c.IsExit, Degraded: c.Degraded, Profile: c.Profile, Slot: c.SlotPub})
	}
	return out
}

func (n *Node) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (n *Node) setCookie(w http.ResponseWriter, role string) {
	tok := hex.EncodeToString(cryptox.Random(16))
	n.sessMu.Lock()
	n.cookie[tok] = role
	n.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "mpx", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (n *Node) role(r *http.Request) string {
	c, err := r.Cookie("mpx")
	if err != nil {
		return ""
	}
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	return n.cookie[c.Value]
}

func (n *Node) requireAdmin(w http.ResponseWriter, r *http.Request, fn func()) {
	if r.Header.Get("X-API-Key") == n.MgmtKey && n.MgmtKey != "" {
		fn()
		return
	}
	if n.role(r) != "admin" {
		http.Error(w, "unauthorized", 401)
		return
	}
	fn()
}

func (n *Node) adminLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password string `json:"password"` }
	_ = json.NewDecoder(r.Body).Decode(&in)
	if !n.Store.CheckAdmin(in.Password) {
		http.Error(w, "bad password", 401)
		return
	}
	n.setCookie(w, "admin")
	n.writeJSON(w, map[string]string{"ok": "1"})
}

func (n *Node) adminSettings(w http.ResponseWriter, r *http.Request) {
	n.requireAdmin(w, r, func() {
		if r.Method == http.MethodPost {
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			put := func(k, def string) {
				if v, ok := in[k]; ok {
					switch t := v.(type) {
					case bool:
						if t {
							_ = n.Store.Set(k, "1")
						} else {
							_ = n.Store.Set(k, "0")
						}
					default:
						_ = n.Store.Set(k, fmt.Sprint(t))
					}
				} else if def != "" {
					_ = def
				}
			}
			put("display_name", "")
			put("domains", "")
			put("ips", "")
			put("profiles", "")
			put("allow_relay", "")
			put("allow_exit", "")
			put("public_port", "")
		}
		st := n.Store.LoadSettings()
		n.writeJSON(w, map[string]any{
			"server_id": st.ServerID, "display_name": st.DisplayName, "domains": st.Domains, "ips": st.IPs,
			"profiles": st.Profiles, "allow_relay": st.AllowRelay, "allow_exit": st.AllowExit,
			"public_port": st.PublicPort,
		})
	})
}

func (n *Node) adminClients(w http.ResponseWriter, r *http.Request) {
	n.requireAdmin(w, r, func() {
		if r.Method == http.MethodPost {
			var in struct {
				Username string `json:"username"`
				Password string `json:"password"`
				Note     string `json:"note"`
				Slots    int    `json:"slots"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Slots < 1 {
				in.Slots = 1
			}
			c, err := n.Store.CreateClient(in.Username, in.Password, in.Note)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			slots, err := n.Store.AddSlots(c.ID, in.Slots)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			st := n.Store.LoadSettings()
			var keys []string
			for _, sl := range slots {
				keys = append(keys, FormatKey(st.ServerID, firstDomain(st.Domains), sl.PublicID, sl.Secret))
			}
			n.writeJSON(w, map[string]any{"client": n.clientView(c), "keys": keys})
			return
		}
		cs, err := n.Store.ListClients()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		var out []any
		for i := range cs {
			out = append(out, n.clientView(&cs[i]))
		}
		n.writeJSON(w, out)
	})
}

func (n *Node) adminAddSlots(w http.ResponseWriter, r *http.Request) {
	n.requireAdmin(w, r, func() {
		var in struct {
			ClientID int64 `json:"client_id"`
			Slots    int   `json:"slots"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Slots < 1 {
			in.Slots = 1
		}
		slots, err := n.Store.AddSlots(in.ClientID, in.Slots)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		st := n.Store.LoadSettings()
		var keys []string
		for _, sl := range slots {
			keys = append(keys, FormatKey(st.ServerID, firstDomain(st.Domains), sl.PublicID, sl.Secret))
		}
		n.writeJSON(w, map[string]any{"keys": keys})
	})
}

func (n *Node) clientView(c *store.Client) map[string]any {
	slots, _ := n.Store.SlotsForClient(c.ID)
	st := n.Store.LoadSettings()
	var view []map[string]string
	for _, sl := range slots {
		view = append(view, map[string]string{
			"public_id": sl.PublicID,
			"key":       FormatKey(st.ServerID, firstDomain(st.Domains), sl.PublicID, sl.Secret),
		})
	}
	return map[string]any{
		"id": c.ID, "username": c.Username, "note": c.Note, "slots": view,
	}
}

func (n *Node) portalLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	c, err := n.Store.CheckClient(in.Username, in.Password)
	if err != nil {
		http.Error(w, "bad login", 401)
		return
	}
	n.setCookie(w, "client:"+c.Username)
	n.writeJSON(w, n.portalBundle(c))
}

func (n *Node) portalUser(r *http.Request) (*store.Client, bool) {
	role := n.role(r)
	if !strings.HasPrefix(role, "client:") {
		return nil, false
	}
	c, err := n.Store.ClientByUsername(strings.TrimPrefix(role, "client:"))
	if err != nil {
		return nil, false
	}
	return c, true
}

func (n *Node) portalMe(w http.ResponseWriter, r *http.Request) {
	c, ok := n.portalUser(r)
	if !ok {
		http.Error(w, "unauthorized", 401)
		return
	}
	n.writeJSON(w, n.portalBundle(c))
}

func (n *Node) portalBundle(c *store.Client) map[string]any {
	view := n.clientView(c)
	st := n.Store.LoadSettings()
	slots, _ := view["slots"].([]map[string]string)
	var ids []string
	if len(slots) > 0 {
		ids = []string{st.ServerID}
	}
	port := st.PublicPort
	if port == "" {
		port = "443"
	}
	doms := splitCSV(st.Domains)
	if len(doms) == 0 {
		doms = []string{firstDomain(st.Domains)}
	}
	cfg := map[string]any{
		"servers": []any{map[string]any{
			"server_id":   st.ServerID,
			"domains":     doms,
			"slot_public": "",
			"slot_key":    "",
		}},
		"chains": []any{map[string]any{
			"name": "default", "hops": ids, "skip_mode": "auto", "max_skip_n": 1, "max_skip_m": 2,
		}},
		"active": "default", "reannounce_sec": 60, "peer_port": port, "insecure_tls": true, "use_tun": false,
	}
	if sl, ok := view["slots"].([]map[string]string); ok && len(sl) > 0 {
		cfg["servers"] = []any{map[string]any{
			"server_id": st.ServerID, "domains": doms,
			"slot_public": sl[0]["public_id"], "slot_key": slotKeyLine(sl[0]["key"]),
		}}
	}
	return map[string]any{
		"username": c.Username, "note": c.Note, "server_id": st.ServerID,
		"display_name": st.DisplayName, "domains": doms, "public_port": port,
		"slots": view["slots"], "config": cfg,
	}
}

func slotKeyLine(block string) string {
	for _, line := range strings.Split(block, "\n") {
		if strings.HasPrefix(line, "slot_key=") {
			return strings.TrimPrefix(line, "slot_key=")
		}
	}
	return ""
}

func (n *Node) portalConfig(w http.ResponseWriter, r *http.Request) {
	c, ok := n.portalUser(r)
	if !ok {
		http.Error(w, "unauthorized", 401)
		return
	}
	b := n.portalBundle(c)
	raw, _ := json.MarshalIndent(b["config"], "", "  ")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="myproxy-config.json"`)
	_, _ = w.Write(raw)
}

func (n *Node) portalQR(w http.ResponseWriter, r *http.Request) {
	c, ok := n.portalUser(r)
	if !ok {
		http.Error(w, "unauthorized", 401)
		return
	}
	want := r.URL.Query().Get("slot")
	view := n.clientView(c)
	slots, _ := view["slots"].([]map[string]string)
	var text string
	for _, sl := range slots {
		if sl["public_id"] == want || want == "" {
			text = sl["key"]
			break
		}
	}
	if text == "" {
		http.Error(w, "not found", 404)
		return
	}
	png, err := qrcode.Encode(text, qrcode.Medium, 280)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

func firstDomain(s string) string {
	p := splitCSV(s)
	if len(p) == 0 {
		return "localhost"
	}
	return p[0]
}

func FormatKey(serverID, domain, slotPub string, secret []byte) string {
	return strings.Join([]string{
		"mpx-slot-v1",
		"server_id=" + serverID,
		"domain=" + domain,
		"slot_public=" + slotPub,
		"slot_key=" + cryptox.EncodeKey(secret),
	}, "\n")
}

func (n *Node) manage(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != n.MgmtKey {
		http.Error(w, "unauthorized", 401)
		return
	}
	switch r.URL.Path {
	case "/v1/health":
		n.writeJSON(w, map[string]string{"ok": "1", "server_id": n.Store.Get("server_id", "")})
	case "/v1/status":
		st := n.Store.LoadSettings()
		n.writeJSON(w, map[string]any{"settings": st, "chains": n.chainView(), "log": n.Log.All()})
	case "/v1/chains":
		n.writeJSON(w, n.chainView())
	case "/v1/clients":
		n.adminClients(w, r)
	case "/v1/settings":
		n.adminSettingsManage(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (n *Node) adminSettingsManage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		for k, v := range in {
			_ = n.Store.Set(k, v)
		}
	}
	st := n.Store.LoadSettings()
	n.writeJSON(w, st)
}

func WriteLocalKeyCopy(path, key string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil && !os.IsExist(err) {
		if filepath.Dir(path) == "." {
			return os.WriteFile(path, []byte(key+"\n"), 0o600)
		}
	}
	return os.WriteFile(path, []byte(key+"\n"), 0o600)
}

func MustRandHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
