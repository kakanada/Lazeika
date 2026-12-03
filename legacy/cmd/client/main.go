package main

import (
	"flag"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"myproxy/internal/clientcfg"
	"myproxy/internal/cryptox"
	"myproxy/internal/engine"
	"myproxy/internal/localapi"
	"myproxy/internal/logx"
	"myproxy/internal/netshot"
	"myproxy/internal/socks5"
)

func main() {
	cfgPath := flag.String("config", env("MYPROXY_CLIENT_CONFIG", filepath.Join(dataDir(), "config.json")), "config path")
	importKey := flag.String("import", "", "import slot key file or text")
	flag.Parse()

	_ = os.MkdirAll(dataDir(), 0o700)
	cfg, err := clientcfg.Load(*cfgPath)
	if err != nil {
		panic(err)
	}
	if *importKey != "" {
		b, err := os.ReadFile(*importKey)
		if err != nil {
			b = []byte(*importKey)
		}
		s, err := clientcfg.ParseKeyText(string(b))
		if err != nil {
			panic(err)
		}
		cfg.UpsertServer(s)
		if err := cfg.Save(); err != nil {
			panic(err)
		}
	}

	keyPath := filepath.Join(dataDir(), "management.key")
	apiKey := loadOrMakeKey(keyPath)
	lg := logx.New(4000)
	eng := engine.New(cfg, lg, apiKey)

	clean := filepath.Join(os.TempDir(), "myproxy.clean-exit")
	_ = os.Remove(clean)
	snap := filepath.Join(dataDir(), "net-snapshot.json")
	_ = netshot.Capture(snap)
	writeHeartbeat("starting")

	if cfg.UseTUN {
		lg.Add("info", "TUN запрошен: в этой версии трафик идёт через SOCKS "+cfg.Socks+". Системные маршруты не подменяются, чтобы не оборвать текущую сеть.")
	}
	eng.SetEnabled(true)
	eng.Start()
	go func() {
		if err := socks5.Serve(cfg.Socks, eng, lg); err != nil {
			lg.Add("error", "socks: "+err.Error())
		}
	}()
	go serveLocal(cfg.Manage, apiKey, eng, lg, cfg)

	lg.Add("info", "client running socks="+cfg.Socks+" manage="+cfg.Manage)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	lg.Add("info", "clean shutdown")
	eng.Stop()
	_ = os.WriteFile(clean, []byte("1"), 0o600)
	_ = netshot.Restore()
	writeHeartbeat("stopped")
}

func serveLocal(addr, key string, eng *engine.Engine, lg *logx.Ring, cfg *clientcfg.File) {
	mux := http.NewServeMux()
	localapi.Mount(mux, localapi.Deps{
		Key: key, Eng: eng, Log: lg, Cfg: cfg,
		OnStop: func() {
			p, _ := os.FindProcess(os.Getpid())
			_ = p.Signal(os.Interrupt)
		},
	})
	_ = http.ListenAndServe(addr, mux)
}

func dataDir() string {
	h, _ := os.UserConfigDir()
	if h == "" {
		h = "."
	}
	return filepath.Join(h, "myproxy")
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func loadOrMakeKey(path string) string {
	b, err := os.ReadFile(path)
	if err == nil && len(b) > 8 {
		return string(trim(b))
	}
	k := hexKey()
	_ = os.WriteFile(path, []byte(k+"\n"), 0o600)
	return k
}

func hexKey() string {
	return encode(cryptox.Random(24))
}

func encode(b []byte) string {
	const h = "0123456789abcdef"
	o := make([]byte, len(b)*2)
	for i, c := range b {
		o[i*2] = h[c>>4]
		o[i*2+1] = h[c&0x0f]
	}
	return string(o)
}

func trim(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

func writeHeartbeat(state string) {
	path := filepath.Join(os.TempDir(), "myproxy.heartbeat")
	_ = os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339Nano)+" "+state+"\n"), 0o600)
}
