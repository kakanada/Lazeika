package main

import (
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/jchv/go-webview2"
	"myproxy/internal/clientcfg"
	"myproxy/internal/cryptox"
	"myproxy/internal/engine"
	"myproxy/internal/localapi"
	"myproxy/internal/logx"
	"myproxy/internal/socks5"
	"myproxy/web"
)

func main() {
	dir := flag.String("dir", filepath.Join(configDir(), "myproxy"), "config directory")
	flag.Parse()
	_ = os.MkdirAll(*dir, 0o700)
	cfg, err := clientcfg.Load(filepath.Join(*dir, "config.json"))
	if err != nil {
		log.Fatal(err)
	}
	if cfg.Manage == "" || cfg.Manage == "127.0.0.1:1874" {
		cfg.Manage = "127.0.0.1:1874"
	}
	apiKey := loadOrMakeKey(filepath.Join(*dir, "management.key"))
	lg := logx.New(4000)
	eng := engine.New(cfg, lg, apiKey)
	eng.Start()
	go func() {
		if err := socks5.Serve(cfg.Socks, eng, lg); err != nil {
			lg.Add("error", "socks: "+err.Error())
		}
	}()

	ui, err := fs.Sub(web.Desktop, "desktop")
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	localapi.Mount(mux, localapi.Deps{Key: apiKey, Eng: eng, Log: lg, Cfg: cfg})
	mux.Handle("/", http.FileServer(http.FS(ui)))
	go func() {
		if err := http.ListenAndServe(cfg.Manage, mux); err != nil {
			lg.Add("error", "ui: "+err.Error())
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + cfg.Manage + "/")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(80 * time.Millisecond)
	}

	lg.Add("info", "окно приложения, SOCKS "+cfg.Socks)
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  "myproxy",
			Width:  1100,
			Height: 740,
			Center: true,
		},
	})
	if w == nil {
		log.Fatal("WebView2 недоступен. Откройте http://" + cfg.Manage + "/")
	}
	defer w.Destroy()
	w.Navigate("http://" + cfg.Manage + "/")
	w.Run()
	eng.SetEnabled(false)
	eng.Stop()
}

func configDir() string {
	h, err := os.UserConfigDir()
	if err != nil || h == "" {
		return "."
	}
	return h
}

func loadOrMakeKey(path string) string {
	b, err := os.ReadFile(path)
	if err == nil && len(b) > 8 {
		return string(trim(b))
	}
	k := encode(cryptox.Random(24))
	_ = os.WriteFile(path, []byte(k+"\n"), 0o600)
	return k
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
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r') {
		j--
	}
	return b[i:j]
}
