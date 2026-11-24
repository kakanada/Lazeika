package localapi

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"

	"myproxy/internal/clientcfg"
	"myproxy/internal/engine"
	"myproxy/internal/logx"
)

type Deps struct {
	Key    string
	Eng    *engine.Engine
	Log    *logx.Ring
	Cfg    *clientcfg.File
	OnStop func()
}

func Mount(mux *http.ServeMux, d Deps) {
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") == d.Key || loopback(r) {
				next(w, r)
				return
			}
			http.Error(w, "unauthorized", 401)
		}
	}
	mux.HandleFunc("/v1/health", auth(func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"ok": true, "status": d.Eng.Status()})
	}))
	mux.HandleFunc("/v1/status", auth(func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"status": d.Eng.Status(), "log": d.Log.All(), "config": d.Cfg.Config})
	}))
	mux.HandleFunc("/v1/log", auth(func(w http.ResponseWriter, r *http.Request) {
		write(w, d.Log.All())
	}))
	mux.HandleFunc("/v1/import", auth(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err := d.Cfg.Import(string(b)); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		d.Log.Add("info", "импортирован ключ или конфиг")
		write(w, d.Cfg.Config)
	}))
	mux.HandleFunc("/v1/config", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var in clientcfg.Config
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if err := d.Cfg.Import(mustJSON(in)); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		write(w, d.Cfg.Config)
	}))
	mux.HandleFunc("/v1/session", auth(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Enabled bool `json:"enabled"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		d.Eng.SetEnabled(in.Enabled)
		if in.Enabled {
			d.Log.Add("info", "подключение включено")
		} else {
			d.Log.Add("info", "подключение выключено")
		}
		write(w, d.Eng.Status())
	}))
	mux.HandleFunc("/v1/disconnect", auth(func(w http.ResponseWriter, r *http.Request) {
		d.Eng.SetEnabled(false)
		write(w, map[string]string{"ok": "1"})
		if d.OnStop != nil {
			d.OnStop()
		}
	}))
}

func write(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func loopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func DataDir() string {
	h, _ := os.UserConfigDir()
	if h == "" {
		h = "."
	}
	return h
}
