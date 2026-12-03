package camouflage

import (
	"fmt"
	"math/rand"
	"net/http"
)

const (
	HTTP2Site = "http2_site"
	APIChat   = "api_chat"
	HTTP3Site = "http3_site"
	Video     = "video"
	BGSync    = "background_sync"
)

var V1Profiles = []string{HTTP2Site, APIChat}

func Pick(allowed []string) string {
	var opts []string
	allow := map[string]bool{}
	for _, a := range allowed {
		allow[a] = true
	}
	for _, p := range V1Profiles {
		if len(allowed) == 0 || allow[p] {
			opts = append(opts, p)
		}
	}
	if len(opts) == 0 {
		return HTTP2Site
	}
	return opts[rand.Intn(len(opts))]
}

func Path(profile string) string {
	switch profile {
	case APIChat:
		return "/api/v1/sync"
	default:
		n := rand.Intn(9000) + 1000
		return fmt.Sprintf("/static/js/chunk-%d.js", n)
	}
}

func Headers(profile string) http.Header {
	h := make(http.Header)
	h.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	switch profile {
	case APIChat:
		h.Set("Content-Type", "application/json")
		h.Set("Accept", "application/json")
	default:
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Accept", "*/*")
		h.Set("Origin", "https://localhost")
	}
	return h
}

func IsProxyPath(path string) bool {
	if path == "/api/v1/sync" {
		return true
	}
	return len(path) > 16 && (startsWith(path, "/static/js/chunk-") || startsWith(path, "/cdn/v2/"))
}

func startsWith(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}
