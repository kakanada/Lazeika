package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"myproxy/internal/node"
	"myproxy/web"
)

func main() {
	data := flag.String("data", env("MYPROXY_DATA", "./server-data"), "data directory")
	listen := flag.String("listen", env("MYPROXY_LISTEN", ":8443"), "public HTTPS listen")
	manage := flag.String("manage", env("MYPROXY_MANAGE", "127.0.0.1:9090"), "management API listen")
	peer := flag.String("peer-port", env("MYPROXY_PEER_PORT", "8443"), "port used when this node dials the next hop")
	insecure := flag.Bool("insecure-tls", true, "skip TLS verify when talking to peers (until real certs)")
	flag.Parse()

	if err := os.MkdirAll(*data, 0o700); err != nil {
		log.Fatal(err)
	}
	n, err := node.New(*data, web.Decoy, web.Panel)
	if err != nil {
		log.Fatal(err)
	}
	n.InsecureTLS = *insecure
	n.PeerPort = strings.TrimPrefix(*peer, ":")
	if n.PeerPort == "" {
		n.PeerPort = "443"
	}

	tlsCfg, err := node.LoadOrMakeTLS(*data, split(n.Store.Get("domains", "localhost")))
	if err != nil {
		log.Fatal(err)
	}

	public := &http.Server{
		Addr:         *listen,
		Handler:      n.Handler(),
		TLSConfig:    tlsCfg,
		ReadTimeout:  0,
		WriteTimeout: 0,
		IdleTimeout:  120 * time.Second,
	}
	go func() {
		log.Printf("public https %s", *listen)
		if err := public.ListenAndServeTLS("", ""); err != nil {
			log.Fatal(err)
		}
	}()

	mgmt := &http.Server{
		Addr:    *manage,
		Handler: n.Handler(),
	}
	log.Printf("manage http %s (X-API-Key)", *manage)
	log.Printf("admin panel https://127.0.0.1%s/admin", portOf(*listen))
	log.Fatal(mgmt.ListenAndServe())
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func split(s string) []string {
	var o []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			o = append(o, p)
		}
	}
	if len(o) == 0 {
		o = []string{"localhost"}
	}
	return o
}

func portOf(listen string) string {
	if strings.HasPrefix(listen, ":") {
		return listen
	}
	return listen
}

func init() {
	_ = tls.VersionTLS13
}
