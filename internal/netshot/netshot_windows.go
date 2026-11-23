//go:build windows

package netshot

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type Snapshot struct {
	Taken   time.Time `json:"taken"`
	Routes  string    `json:"routes"`
	DNS     string    `json:"dns"`
	Adapters string   `json:"adapters"`
}

func Capture(path string) error {
	s := Snapshot{Taken: time.Now()}
	s.Routes = run("route", "print", "-4")
	s.DNS = run("netsh", "interface", "ip", "show", "dnsservers")
	s.Adapters = run("netsh", "interface", "ipv4", "show", "interfaces")
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func Restore() error {
	// Drop the split-default routes used by the TUN client. Original default remains.
	_ = exec.Command("route", "delete", "0.0.0.0", "mask", "128.0.0.0").Run()
	_ = exec.Command("route", "delete", "128.0.0.0", "mask", "128.0.0.0").Run()
	// Best-effort: reset DNS on common Ethernet/Wi-Fi aliases.
	for _, name := range []string{"Ethernet", "Wi-Fi", "Ethernet 2", "Беспроводная сеть"} {
		_ = exec.Command("netsh", "interface", "ip", "set", "dnsservers", "name="+name, "source=dhcp").Run()
	}
	return nil
}

func run(name string, args ...string) string {
	b, _ := exec.Command(name, args...).CombinedOutput()
	return string(b)
}
