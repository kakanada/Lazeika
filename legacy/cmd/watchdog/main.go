package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"myproxy/internal/logx"
	"myproxy/internal/netshot"
)

func main() {
	client := flag.String("client", lookupClient(), "path to myproxy-client")
	retries := flag.Int("retries", 20, "restart attempts after crash")
	flag.Parse()
	lg := logx.New(500)
	lg.Add("info", "watchdog starting")
	_ = netshot.Capture(filepath.Join(os.TempDir(), "myproxy.watchdog.snap.json"))

	clean := filepath.Join(os.TempDir(), "myproxy.clean-exit")
	attempts := 0
	for {
		_ = os.Remove(clean)
		cmd := exec.Command(*client)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		lg.Add("info", "launch "+*client)
		err := cmd.Run()
		if fileExists(clean) {
			lg.Add("info", "client asked for clean exit, watchdog stopping")
			return
		}
		lg.Add("error", fmt.Sprintf("client died unexpectedly: %v", err))
		if restErr := netshot.Restore(); restErr != nil {
			lg.Add("error", "restore internet: "+restErr.Error())
		} else {
			lg.Add("info", "internet routes restored")
		}
		attempts++
		if attempts > *retries {
			lg.Add("error", "too many restarts, giving up")
			return
		}
		time.Sleep(2 * time.Second)
		lg.Add("info", "restarting client")
	}
}

func lookupClient() string {
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	for _, n := range []string{"myproxy-client.exe", "myproxy-client", "client.exe"} {
		p := filepath.Join(dir, n)
		if fileExists(p) {
			return p
		}
	}
	return "myproxy-client"
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
