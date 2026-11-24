package clientcfg

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
)

type Server struct {
	ServerID   string   `json:"server_id"`
	Domains    []string `json:"domains"`
	SlotPublic string   `json:"slot_public"`
	SlotKey    string   `json:"slot_key"`
}

type ChainSpec struct {
	Name     string   `json:"name"`
	Hops     []string `json:"hops"` // server_id list
	SkipMode string   `json:"skip_mode"`
	MaxSkipN int      `json:"max_skip_n"`
	MaxSkipM int      `json:"max_skip_m"`
}

type Config struct {
	Servers       []Server    `json:"servers"`
	Chains        []ChainSpec `json:"chains"`
	Active        string      `json:"active"`
	ReannounceSec int         `json:"reannounce_sec"`
	Socks         string      `json:"socks"`
	Manage        string      `json:"manage"`
	InsecureTLS   bool        `json:"insecure_tls"`
	PeerPort      string      `json:"peer_port"`
	UseTUN        bool        `json:"use_tun"`
}

func Default() Config {
	return Config{
		Active:        "default",
		ReannounceSec: 60,
		Socks:         "127.0.0.1:1080",
		Manage:        "127.0.0.1:1874",
		InsecureTLS:   true,
		PeerPort:      "443",
		Chains:        []ChainSpec{{Name: "default", SkipMode: "auto", MaxSkipN: 1, MaxSkipM: 2}},
	}
}

type File struct {
	mu   sync.Mutex
	Path string
	Config
}

func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		c := Default()
		f := &File{Path: path, Config: c}
		_ = f.Save()
		return f, nil
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.Socks == "" {
		c.Socks = "127.0.0.1:1080"
	}
	if c.Manage == "" {
		c.Manage = "127.0.0.1:1874"
	}
	if c.ReannounceSec == 0 {
		c.ReannounceSec = 60
	}
	if c.PeerPort == "" {
		c.PeerPort = "443"
	}
	return &File{Path: path, Config: c}, nil
}

func (f *File) Save() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, err := json.MarshalIndent(f.Config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(f.Path, b, 0o600)
}

func ParseKeyText(text string) (Server, error) {
	s := Server{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "mpx-slot-v1" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "server_id":
			s.ServerID = strings.TrimSpace(v)
		case "domain":
			s.Domains = []string{strings.TrimSpace(v)}
		case "slot_public":
			s.SlotPublic = strings.TrimSpace(v)
		case "slot_key":
			s.SlotKey = strings.TrimSpace(v)
		}
	}
	return s, nil
}

func (f *File) Import(text string) error {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "{") {
		var c Config
		if err := json.Unmarshal([]byte(text), &c); err != nil {
			return err
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(c.Servers) > 0 {
			f.Servers = c.Servers
		}
		if len(c.Chains) > 0 {
			f.Chains = c.Chains
		}
		if c.Active != "" {
			f.Active = c.Active
		}
		if c.PeerPort != "" {
			f.PeerPort = c.PeerPort
		}
		if c.ReannounceSec != 0 {
			f.ReannounceSec = c.ReannounceSec
		}
		if c.Socks != "" {
			f.Socks = c.Socks
		}
		f.InsecureTLS = c.InsecureTLS || f.InsecureTLS
		b, err := json.MarshalIndent(f.Config, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(f.Path, b, 0o600)
	}
	s, err := ParseKeyText(text)
	if err != nil {
		return err
	}
	if s.ServerID == "" || s.SlotKey == "" {
		return os.ErrInvalid
	}
	f.UpsertServer(s)
	return f.Save()
}

func (f *File) UpsertServer(s Server) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, x := range f.Servers {
		if x.ServerID == s.ServerID {
			f.Servers[i] = s
			return
		}
	}
	f.Servers = append(f.Servers, s)
	if len(f.Chains) > 0 {
		found := false
		for _, h := range f.Chains[0].Hops {
			if h == s.ServerID {
				found = true
			}
		}
		if !found {
			f.Chains[0].Hops = append(f.Chains[0].Hops, s.ServerID)
		}
	}
}
