package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"myproxy/internal/cryptox"

	_ "modernc.org/sqlite"
)

type Store struct {
	DB *sql.DB
}

type Settings struct {
	ServerID     string
	DisplayName  string
	AllowRelay   bool
	AllowExit    bool
	Profiles     string
	Domains      string
	IPs          string
	PublicPort   string
	AdminHash    string
	AdminSalt    string
	ListenHTTPS  string
	ListenManage string
}

type Client struct {
	ID       int64
	Username string
	PassHash string
	PassSalt string
	Note     string
	Created  time.Time
}

type Slot struct {
	ID       int64
	ClientID int64
	PublicID string
	Secret   []byte
	Created  time.Time
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil && filepath.Dir(path) != "." {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	s := &Store{DB: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	_, err := s.DB.Exec(`
CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  pass_salt TEXT NOT NULL,
  note TEXT,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS slots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL,
  public_id TEXT UNIQUE NOT NULL,
  secret BLOB NOT NULL,
  created INTEGER NOT NULL
);
`)
	return err
}

func (s *Store) Get(k, def string) string {
	var v string
	err := s.DB.QueryRow(`SELECT v FROM settings WHERE k=?`, k).Scan(&v)
	if err != nil {
		return def
	}
	return v
}

func (s *Store) Set(k, v string) error {
	_, err := s.DB.Exec(`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func (s *Store) LoadSettings() Settings {
	return Settings{
		ServerID:     s.Get("server_id", ""),
		DisplayName:  s.Get("display_name", "node"),
		AllowRelay:   s.Get("allow_relay", "1") == "1",
		AllowExit:    s.Get("allow_exit", "1") == "1",
		Profiles:     s.Get("profiles", "http2_site,api_chat"),
		Domains:      s.Get("domains", ""),
		IPs:          s.Get("ips", ""),
		PublicPort:   s.Get("public_port", "443"),
		AdminHash:    s.Get("admin_hash", ""),
		AdminSalt:    s.Get("admin_salt", ""),
		ListenHTTPS:  s.Get("listen_https", ":443"),
		ListenManage: s.Get("listen_manage", "127.0.0.1:9090"),
	}
}

func (s *Store) EnsureBootstrap(dataDir string) (adminPass, mgmtKey string, err error) {
	st := s.LoadSettings()
	if st.ServerID == "" {
		id := make([]byte, 8)
		_, _ = rand.Read(id)
		if err = s.Set("server_id", hex.EncodeToString(id)); err != nil {
			return "", "", err
		}
	}
	if st.AdminHash == "" {
		adminPass = hex.EncodeToString(cryptox.Random(8))
		salt := hex.EncodeToString(cryptox.Random(8))
		sum := sha256.Sum256([]byte(salt + adminPass))
		if err = s.Set("admin_salt", salt); err != nil {
			return "", "", err
		}
		if err = s.Set("admin_hash", hex.EncodeToString(sum[:])); err != nil {
			return "", "", err
		}
	}
	keyPath := filepath.Join(dataDir, "management.key")
	b, err := os.ReadFile(keyPath)
	if err != nil {
		mgmtKey = hex.EncodeToString(cryptox.Random(24))
		if err = os.WriteFile(keyPath, []byte(mgmtKey+"\n"), 0o600); err != nil {
			return adminPass, "", err
		}
	} else {
		mgmtKey = string(bytesTrim(b))
	}
	return adminPass, mgmtKey, nil
}

func bytesTrim(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

func HashPass(salt, pass string) string {
	sum := sha256.Sum256([]byte(salt + pass))
	return hex.EncodeToString(sum[:])
}

func (s *Store) CheckAdmin(pass string) bool {
	st := s.LoadSettings()
	if st.AdminHash == "" {
		return false
	}
	return HashPass(st.AdminSalt, pass) == st.AdminHash
}

func (s *Store) CreateClient(user, pass, note string) (*Client, error) {
	salt := hex.EncodeToString(cryptox.Random(8))
	res, err := s.DB.Exec(`INSERT INTO clients(username,pass_hash,pass_salt,note,created) VALUES(?,?,?,?,?)`,
		user, HashPass(salt, pass), salt, note, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Client{ID: id, Username: user, Note: note, Created: time.Now()}, nil
}

func (s *Store) ClientByUsername(user string) (*Client, error) {
	c := Client{}
	var created int64
	err := s.DB.QueryRow(`SELECT id,username,note,created FROM clients WHERE username=?`, user).
		Scan(&c.ID, &c.Username, &c.Note, &created)
	if err != nil {
		return nil, err
	}
	c.Created = time.Unix(created, 0)
	return &c, nil
}

func (s *Store) CheckClient(user, pass string) (*Client, error) {
	c := Client{}
	var created int64
	err := s.DB.QueryRow(`SELECT id,username,pass_hash,pass_salt,note,created FROM clients WHERE username=?`, user).
		Scan(&c.ID, &c.Username, &c.PassHash, &c.PassSalt, &c.Note, &created)
	if err != nil {
		return nil, err
	}
	c.Created = time.Unix(created, 0)
	if HashPass(c.PassSalt, pass) != c.PassHash {
		return nil, errors.New("bad password")
	}
	return &c, nil
}

func (s *Store) AddSlots(clientID int64, n int) ([]Slot, error) {
	var out []Slot
	for i := 0; i < n; i++ {
		sec := cryptox.Random(cryptox.KeySize)
		pub := fmt.Sprintf("slt_%s", hex.EncodeToString(cryptox.Random(6)))
		res, err := s.DB.Exec(`INSERT INTO slots(client_id,public_id,secret,created) VALUES(?,?,?,?)`,
			clientID, pub, sec, time.Now().Unix())
		if err != nil {
			return nil, err
		}
		id, _ := res.LastInsertId()
		out = append(out, Slot{ID: id, ClientID: clientID, PublicID: pub, Secret: sec, Created: time.Now()})
	}
	return out, nil
}

func (s *Store) SlotByPublic(pub string) (*Slot, error) {
	var sl Slot
	var created int64
	err := s.DB.QueryRow(`SELECT id,client_id,public_id,secret,created FROM slots WHERE public_id=?`, pub).
		Scan(&sl.ID, &sl.ClientID, &sl.PublicID, &sl.Secret, &created)
	if err != nil {
		return nil, err
	}
	sl.Created = time.Unix(created, 0)
	return &sl, nil
}

func (s *Store) SlotsForClient(clientID int64) ([]Slot, error) {
	rows, err := s.DB.Query(`SELECT id,client_id,public_id,secret,created FROM slots WHERE client_id=?`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Slot
	for rows.Next() {
		var sl Slot
		var created int64
		if err := rows.Scan(&sl.ID, &sl.ClientID, &sl.PublicID, &sl.Secret, &created); err != nil {
			return nil, err
		}
		sl.Created = time.Unix(created, 0)
		out = append(out, sl)
	}
	return out, nil
}

func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.DB.Query(`SELECT id,username,note,created FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		var c Client
		var created int64
		if err := rows.Scan(&c.ID, &c.Username, &c.Note, &created); err != nil {
			return nil, err
		}
		c.Created = time.Unix(created, 0)
		out = append(out, c)
	}
	return out, nil
}
