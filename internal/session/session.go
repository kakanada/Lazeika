package session

import (
	"sync"
	"time"
)

type Chain struct {
	ID         [16]byte
	SessionKey []byte
	Hops       []string
	NextDomain string
	IsExit     bool
	Skip       Skip
	Profile    string
	LastSeen   time.Time
	SlotPub    string
	Degraded   bool
	Skipped    int
}

type Skip struct {
	Mode     string
	MaxSkipN int
	MaxSkipM int
}

type Table struct {
	mu     sync.Mutex
	byID   map[[16]byte]*Chain
	bySlot map[string][16]byte
	idle   time.Duration
}

func New(idle time.Duration) *Table {
	if idle == 0 {
		idle = 150 * time.Second
	}
	t := &Table{
		byID:   map[[16]byte]*Chain{},
		bySlot: map[string][16]byte{},
		idle:   idle,
	}
	go t.gc()
	return t
}

func (t *Table) Put(c *Chain) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if id, ok := t.bySlot[c.SlotPub]; ok {
		if id != c.ID {
			if old, exists := t.byID[id]; exists && time.Since(old.LastSeen) < t.idle {
				return ErrSlotBusy
			}
			delete(t.byID, id)
		}
	}
	if _, ok := t.byID[c.ID]; ok {
		return ErrChainExists
	}
	c.LastSeen = time.Now()
	t.byID[c.ID] = c
	if c.SlotPub != "" {
		t.bySlot[c.SlotPub] = c.ID
	}
	return nil
}

func (t *Table) Get(id [16]byte) *Chain {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.byID[id]
	if c != nil {
		c.LastSeen = time.Now()
	}
	return c
}

func (t *Table) Touch(id [16]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.byID[id]; ok {
		c.LastSeen = time.Now()
	}
}

func (t *Table) List() []*Chain {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*Chain, 0, len(t.byID))
	for _, c := range t.byID {
		cp := *c
		out = append(out, &cp)
	}
	return out
}

func (t *Table) gc() {
	tick := time.NewTicker(15 * time.Second)
	for range tick.C {
		t.mu.Lock()
		now := time.Now()
		for id, c := range t.byID {
			if now.Sub(c.LastSeen) > t.idle {
				delete(t.byID, id)
				if c.SlotPub != "" {
					delete(t.bySlot, c.SlotPub)
				}
			}
		}
		t.mu.Unlock()
	}
}

var (
	ErrSlotBusy    = errStr("slot already has an active connection")
	ErrChainExists = errStr("chain id already exists")
)

type errStr string

func (e errStr) Error() string { return string(e) }
