package logx

import (
	"fmt"
	"sync"
	"time"
)

type Entry struct {
	T    time.Time `json:"t"`
	Level string   `json:"level"`
	Msg  string    `json:"msg"`
}

type Ring struct {
	mu    sync.Mutex
	max   int
	items []Entry
	pos   int
	full  bool
}

func New(max int) *Ring {
	if max < 32 {
		max = 32
	}
	return &Ring{max: max, items: make([]Entry, max)}
}

func (r *Ring) Add(level, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items[r.pos] = Entry{T: time.Now(), Level: level, Msg: msg}
	r.pos = (r.pos + 1) % r.max
	if r.pos == 0 {
		r.full = true
	}
	fmt.Printf("%s [%s] %s\n", time.Now().Format("15:04:05"), level, msg)
}

func (r *Ring) All() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.full {
		out := make([]Entry, r.pos)
		copy(out, r.items[:r.pos])
		return out
	}
	out := make([]Entry, 0, r.max)
	out = append(out, r.items[r.pos:]...)
	out = append(out, r.items[:r.pos]...)
	return out
}
