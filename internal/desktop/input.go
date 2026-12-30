package desktop

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/rkislov/mayak/internal/webauth"
)

// Event uses PC set-1 scan codes (bit 8 denotes E0), SPICE button numbering,
// and absolute coordinates scaled to 0..65535 inside the visible image.
type Event struct {
	Kind string `json:"kind"`
	Code int    `json:"code"`
	Down bool   `json:"down"`
	X    int    `json:"x"`
	Y    int    `json:"y"`
}

func (e Event) valid() bool {
	if e.X < 0 || e.X > 65535 || e.Y < 0 || e.Y > 65535 {
		return false
	}
	switch e.Kind {
	case "key":
		if e.Code >= 1 && e.Code <= 83 || e.Code >= 86 && e.Code <= 88 {
			return true
		}
		switch e.Code {
		case 0x11c, 0x11d, 0x135, 0x138, 0x147, 0x148, 0x149, 0x14b, 0x14d, 0x14f, 0x150, 0x151, 0x152, 0x153, 0x15b, 0x15c, 0x15d:
			return true
		}
	case "move":
		return e.Code == 0 && !e.Down
	case "button":
		return e.Code >= 1 && e.Code <= 3
	case "wheel":
		return (e.Code == 4 || e.Code == 5) && !e.Down
	}
	return false
}

type batch struct {
	Tab     string  `json:"tab"`
	Seq     uint64  `json:"seq"`
	Release bool    `json:"release"`
	Events  []Event `json:"events"`
}

// Controller serializes one browser's batches with the native event loop.
// Only the native loop calls Next. No HTTP handler calls a protocol library.
type Controller struct {
	mu      sync.Mutex
	owner   string
	done    <-chan struct{}
	seq     uint64
	expires time.Time
	pending []Event
	held    []Event
	x, y    int
}

func (c *Controller) reset() {
	c.owner = ""
	c.done = nil
	c.seq = 0
	c.pending = nil
	for i := len(c.held) - 1; i >= 0; i-- {
		e := c.held[i]
		e.Down = false
		if e.Kind == "button" {
			e.X, e.Y = c.x, c.y
		}
		c.pending = append(c.pending, e)
	}
}

func revoked(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func (c *Controller) accept(b batch, now time.Time, done <-chan struct{}) int {
	if len(b.Tab) != 36 || b.Seq == 0 || len(b.Events) > 64 || b.Release && len(b.Events) != 0 {
		return 400
	}
	for _, e := range b.Events {
		if !e.valid() {
			return 400
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owner != "" && (!now.Before(c.expires) || revoked(c.done)) {
		c.reset()
	}
	if revoked(done) {
		return 401
	}
	if c.owner != "" && (c.owner != b.Tab || c.done != done) {
		return 409
	}
	if b.Seq != c.seq+1 {
		return 409
	}
	if b.Release || len(c.pending)+len(b.Events) > 256 {
		c.reset()
		if b.Release {
			return 204
		}
		return 429
	}
	c.owner = b.Tab
	c.done = done
	c.seq = b.Seq
	c.expires = now.Add(3 * time.Second)
	c.pending = append(c.pending, b.Events...)
	return 204
}

func (c *Controller) Next(now time.Time) (Event, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owner != "" && (!now.Before(c.expires) || revoked(c.done)) {
		c.reset()
	}
	for len(c.pending) > 0 {
		e := c.pending[0]
		c.pending = c.pending[1:]
		if e.Kind != "key" {
			c.x, c.y = e.X, e.Y
		}
		if e.Kind == "button" || e.Kind == "key" {
			idx := -1
			for i, h := range c.held {
				if h.Kind == e.Kind && h.Code == e.Code {
					idx = i
					break
				}
			}
			if e.Down {
				if idx < 0 {
					c.held = append(c.held, e)
				}
			} else {
				if idx < 0 {
					continue
				}
				c.held = append(c.held[:idx], c.held[idx+1:]...)
			}
		}
		return e, true
	}
	return Event{}, false
}

func (c *Controller) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.TLS == nil || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	var b batch
	if dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(400)
		return
	}
	id, _ := webauth.Current(r)
	w.WriteHeader(c.accept(b, time.Now(), id.Done()))
}
