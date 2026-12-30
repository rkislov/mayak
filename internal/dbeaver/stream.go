package dbeaver

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

const (
	maxFrame = 4 << 20
	maxChunk = 32768
	maxLinks = 4
)

var errProtocol = errors.New("DBeaver: неверное сообщение рабочего стола")

type packet struct {
	kind byte
	data []byte
}

// Check the length for each direction-specific type before allocating.
func receive(r io.Reader) (packet, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return packet{}, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	switch h[0] {
	case 'F':
		if n == 0 || n > maxFrame {
			return packet{}, errProtocol
		}
	case 'O', 'E':
		if n != 1 {
			return packet{}, errProtocol
		}
	case 'D':
		if n < 2 || n > maxChunk+1 {
			return packet{}, errProtocol
		}
	case 'Q':
		if n != 0 {
			return packet{}, errProtocol
		}
	default:
		return packet{}, errProtocol
	}
	p := packet{h[0], make([]byte, n)}
	_, err := io.ReadFull(r, p.data)
	return p, err
}

func (p packet) write(w io.Writer) error {
	h := [5]byte{p.kind}
	binary.BigEndian.PutUint32(h[1:], uint32(len(p.data)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if len(p.data) == 0 {
		return nil
	}
	_, err := w.Write(p.data)
	return err
}

type link struct {
	proxy, local net.Conn
	done         chan struct{}
	toDB         chan []byte
}

// The dispatch loop owns links and seen. A connection ID never points to
// another connection, so late data racing a close can be discarded safely.
type bridge struct {
	serve  func(net.Conn)
	links  map[byte]*link
	seen   [256]bool
	fromDB chan packet
	wg     sync.WaitGroup
}

func newBridge(serve func(net.Conn)) *bridge {
	return &bridge{serve: serve, links: make(map[byte]*link), fromDB: make(chan packet)}
}

func (b *bridge) open(id byte) error {
	if id == 0 || b.seen[id] || len(b.links) >= maxLinks {
		return errProtocol
	}
	a, z := net.Pipe()
	l := &link{proxy: a, local: z, done: make(chan struct{}), toDB: make(chan []byte, 32)}
	b.links[id], b.seen[id] = l, true
	b.wg.Go(func() {
		defer z.Close()
		b.serve(z)
	})
	// Neither a pending database handshake nor a stalled JDBC client should
	// hold up the desktop's frames, control events or the other connections.
	b.wg.Go(func() {
		defer a.Close()
		for {
			select {
			case <-l.done:
				return
			case data := <-l.toDB:
				if _, err := a.Write(data); err != nil {
					return
				}
			}
		}
	})
	b.wg.Go(func() {
		for {
			buf := make([]byte, maxChunk+1)
			buf[0] = id
			n, err := a.Read(buf[1:])
			p := packet{'D', buf[:n+1]}
			if err != nil {
				p = packet{'E', buf[:1]}
			}
			select {
			case <-l.done:
				return
			case b.fromDB <- p:
			}
			if err != nil {
				return
			}
		}
	})
	return nil
}

func (b *bridge) close(id byte) {
	if l := b.links[id]; l != nil {
		delete(b.links, id)
		close(l.done)
		l.proxy.Close()
		l.local.Close()
	}
}

func (b *bridge) closeAll() {
	for id := range b.links {
		b.close(id)
	}
}

func (b *bridge) route(p packet, send func(packet) error) error {
	id := p.data[0]
	if p.kind == 'O' {
		return b.open(id)
	}
	if !b.seen[id] {
		return errProtocol
	}
	if p.kind == 'E' {
		b.close(id)
		return nil
	}
	if l := b.links[id]; l != nil {
		select {
		case l.toDB <- p.data[1:]:
		default:
			// Bound the per-link queue. Only the slow link is disconnected.
			b.close(id)
			return send(packet{'E', []byte{id}})
		}
	}
	return nil
}

// There is a single writer for control, input and database traffic. No
// application code can interleave the header and body of two packets.
func readLoop(ctx context.Context, r io.Reader, out chan<- packet) {
	defer close(out)
	for {
		p, err := receive(r)
		if err != nil {
			return
		}
		select {
		case out <- p:
		case <-ctx.Done():
			return
		}
	}
}

func writeLoop(ctx context.Context, w io.Writer, in <-chan packet, stop context.CancelCauseFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-in:
			if p.write(w) != nil {
				stop(errProtocol)
				return
			}
		}
	}
}
