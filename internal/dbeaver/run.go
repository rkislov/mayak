package dbeaver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	podmanTimeout = 10 * time.Second
	startTimeout  = 90 * time.Second
	frameTimeout  = 30 * time.Second
)

var (
	ErrCleanup  = errors.New("DBeaver: не удалось подтвердить удаление контейнера")
	errRootless = errors.New("DBeaver: нужен Podman в режиме rootless")
	errTimeout  = errors.New("DBeaver: превышено время ожидания кадра")
)

func (c Config) rootless(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, podmanTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Podman, "info", "--format", "{{.Host.Security.Rootless}}")
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || strings.TrimSpace(out.String()) != "true" {
		return errRootless
	}
	return nil
}

func (c Config) remove(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), podmanTimeout)
	defer cancel()
	if exec.CommandContext(ctx, c.Podman, "rm", "--force", "--ignore", name).Run() != nil {
		return ErrCleanup
	}
	return nil
}

// Run starts a pinned local image. init contains per-session configuration;
// it goes over stdin only, never on a command line or into an environment,
// log, volume, or temporary file on the host. Output from Podman is private.
func (c Config) Run(ctx context.Context, session string, init []byte, input <-chan Input, record func(Input) error, frame func([]byte) error, serve func(net.Conn)) (result error) {
	if err := c.Validate(); err != nil {
		return err
	}
	if !sessionID.MatchString(session) || len(init) == 0 || len(init) > 512<<10 || record == nil || frame == nil || serve == nil {
		return errors.New("DBeaver: неверные параметры сеанса")
	}
	if err := c.rootless(ctx); err != nil {
		return err
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	name := "mayak-dbeaver-" + session
	cmd := exec.CommandContext(runCtx, c.Podman,
		"run", "--name", name, "-i", "--rm", "--pull=never", "--network=none",
		"--read-only", "--read-only-tmpfs=false", "--user=10001:10001",
		"--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=384",
		"--memory=1536m", "--cpus=2", "--log-driver=none", "--pid=private", "--ipc=private",
		"--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777", "--timeout=900",
		strings.TrimPrefix(c.Image, "sha256:"))
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer out.Close()
	if err := cmd.Start(); err != nil {
		return err
	}

	b := newBridge(serve)
	var workers sync.WaitGroup
	defer func() {
		cancel(nil)
		in.Close()
		out.Close()
		b.closeAll()
		// The Podman client can die before the container. Always remove the
		// named container with an independent, bounded cleanup context.
		_ = cmd.Wait()
		if err := c.remove(name); err != nil {
			result = errors.Join(result, err)
		}
		workers.Wait()
		b.wg.Wait()
	}()

	rx, tx := make(chan packet), make(chan packet, 8)
	tx <- packet{'C', init}
	workers.Go(func() { readLoop(runCtx, out, rx) })
	workers.Go(func() { writeLoop(runCtx, in, tx, cancel) })
	return b.dispatch(runCtx, input, record, frame, rx, tx, startTimeout, frameTimeout)
}

func (b *bridge) dispatch(ctx context.Context, input <-chan Input, record func(Input) error, frame func([]byte) error, rx <-chan packet, tx chan<- packet, start, gap time.Duration) error {
	deadline := time.NewTimer(start)
	defer deadline.Stop()
	send := func(p packet) error {
		select {
		case tx <- p:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-deadline.C:
			return errTimeout
		}
	}
	ready := false
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-deadline.C:
			return errTimeout
		case in, ok := <-input:
			if !ok {
				return nil
			}
			if !in.Valid() {
				return errProtocol
			}
			if in.Type == "close" {
				return nil
			}
			if !ready {
				return errProtocol
			}
			if err := record(in); err != nil {
				return err
			}
			data, err := json.Marshal(in)
			if err != nil {
				return err
			}
			if err := send(packet{'I', data}); err != nil {
				return err
			}
		case p := <-b.fromDB:
			if p.kind == 'E' {
				b.close(p.data[0])
			}
			if err := send(p); err != nil {
				return err
			}
		case p, ok := <-rx:
			if !ok {
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
				return errProtocol
			}
			// A recorded desktop must exist before a JDBC connection opens.
			if !ready && p.kind != 'F' {
				return errProtocol
			}
			switch p.kind {
			case 'Q':
				return nil
			case 'F':
				if err := frame(p.data); err != nil {
					return err
				}
				if !ready {
					if err := send(packet{'G', nil}); err != nil {
						return err
					}
					ready = true
				}
				deadline.Reset(gap)
			case 'O', 'D', 'E':
				if err := b.route(p, send); err != nil {
					return err
				}
			default:
				return errProtocol
			}
		}
	}
}
