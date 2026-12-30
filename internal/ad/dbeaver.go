package ad

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbeaver"
	"github.com/rkislov/mayak/internal/dbgate"
	"github.com/rkislov/mayak/internal/dbvideo"
)

func (m *Manager) openVideo() error {
	p := m.cat.Publisher
	var encoder string
	if p.DBeaver != nil {
		if !p.Audit.Full {
			return errors.New("DBeaver требует полной записи БД и списка аудиторов")
		}
		if err := p.DBeaver.Validate(); err != nil {
			return err
		}
		encoder = p.DBeaver.FFmpeg
	}
	if len(p.Audit.Reviewers) == 0 {
		return nil
	}
	var err error
	m.video, err = dbvideo.Open(m.cat.StateDir, m.box, encoder)
	return err
}

func (m *Manager) inspectDB(admin, id, message string) error {
	inspection := cardID("audit-reads/" + time.Now().UTC().Format("2006-01-02") + "/" + admin)
	return m.audit.Append(dbaudit.Event{Session: inspection, User: admin, Kind: "read", Status: "ok", Client: "web", Connection: id, Message: message + id})
}

// The HTTP layer additionally requires an authenticated administrator.
func (b *Broker) AuditVideo(admin, id string) (io.ReadSeekCloser, error) {
	m := b.Directory
	if m == nil || m.audit == nil || m.video == nil || admin == "" || !slices.Contains(m.cat.Publisher.Audit.Reviewers, admin) {
		return nil, ErrHidden
	}
	video, err := m.video.Reader(id)
	if err != nil {
		return nil, ErrHidden
	}
	if err = m.inspectDB(admin, id, "Просмотр видео "); err != nil {
		video.Close()
		return nil, ErrDBAudit
	}
	return video, nil
}

var catalogLabels = map[string]string{
	"current": "текущая схема", "schemas": "схемы", "tables": "таблицы и представления", "columns": "столбцы",
	"indexes": "индексы", "primary": "первичные ключи", "imported": "внешние ключи", "exported": "ссылки на таблицу",
}

// Recheck authorization and record both sides of each request exactly like
// SQL. Schema/table filters and returned values belong only in the full audit.
func (c *checkedDB) Metadata(ctx context.Context, req dbgate.MetadataRequest) (dbgate.Result, error) {
	catalog, ok := c.Session.(dbgate.MetadataSession)
	if !ok || c.s.client() != "dbeaver" || catalogLabels[req.Kind] == "" {
		return dbgate.Result{}, ErrHidden
	}
	return c.execute(ctx, func() error {
		details := map[string]any{"metadata": req}
		if c.ch.elapsed != nil {
			details["ms"] = c.ch.elapsed().Milliseconds()
		}
		data, err := json.Marshal(details)
		if err != nil {
			return ErrDBAudit
		}
		return c.s.record(dbaudit.Event{Channel: c.ch.number, Kind: "client", Status: "ok", Tx: c.ch.inTx.Load(),
			Message: "Метаданные · " + catalogLabels[req.Kind], Data: data})
	}, func() (dbgate.Result, error) { return catalog.Metadata(ctx, req) })
}

// Issue a short-lived TLS identity for this private stdio bridge only. The
// worker receives a public certificate, never the key or target credentials.
func (s *dbSession) desktopLogin() (dbgate.Login, []byte, error) {
	var login dbgate.Login
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return login, nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Mayak JDBC"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(20 * time.Minute),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return login, nil, err
	}
	login = dbgate.Login{Protocol: s.event.Protocol, Database: s.event.Database, Control: s.control, AllowMetadata: true, Username: "mayak", Code: "internal",
		TLS: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	init, err := json.Marshal(map[string]any{"protocol": login.Protocol, "database": login.Database,
		"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	return login, init, err
}

func (b *Broker) RunDBeaver(ctx context.Context, v Visitor, id string, done <-chan struct{}, input <-chan dbeaver.Input, frame func(context.Context, []byte) error) error {
	if ctx.Err() != nil || frame == nil || input == nil {
		return ErrHidden
	}
	s, _, err := b.reserveDB(v, id, done, "dbeaver")
	if err != nil {
		return err
	}
	defer b.dbWG.Done()
	defer func() {
		s.cancel()
		close(s.desktopDone)
		<-s.released
	}()
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	login, init, err := s.desktopLogin()
	if err != nil {
		return s.videoFailure(err)
	}
	rec, err := s.manager.video.Start(s.event.Session)
	if err != nil {
		return s.videoFailure(err)
	}
	go func() {
		select {
		case <-s.ctx.Done():
		case <-rec.Done():
			s.cancel()
		}
	}()
	var next atomic.Uint32
	serve := func(conn net.Conn) {
		ch := &dbChannel{number: next.Add(1), elapsed: rec.Elapsed}
		channelLogin := login
		channelLogin.Command = func(stage, sql string) error {
			if _, ok := s.current(); !ok {
				s.cancel()
				return ErrHidden
			}
			return s.commandOn(ch, stage, sql)
		}
		opened := false
		err := dbgate.Serve(s.ctx, conn, channelLogin, func(ctx context.Context) (dbgate.Session, error) {
			db, err := s.openChannel(ctx, ch)
			if err != nil {
				return nil, err
			}
			opened = true
			return db, nil
		})
		if ch.inTx.Load() {
			s.inTx.Store(true) // at least one channel disconnected with an open transaction
			s.record(dbaudit.Event{Channel: ch.number, Kind: "client", Status: "ok", Tx: true, Message: "Канал закрыт с открытой транзакцией"})
		}
		if !opened && err != nil && s.ctx.Err() == nil {
			s.record(dbaudit.Event{Channel: ch.number, Kind: "login", Status: "error", Alert: true, Rule: "authentication"})
		}
	}
	record := func(event dbeaver.Input) error {
		if _, ok := s.current(); !ok {
			return ErrHidden
		}
		data, err := json.Marshal(struct {
			dbeaver.Input
			MS int64 `json:"ms"`
		}{event, rec.Elapsed().Milliseconds()})
		if err != nil {
			return err
		}
		return s.record(dbaudit.Event{Kind: "input", Status: "ok", Data: data})
	}
	publish := func(jpg []byte) error {
		if err := rec.Frame(jpg); err != nil {
			return err
		}
		if _, ok := s.current(); !ok {
			return ErrHidden
		}
		return frame(s.ctx, jpg)
	}
	runtime := s.manager.cat.Publisher.DBeaver
	err = runtime.Run(s.ctx, s.event.Session, init, input, record, publish, serve)
	interrupted := err != nil && s.ctx.Err() == nil
	if errors.Is(err, dbeaver.ErrCleanup) {
		log.Printf("DBeaver · не подтверждено удаление контейнера %s", s.event.Session)
		s.record(dbaudit.Event{Kind: "stop", Status: "error", Alert: true, Rule: "container-cleanup"})
	}
	duration, finalErr := rec.Close()
	if finalErr != nil && !errors.Is(finalErr, dbvideo.ErrLimit) {
		return s.videoFailure(finalErr)
	}
	data, _ := json.Marshal(map[string]int64{"durationMs": duration.Milliseconds()})
	if e := s.record(dbaudit.Event{Kind: "video", Status: "ok", Data: data, MS: duration.Milliseconds()}); e != nil {
		return e
	}
	if finalErr != nil {
		return finalErr
	}
	if interrupted {
		log.Printf("DBeaver · сеанс %s прерван, %v", s.event.Session, err)
		s.record(dbaudit.Event{Kind: "stop", Status: "error", Alert: true, Rule: "desktop"})
	}
	return err
}

func (s *dbSession) videoFailure(err error) error {
	log.Printf("DBeaver · запись %s недоступна, %v", s.event.Session, err)
	s.record(dbaudit.Event{Kind: "video", Status: "error", Alert: true, Rule: "recording"})
	return err
}
