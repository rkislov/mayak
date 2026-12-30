package ad

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rkislov/mayak/internal/sshnotify"
)

func TestSSHDeliverySettings(t *testing.T) {
	b, _, _ := deliveryFixture(t)
	m := b.Directory
	done := make(chan struct{})
	view, _ := b.DeliverySettings(settingsManager)
	on, off := true, false
	edit := DeliveryEdit{Portal: "https://portal.example", Revision: view.Revision, Channel: "email", Enabled: &on, Address: "smtp.test:587", Username: "smtp-user", From: "notify@example.org", Secret: "example password"}
	apply := func(e DeliveryEdit, expected error) DeliveryView {
		t.Helper()
		v, err := b.EditDeliverySettings(t.Context(), settingsManager, done, e, false)
		if !errors.Is(err, expected) {
			t.Fatalf("expected %v, got %v", expected, err)
		}
		return v
	}
	view = apply(edit, nil)
	apply(edit, ErrConflict)
	data, err := json.Marshal(view)
	if err != nil || bytes.Contains(data, []byte(edit.Secret)) || !view.Channels["email"].HasSecret {
		t.Fatal("secret in view or absent")
	}
	file := filepath.Join(m.cat.StateDir, deliveryStore)
	stored, err := os.ReadFile(file)
	if err != nil || bytes.Contains(stored, []byte(edit.Secret)) || bytes.Contains(stored, []byte(edit.Address)) {
		t.Fatal("settings not encrypted")
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("file not private")
	}
	if err = m.loadSSHDelivery(); err != nil || m.delivery.profile.Secrets.SMTP != edit.Secret {
		t.Fatal("not restored", err)
	}
	edit.Revision = view.Revision
	edit.Secret = ""
	edit.Address = "other.test:587"
	apply(edit, ErrNewSecret)
	edit.Address = "smtp.test:587"
	edit.Username = "new-user"
	apply(edit, ErrNewSecret)
	edit.Username = "smtp-user"
	edit.From = "other@example.org"
	view = apply(edit, nil)
	if !view.Channels["email"].HasSecret {
		t.Fatal("password lost")
	}
	mm := DeliveryEdit{Revision: view.Revision, Portal: edit.Portal, Channel: "mattermost", Enabled: &on, Address: "http://chat.example", Secret: strings.Repeat("x", 26)}
	apply(mm, ErrDeliverySettings)
	mm.Address = "https://chat.example"
	view = apply(mm, nil)
	if len(view.Channels) != 2 {
		t.Fatal("lost unrelated channel")
	}
	mm.Revision, mm.Address, mm.Secret = view.Revision, "https://other.example", ""
	apply(mm, ErrNewSecret)
	c := sshContact{Channel: "mattermost", Instance: "https://chat.example"}
	if !applicable(c, m.delivery.profile.Config) {
		t.Fatal("instance mismatch")
	}
	mm.Secret = strings.Repeat("y", 26)
	view = apply(mm, nil)
	if applicable(c, m.delivery.profile.Config) {
		t.Fatal("contact shared between installations")
	}
	for _, ch := range []string{"mattermost", "email"} {
		view = apply(DeliveryEdit{Revision: view.Revision, Portal: edit.Portal, Channel: ch, Enabled: &off}, nil)
	}
	if err = m.loadSSHDelivery(); err != nil || m.delivery.sender != nil || m.delivery.profile.Secrets != (sshnotify.Secrets{}) {
		t.Fatal("disabled deployment route restored", err)
	}
	close(done)
	apply(mm, ErrHidden)
	stored[0] ^= 1
	if os.WriteFile(file, stored, 0600) != nil || m.loadSSHDelivery() == nil {
		t.Fatal("corrupt settings accepted")
	}
}

func TestSSHDeliveryDraft(t *testing.T) {
	b, _, _ := deliveryFixture(t)
	m := b.Directory
	login := make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body struct {
			Chat int    `json:"chat_id"`
			Text string `json:"text"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Chat != 123 || !strings.Contains(body.Text, "Тестовое сообщение") {
			t.Error("wrong recipient or message")
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	m.cat.Publisher.SSHNotifications.Telegram = &sshnotify.TelegramConfig{CA: ca, API: server.URL}
	view, _ := b.DeliverySettings(settingsManager)
	on := true
	edit := DeliveryEdit{Channel: "telegram", Enabled: &on, Portal: view.Portal, Revision: view.Revision, Bot: "MayakBot", Secret: "133:" + strings.Repeat("x", 30), Recipient: "123"}
	test := func(ctx context.Context) error {
		_, err := b.EditDeliverySettings(ctx, settingsManager, login, edit, true)
		return err
	}
	if err := test(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(test(t.Context()), ErrSSHThrottle) || calls.Load() != 1 {
		t.Fatal("test not limited")
	}
	if after, _ := b.DeliverySettings(settingsManager); after.Revision != view.Revision || len(after.Channels) != 1 {
		t.Fatal("test saved draft")
	}
	if _, err := os.Stat(filepath.Join(m.cat.StateDir, deliveryStore)); !os.IsNotExist(err) {
		t.Fatal("test persisted")
	}
}
