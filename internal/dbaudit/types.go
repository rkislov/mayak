// Package dbaudit journals database and SSH sessions and exports a restricted set of
// event metadata to a syslog receiver.
package dbaudit

import (
	"encoding/json"
	"time"
)

// Config's zero value disables export. TLS uses the host in Address as the
// expected peer name. UDP is restricted to literal loopback addresses.
type Config struct {
	Address   string `json:"address,omitempty"`
	Transport string `json:"transport,omitempty"`
	CA        string `json:"ca,omitempty"`
}

// Append assigns Seq (one-based within a session) and At (UTC).
type Event struct {
	Channel    uint32          `json:"channel,omitempty"`
	Seq        int64           `json:"seq"`
	At         time.Time       `json:"at"`
	Session    string          `json:"session"`
	User       string          `json:"user"`
	Client     string          `json:"client"`
	Source     string          `json:"source,omitempty"`
	SSHScope   string          `json:"ssh_scope,omitempty"` // Set once at SSH open, never exported to CEF.
	Policy     string          `json:"policy,omitempty"`
	Protocol   string          `json:"protocol"`
	Database   string          `json:"database"`
	Role       string          `json:"role"`
	Connection string          `json:"connection"`
	Kind       string          `json:"kind"`
	Status     string          `json:"status"`
	Rule       string          `json:"rule"`
	SQL        string          `json:"sql"`
	Message    string          `json:"message"`
	MS         int64           `json:"ms"`
	Rows       int             `json:"rows"`
	Affected   int64           `json:"affected"`
	Tx         bool            `json:"tx"`
	Alert      bool            `json:"alert"`
	SQLFacts   json.RawMessage `json:"sql_facts,omitempty"` // Private inputs, excluded from playback and CEF.
	SSHFacts   json.RawMessage `json:"ssh_facts,omitempty"` // Private input snapshot. Never returned via playback or CEF.
	Data       json.RawMessage `json:"data,omitempty"`
}
