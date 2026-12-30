// Package dbgate mediates access to registered PostgreSQL and MySQL databases.
package dbgate

import (
	"context"
	"crypto/tls"
)

type Target struct {
	Protocol, Address, Database, User, CA string
	Secret                                []byte
	Control                               bool
}
type Table struct {
	Shadowed bool   `json:"-"` // PostgreSQL would resolve an unqualified reference elsewhere.
	Schema   string `json:"schema"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // table, view, materialized
}
type Result struct {
	Columns     []string    `json:"columns"`
	Rows        [][]*string `json:"rows"`
	Affected    int64       `json:"affected"`
	Truncated   bool        `json:"truncated"`
	Transaction bool        `json:"transaction"`
	Tag         string      `json:"tag"`
}
type Session interface {
	Query(context.Context, string, ...any) (Result, error)
	Tables(context.Context) ([]Table, error)
	Close()
}
type Login struct {
	// Command guards native preparation ("prepare"), local driver SQL
	// ("client") and pre-execution refusals ("denied-prepare",
	// "denied-query" or "denied" for a protocol refusal).
	// SQL is untrusted and may contain secrets. Use Inspect before logging.
	Command                            func(stage, sql string) error
	AllowMetadata                      bool // private DBeaver bridge only
	Denied                             func()
	Control                            bool
	Protocol, Database, Username, Code string
	TLS                                *tls.Config
}
type OpenSession func(context.Context) (Session, error)
