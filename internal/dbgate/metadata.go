package dbgate

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Only the private DBeaver bridge advertises this capability. No SQL or
// user-supplied identifier is ever spliced into a catalog statement.
type MetadataSession interface {
	Metadata(context.Context, MetadataRequest) (Result, error)
}

type MetadataRequest struct {
	Kind   string `json:"kind"`
	Schema string `json:"schema,omitempty"`
	Table  string `json:"table,omitempty"`
	Offset int    `json:"offset"`
}

const (
	metadataPrefix = "MAYAK META v1 "
	metadataPage   = 256
	metadataTag    = "METADATA"
)

const foreignFields = "parent_schema parent_table parent_column child_schema child_table child_column position update_rule delete_rule fk_name pk_name deferrability"

// Ordered projection shared by the two SQL dialects, the encrypted audit
// and MayakDriver. A missing attribute is SQL NULL, never an empty marker.
var metadataFields = map[string]string{
	"current":  "schema",
	"schemas":  "schema",
	"tables":   "schema table kind comment",
	"columns":  "schema table column position type size scale radix nullable default comment auto_increment generated octets",
	"indexes":  "schema table index unique position column sort predicate",
	"primary":  "schema table column position pk_name",
	"imported": foreignFields,
	"exported": foreignFields,
}

func (m MetadataRequest) valid() bool {
	if metadataFields[m.Kind] == "" || m.Offset < 0 || m.Offset > 32768 || m.Offset%metadataPage != 0 {
		return false
	}
	if m.Kind == "current" && m.Offset != 0 {
		return false
	}
	if (m.Kind == "current" || m.Kind == "schemas") && (m.Schema != "" || m.Table != "") {
		return false
	}
	for _, s := range []string{m.Schema, m.Table} {
		if len(s) > 256 || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return false
		}
	}
	return true
}

func parseMetadata(sql string) (MetadataRequest, bool) {
	var m MetadataRequest
	if len(sql) > 768 || !strings.HasPrefix(sql, metadataPrefix) {
		return m, false
	}
	parts := strings.Split(sql[len(metadataPrefix):], " ")
	if len(parts) != 4 {
		return m, false
	}
	m.Kind = parts[0]
	for i, dst := range []*string{&m.Schema, &m.Table} {
		field := parts[i+1]
		if field == "-" {
			continue
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(field)
		if err != nil || len(decoded) == 0 || strings.ContainsAny(field, "\r\n") {
			return m, false
		}
		*dst = string(decoded)
	}
	n, err := strconv.Atoi(parts[3])
	if err != nil || strconv.Itoa(n) != parts[3] {
		return m, false
	}
	m.Offset = n
	return m, m.valid()
}

func (s *dbSession) Metadata(ctx context.Context, m MetadataRequest) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return Result{}, ErrClosed
	}
	empty := Result{Transaction: s.tx}
	if !m.valid() {
		return empty, errPolicy
	}
	var query string
	var args []any
	if s.pg != nil {
		query = postgresMetadata(m.Kind)
		if m.Kind != "current" {
			query += " LIMIT " + strconv.Itoa(metadataPage) + " OFFSET $3::int"
			args = []any{m.Schema, m.Table, m.Offset}
		}
	} else {
		query = mysqlMetadata(m.Kind)
		if m.Kind != "current" {
			query += " LIMIT " + strconv.Itoa(metadataPage) + " OFFSET ?"
			if m.Kind != "schemas" {
				args = []any{m.Schema, m.Table}
			}
			args = append(args, m.Offset)
		}
	}
	values, err := textArgs(args)
	if err != nil {
		return empty, err
	}
	r, err := s.run(ctx, statement{tag: "SELECT", text: query}, args, values)
	if err != nil {
		return r, err
	}
	fields := strings.Fields(metadataFields[m.Kind])
	// A truncated page would be indistinguishable from the last page to JDBC.
	if r.Truncated || len(r.Columns) != len(fields) {
		return empty, errSize
	}
	r.Tag, r.Columns = metadataTag, fields
	return r, nil
}
