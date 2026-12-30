package ad

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/policy"
	"github.com/rkislov/mayak/internal/sshgate/operation"
)

// Only exact, controlled commands can be compared. The command, original
// rule and result already live in the same authenticated journal frame.
type sshSubject struct {
	Version int             `json:"version"`
	Object  string          `json:"object"`
	Local   string          `json:"local,omitempty"`
	Groups  map[string]bool `json:"groups"` // nil = unavailable; {} = known empty
}

func sshFactDigest(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

func (m *Manager) sshAlias(kind, id string) string {
	if id == "" || len(m.sshFactKey) == 0 {
		return ""
	}
	return kind + ":" + hex.EncodeToString(sshFactDigest(m.sshFactKey, kind+"\x00"+id)[:16])
}

// Take membership at the command check, not at admission: a sync can
// change memberships without changing this session's effective policy.
func (m *Manager) sshFactsLocked(v Visitor) json.RawMessage {
	subject := sshSubject{Version: 1}
	if v.Local {
		if !strings.HasPrefix(v.Principal, "local:") {
			return nil
		}
		subject.Local = m.sshAlias("local", v.Principal)
		subject.Object = m.sshAlias("account", v.ObjectID)
	} else {
		subject.Object = m.sshAlias("ad", v.ObjectID)
		if groups := m.sshGroupsLocked(v); groups != nil && len(groups) <= 4096 {
			subject.Groups = map[string]bool{}
			for id := range groups {
				subject.Groups[m.sshAlias("group", id)] = true
			}
		}
	}
	if subject.Object == "" {
		return nil
	}
	raw, _ := json.Marshal(subject)
	return raw
}

type sshInput struct {
	subject          sshSubject
	command, missing string
}

func commandInput(e dbaudit.Event) sshInput {
	var d struct{ Command string }
	var f sshInput
	switch {
	case e.Status == "guessed":
		f.missing = "echo"
	case !strings.HasPrefix(e.Policy, "controlled-") || !(e.Kind == "command" && e.Status == "allowed" || e.Kind == "denied" && e.Status == "denied"):
		f.missing = "event"
	case json.Unmarshal(e.Data, &d) != nil || d.Command == "" || len(d.Command) > operation.MaxLine || strings.Contains(d.Command, "[скрыто]"):
		f.missing = "redacted"
	case len(e.SSHFacts) > 0 && (json.Unmarshal(e.SSHFacts, &f.subject) != nil || f.subject.Version != 1):
		f.missing = "format"
	default:
		f.command = d.Command
	}
	return f
}

// Remove directory names, targets, reviewer identities and local login IDs
// before handing the rules to the evaluator.
type sshModel struct {
	server    SSHServerPolicy
	ids       map[string]string
	recording bool
}

func (m *Manager) sshModel(s SSHServerPolicy, ids map[string]string, recording bool) sshModel {
	model := sshModel{server: SSHServerPolicy{Policy: s.Policy, RequireCommandRule: s.RequireCommandRule,
		CommandRules: cloneCommandRules(s.CommandRules)}, ids: map[string]string{}, recording: recording}
	for i, r := range model.server.CommandRules {
		alias := m.sshAlias(r.Kind, r.Subject)
		model.server.CommandRules[i].Subject = alias
		if r.Kind == "local" {
			model.ids[alias] = m.sshAlias("account", ids[r.Subject])
		}
	}
	return model
}

func (m sshModel) evaluate(f sshInput) policy.Decision {
	missing := func(reason string) policy.Decision { return policy.Decision{Effect: policy.Unknown, Reason: reason} }
	if f.missing != "" {
		return missing(f.missing)
	}
	if m.server.Mode != "controlled" {
		return missing("interactive")
	}
	u := f.subject
	if len(m.server.CommandRules) > 0 && (u.Object == "" || u.Local == "" && u.Groups == nil) {
		return missing("subject")
	}
	v := Visitor{Local: u.Local != "", Principal: u.Local, ObjectID: u.Object}
	p := effectiveCommands(m.server, m.ids, v, u.Groups)
	event, approval := p.CheckCommand(f.command, false)
	// Session prerequisites also apply when the requested command is denied.
	d := policy.Decision{Effect: policy.Allow, Reason: "catalog"}
	if m.recording {
		d.Obligations = append(d.Obligations, "record")
	}
	if p.RequireObserver {
		d.Obligations = append(d.Obligations, "observer")
	}
	if p.ChatApproval {
		d.Obligations = append(d.Obligations, "chat")
	}
	if event.Kind == "denied" {
		reason := event.Rule
		if strings.HasPrefix(reason, "deny:") {
			reason = "deny"
		}
		if len(m.server.CommandRules) > 0 {
			global, _ := m.server.Policy.CheckCommand(f.command, false)
			if global.Rule != event.Rule {
				reason = "subject-deny"
			}
		}
		d.Effect, d.Reason = policy.Deny, reason
		return d
	}
	if approval {
		d.Obligations = append(d.Obligations, "approval")
	}
	if event.Rule != "" {
		d.Obligations = append(d.Obligations, "alert")
	}
	return d
}
