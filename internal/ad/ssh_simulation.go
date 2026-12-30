package ad

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/policy"
)

type SSHSelection struct {
	From    time.Time `json:"from"`
	Until   time.Time `json:"until"`
	Contour *string   `json:"contour"` // nil selects across contours, "" selects unlabelled assets
	Targets []string  `json:"targets"`
}

type SSHExample struct {
	policy.Comparison
	Session  string    `json:"session"`
	Seq      int64     `json:"seq"`
	At       time.Time `json:"at"`
	Target   string    `json:"target"`
	Subject  string    `json:"subject"`
	Command  string    `json:"command,omitempty"`
	Original string    `json:"original"`
	Rule     string    `json:"rule,omitempty"`
	Version  string    `json:"version"`
}

type SSHReport struct {
	Selection  SSHSelection   `json:"selection"`
	Engine     string         `json:"engine"`
	Snapshot   string         `json:"snapshot"`
	Revision   string         `json:"revision"`
	Draft      string         `json:"draft"`
	Access     string         `json:"access"`
	Stale      bool           `json:"stale"`
	Summary    policy.Summary `json:"summary"`
	Affected   int            `json:"affected"`
	Groups     []string       `json:"groups"`
	Missing    map[string]int `json:"missing"`
	Restricted int            `json:"restricted"`
	Examples   []SSHExample   `json:"examples,omitempty"`
}

type sshPair struct {
	target         string
	current, draft sshModel
	groups         map[string]string
}

// Lock only for building the two immutable policies. A simulation must
// never hold up directory sync, saving settings or a live observer.
func (b *Broker) simulationPolicies(edit SSHSettingsEdit, selection SSHSelection) (map[string]sshPair, string, error) {
	m := b.Directory
	if !m.work.TryLock() {
		return nil, "", ErrBusy
	}
	defer m.work.Unlock()
	view, ids := b.sshConfiguration()
	draft, err := validateSSHSettings(edit, view, ids)
	if err != nil {
		return nil, "", err
	}
	draft.Revision = "" // the publish nonce is not part of the draft identity
	raw, err := json.Marshal(draft)
	if err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(raw)
	byTarget := map[string]SSHServerPolicy{}
	for _, s := range draft.Servers {
		byTarget[s.Target] = s
	}
	catalog := map[string]destination{}
	for _, d := range m.cat.Publisher.Destinations {
		if d.Protocol == "ssh" {
			catalog[d.Target] = d
		}
	}
	cfg := m.sshSettings.Load()
	var currentIDs map[string]string
	if cfg != nil {
		currentIDs = cfg.LocalIDs
	}
	pairs := map[string]sshPair{}
	for _, target := range selection.Targets {
		d, ok := catalog[target]
		if !ok || selection.Contour != nil && *selection.Contour != d.Contour {
			return nil, "", errors.New("выберите серверы из указанного контура без повторов")
		}
		delete(catalog, target)
		next := byTarget[target]
		recording, s := m.sshServer(d, cfg)
		pair := sshPair{target: target, current: m.sshModel(s, currentIDs, recording),
			draft: m.sshModel(next, draft.LocalIDs, draft.Enabled), groups: map[string]string{}}
		for _, rules := range [][]SSHCommandRule{s.CommandRules, next.CommandRules} {
			for _, r := range rules {
				if r.Kind == "group" {
					pair.groups[m.sshAlias("group", r.Subject)] = r.Subject
				}
			}
		}
		pairs[dbaudit.SSHScopeID(target)] = pair
	}
	return pairs, hex.EncodeToString(digest[:]), nil
}

// SimulateSSH is available to policy administrators only. Inspection of any
// individual event additionally requires current playback rights on its host.
func (b *Broker) SimulateSSH(ctx context.Context, admin Visitor, edit SSHSettingsEdit, selection SSHSelection) (*SSHReport, error) {
	m := b.Directory
	if !m.CanManageSSH(admin.Principal) {
		return nil, ErrHidden
	}
	if selection.From.IsZero() || !selection.From.Before(selection.Until) || len(selection.Targets) == 0 {
		return nil, errors.New("выберите серверы и укажите корректный период")
	}
	if !m.simulation.TryLock() {
		return nil, ErrBusy
	}
	defer m.simulation.Unlock()
	pairs, draft, err := b.simulationPolicies(edit, selection)
	if err != nil {
		return nil, err
	}
	rights := m.sshRights(admin, true)
	r := &SSHReport{Selection: selection, Engine: "ssh/1", Revision: edit.Revision, Draft: draft, Access: rights.version(), Missing: map[string]int{}, Groups: []string{}}
	scopes := map[string]bool{}
	for scope := range pairs {
		scopes[scope] = true
	}
	affected := map[string]bool{}
	groups := map[string]bool{}
	samples := map[policy.Change]int{}
	salt := []byte(rand.Text())
	r.Snapshot, err = m.sshAudit.WalkSSHCommands(ctx, scopes, selection.From, selection.Until, func(scope string, e dbaudit.Event) {
		pair := pairs[scope]
		facts := commandInput(e)
		c := policy.Compare(facts, pair.current.evaluate, pair.draft.evaluate)
		r.Summary.Add(c)
		subject := facts.subject.Object
		if subject == "" {
			subject = m.sshAlias("legacy", e.User)
		}
		switch c.Change {
		case policy.Insufficient:
			missing := c.Baseline.Reason
			if c.Baseline.Effect != policy.Unknown {
				missing = c.Draft.Reason
			}
			r.Missing[missing]++
		case policy.Unchanged:
		default:
			if subject != "" {
				affected[subject] = true
			}
			for key := range facts.subject.Groups {
				if id := pair.groups[key]; id != "" {
					groups[id] = true
				}
			}
		}
		if !rights[scope] {
			r.Restricted++
			return
		}
		if samples[c.Change] >= 20 {
			return
		}
		samples[c.Change]++
		alias := ""
		if subject != "" {
			alias = hex.EncodeToString(sshFactDigest(salt, subject)[:6])
		}
		r.Examples = append(r.Examples, SSHExample{
			Comparison: c, Session: e.Session, Seq: e.Seq, At: e.At, Target: pair.target,
			Subject: alias, Command: facts.command, Original: e.Status, Rule: e.Rule, Version: e.Policy,
		})
	})
	if err != nil {
		return nil, ErrSSHAudit
	}
	r.Affected = len(affected)
	for id := range groups {
		r.Groups = append(r.Groups, id)
	}
	slices.Sort(r.Groups)
	current, err := b.SSHConfiguration(admin.Principal)
	if err != nil {
		return nil, err
	}
	r.Stale = current.Revision != edit.Revision
	if r.Access != m.sshRights(admin, true).version() {
		return nil, ErrHidden
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// The audit record contains the input boundaries and outcome, never the
	// examples, clear commands, terminal data or pseudonymous account IDs.
	audit := *r
	audit.Examples = nil
	raw, err := json.Marshal(audit)
	if err != nil || m.sshAudit.Append(dbaudit.Event{
		Session: cardID("ssh-simulation/" + time.Now().UTC().Format(time.DateOnly) + "/" + admin.Principal),
		User:    admin.Principal, Protocol: "ssh", Kind: "policy", Client: "web", Status: "ok", Rule: "simulation",
		Connection: cardID(r.Draft), Message: "Проверка политики SSH на истории\n" + string(raw),
	}) != nil {
		return nil, ErrSSHAudit
	}
	return r, nil
}
