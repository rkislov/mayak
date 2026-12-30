package ad

import (
	"errors"
	"slices"
	"strings"

	"github.com/rkislov/mayak/internal/sshgate"
	"github.com/rkislov/mayak/internal/sshgate/operation"
)

// Subject is either a local principal (pinned by sshSettings.LocalIDs) or
// the objectGUID of an AD security group. No SSH login names are matched here.
type SSHCommandRule struct {
	Kind     string   `json:"kind"`
	Subject  string   `json:"subject"`
	Allow    []string `json:"allow"`
	Deny     []string `json:"deny"`
	Obsolete bool     `json:"obsolete,omitempty"`
}

func cloneCommandRules(src []SSHCommandRule) []SSHCommandRule {
	out := make([]SSHCommandRule, len(src))
	for i, r := range src {
		r.Allow = slices.Clone(r.Allow)
		r.Deny = slices.Clone(r.Deny)
		out[i] = r
	}
	return out
}

// Validate even when reopening a sealed snapshot. The final union of deny
// lists must fit the gateway's limits for any combination of memberships.
func (s SSHServerPolicy) checkCommandRules(localIDs map[string]string) error {
	if s.CommandRules == nil {
		return errors.New("не передан список правил команд")
	}
	if len(s.CommandRules) == 0 {
		if s.RequireCommandRule {
			return errors.New("назначьте хотя бы одно правило команд")
		}
		return nil
	}
	if s.Mode != "controlled" {
		return errors.New("персональные правила команд требуют строгого режима")
	}
	seen := map[string]bool{}
	denied := map[string]bool{}
	for _, name := range s.Deny {
		denied[name] = true
	}
	for _, rule := range s.CommandRules {
		if rule.Obsolete || seen[rule.Subject] {
			return errors.New("удалите устаревшие и повторяющиеся правила команд")
		}
		seen[rule.Subject] = true
		switch rule.Kind {
		case "local":
			if !strings.HasPrefix(rule.Subject, "local:") || localIDs[rule.Subject] == "" {
				return errors.New("выберите действующего локального пользователя")
			}
		case "group":
			if !validID(rule.Subject) {
				return errors.New("укажите GUID группы AD")
			}
		default:
			return errors.New("выберите локального пользователя или группу AD")
		}
		if rule.Allow == nil || rule.Deny == nil || len(rule.Allow)+len(rule.Deny) == 0 {
			return errors.New("укажите разрешённые или запрещённые команды для каждого правила")
		}
		if sshgate.ValidateNames(rule.Allow, rule.Deny) != nil {
			return errors.New("проверьте имена команд в персональном правиле и уберите повторы")
		}
		for _, name := range rule.Allow {
			if !slices.Contains(s.Allow, name) {
				return errors.New("команда не входит в список разрешённых на сервере")
			}
		}
		for _, name := range rule.Deny {
			denied[name] = true
		}
	}
	if len(denied) > 128 {
		return errors.New("на сервере допускается до 128 разных имён запрещённых команд")
	}
	return nil
}

func (s *SSHServerPolicy) prepareCommandRules(cfg *sshSettings, ids map[string]string, groups map[string]bool, stale bool, previous []SSHCommandRule) error {
	if s.CommandRules == nil {
		return errors.New("обновите настройки и передайте правила команд каждого сервера")
	}
	s.CommandRules = cloneCommandRules(s.CommandRules)
	old := map[string]SSHCommandRule{}
	for _, r := range previous {
		if r.Kind == "group" {
			old[r.Subject] = r
		}
	}
	for i := range s.CommandRules {
		r := &s.CommandRules[i]
		slices.Sort(r.Allow)
		slices.Sort(r.Deny)
		switch r.Kind {
		case "local":
			if ids[r.Subject] == "" {
				return errors.New("локальный пользователь для правила команд недоступен")
			}
			cfg.LocalIDs[r.Subject] = ids[r.Subject]
		case "group":
			if stale {
				prev, ok := old[r.Subject]
				if !ok || !slices.Equal(prev.Allow, r.Allow) || !slices.Equal(prev.Deny, r.Deny) {
					return errors.New("до успешной сверки AD правила групп можно только сохранить без изменений или удалить")
				}
			} else if !groups[r.Subject] {
				return errors.New("группа для правила команд отсутствует в текущей сверке AD")
			}
		}
	}
	slices.SortFunc(s.CommandRules, func(a, b SSHCommandRule) int { return strings.Compare(a.Subject, b.Subject) })
	return s.checkCommandRules(cfg.LocalIDs)
}

// Called with m.mu held for reading. A missing/stale identity must never
// turn a restrictive rule into the potentially broader server default.
func (m *Manager) sshEffectiveAccessLocked(d destination, v Visitor) (bool, sshgate.Policy) {
	cfg := m.sshSettings.Load()
	record, server := m.sshServer(d, cfg)
	if server.Mode != "controlled" || len(server.CommandRules) == 0 {
		return record, server.Policy
	}
	var groups map[string]bool
	if !v.Local {
		groups = m.sshGroupsLocked(v)
	}
	return record, effectiveCommands(server, cfg.LocalIDs, v, groups)
}

// Historical callers pass the same pseudonyms on both sides of each lookup.
func effectiveCommands(server SSHServerPolicy, ids map[string]string, v Visitor, groups map[string]bool) sshgate.Policy {
	p := server.Policy
	if len(server.CommandRules) == 0 {
		return p
	}
	blocked := func() sshgate.Policy {
		// Keep the executor in strict mode with a valid, nonempty Allow.
		// Every matching operation is denied before dispatch.
		p.Deny = slices.Clone(p.Allow)
		return p
	}
	if v.Local {
		if v.ObjectID == "" || !strings.HasPrefix(v.Principal, "local:") {
			return blocked()
		}
	} else {
		if groups == nil {
			return blocked()
		}
	}
	matched := false
	allowed := map[string]bool{}
	denied := slices.Clone(p.Deny)
	for _, r := range server.CommandRules {
		if r.Kind == "local" {
			if !v.Local || v.Principal != r.Subject {
				continue
			}
			if ids[r.Subject] != v.ObjectID {
				return blocked()
			}
		} else if !groups[r.Subject] {
			continue
		}
		matched = true
		for _, name := range r.Allow {
			allowed[name] = true
		}
		denied = append(denied, r.Deny...)
	}
	if !matched {
		if server.RequireCommandRule {
			return blocked()
		}
		return p
	}
	if len(allowed) > 0 {
		p.Allow = slices.DeleteFunc(slices.Clone(p.Allow), func(name string) bool { return !allowed[name] })
		if len(p.Allow) == 0 {
			p.Allow = server.Allow
			return blocked()
		}
	}
	slices.Sort(denied)
	p.Deny = slices.Compact(denied)
	return p
}

// Administrative history is encrypted with the SSH journal. The CEF
// exporter never copies Message. Do not include local account IDs or secrets.
func commandRuleChanges(before SSHSettingsView, after *sshSettings) string {
	var result strings.Builder
	previous := make(map[string]SSHServerView, len(before.Servers))
	for _, s := range before.Servers {
		previous[s.Target] = s
	}
	for _, server := range after.Servers {
		old := previous[server.Target]

		rules := map[string]SSHCommandRule{}
		for _, r := range old.CommandRules {
			rules[r.Subject] = r
		}
		var lines []string
		if old.ChatApproval != server.ChatApproval {
			label := "отключено"
			if server.ChatApproval {
				label = "включено"
			}
			lines = append(lines, "Согласование в мессенджере без эфира · "+label)
		}
		if old.RequireObserver != server.RequireObserver {
			label := "отключено"
			if server.RequireObserver {
				label = "включено"
			}
			lines = append(lines, "Обязательное наблюдение · "+label)
		}
		if !slices.Equal(old.Approval, server.Approval) {
			label := strings.Join(server.Approval, ", ")
			if label == "" {
				label = "нет операций"
			}
			lines = append(lines, "Согласование каждого запуска · "+label)
		}
		oldOps := map[string]operation.Variants{}
		for _, e := range old.Catalog {
			oldOps[e.Name] = e.Variants
		}
		for _, e := range server.Catalog {
			prev, exists := oldOps[e.Name]
			delete(oldOps, e.Name)
			if exists && slices.Equal(e.Variants, prev) && slices.Contains(server.Allow, e.Name) == slices.Contains(old.Allow, e.Name) {
				continue
			}
			label := " · выключена"
			if slices.Contains(server.Allow, e.Name) {
				label = " · включена"
			}
			lines = append(lines, "Каталог · "+e.Usage()+label)
		}
		for _, e := range old.Catalog {
			if _, removed := oldOps[e.Name]; removed {
				lines = append(lines, "Удалено из каталога · "+e.Name)
			}
		}
		if old.RequireCommandRule != server.RequireCommandRule {
			text := "Без правила действует общий список"
			if server.RequireCommandRule {
				text = "Без правила все команды запрещены"
			}
			lines = append(lines, text)
		}
		for _, r := range server.CommandRules {
			prev, existing := rules[r.Subject]
			delete(rules, r.Subject)
			if existing && !prev.Obsolete && slices.Equal(prev.Allow, r.Allow) && slices.Equal(prev.Deny, r.Deny) {
				continue
			}
			label := r.Subject
			if r.Kind == "group" {
				label = "AD · " + label
			}
			if prev.Obsolete {
				label += " · назначено заново"
			}
			if len(r.Allow) > 0 {
				label += " · разрешить только " + strings.Join(r.Allow, ", ")
			}
			if len(r.Deny) > 0 {
				label += " · запретить " + strings.Join(r.Deny, ", ")
			}
			lines = append(lines, label)
		}
		for _, r := range old.CommandRules {
			if _, removed := rules[r.Subject]; removed {
				lines = append(lines, "Снято правило · "+r.Subject)
			}
		}
		if len(lines) == 0 {
			continue
		}
		result.WriteString("\nПравила команд · " + server.Target)
		for _, line := range lines {
			// Leave space for the heading under the event message limit.
			if result.Len()+len(line) > 500<<10 {
				return result.String() + "\nСписок изменений сокращён."
			}
			result.WriteString("\n" + line)
		}
	}
	return result.String()
}
