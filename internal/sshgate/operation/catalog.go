package operation

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Variants are exact, canonical argv tuples. The empty string is the one
// explicit grant for a call without arguments. Never interpret null as "".
type Variants []string

func (v *Variants) UnmarshalJSON(b []byte) error {
	var values []*string
	if err := json.Unmarshal(b, &values); err != nil {
		return err
	}
	out := make(Variants, len(values))
	for i, value := range values {
		if value == nil {
			return errors.New("null operation argument")
		}
		out[i] = *value
	}
	*v = out
	return nil
}

type Entry struct {
	Name     string   `json:"name"`
	Variants Variants `json:"variants"`
}

type Catalog []Entry

type Template struct {
	Entry
	Title string `json:"title"`
	Usage string `json:"usage"`
}

type spec struct {
	title    string
	variants Variants
}

// The default set for the original four programs is frozen for old policies.
// systemctl always requires explicit (verb, unit) pairs.
var programs = map[string]spec{
	"id":        {"Пользователь и группы", Variants{"", "-u", "-g", "-G", "-un", "-gn"}},
	"uname":     {"Система и ядро", Variants{"", "-a", "-s", "-r", "-v", "-m", "-n"}},
	"uptime":    {"Время работы и нагрузка", Variants{"", "-p", "-s"}},
	"date":      {"Дата и время", Variants{"", "-u", "-R", "-I", "-Is"}},
	"df":        {"Место на дисках", Variants{"", "-h", "-T", "-hT", "-i", "-hi", "-k"}},
	"free":      {"Оперативная память", Variants{"", "-h", "-m", "-g", "-b", "-t", "-h -t", "-m -t"}},
	"lsblk":     {"Блочные устройства", Variants{"", "-d", "-l", "-b", "-d -b", "-d -l"}},
	"nproc":     {"Число процессоров", Variants{"", "--all"}},
	"whoami":    {"Имя пользователя", Variants{""}},
	"systemctl": {"Проверка служб systemd", Variants{}},
}

var (
	extension = regexp.MustCompile(`^ops-[a-z][a-z0-9-]{0,43}$`)
	token     = regexp.MustCompile(`^[A-Za-z0-9_+-][A-Za-z0-9_+.-]{0,47}$`)
	unit      = regexp.MustCompile(`^(is-active|is-enabled|is-failed) [A-Za-z0-9_][A-Za-z0-9_.@-]{0,62}\.service$`)
)

func Custom(name string) bool { return extension.MatchString(name) }
func Legacy(name string) bool {
	return name == "id" || name == "date" || name == "uname" || name == "uptime"
}

func Templates() []Template {
	out := make([]Template, 0, len(programs))
	for name, p := range programs {
		e := Entry{name, slices.Clone(p.variants)}
		out = append(out, Template{e, p.title, e.Usage()})
	}
	slices.SortFunc(out, func(a, b Template) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (e Entry) Usage() string {
	if len(e.Variants) == 0 {
		return e.Name + " · укажите службу"
	}
	args := make([]string, 0, len(e.Variants))
	for _, v := range e.Variants {
		if v != "" {
			args = append(args, v)
		}
	}
	if len(args) == 0 {
		return e.Name
	}
	text := strings.Join(args, " | ")
	if slices.Contains(e.Variants, "") {
		text = "[" + text + "]"
	}
	return e.Name + " " + text
}

// Only built-in names with an immutable finite vocabulary have defaults.
func (c Catalog) Lookup(name string) Entry {
	for _, e := range c {
		if e.Name == name {
			return e
		}
	}
	return Entry{name, programs[name].variants}
}
func (c Catalog) Clone() Catalog {
	out := make(Catalog, len(c))
	for i, e := range c {
		out[i] = Entry{e.Name, slices.Clone(e.Variants)}
	}
	return out
}

// Effective pins the exact variants and normalizes ordering for session
// revocation. Disabled or denied entries do not affect a session.
func (c Catalog) Effective(names []string) Catalog {
	out := make(Catalog, 0, len(names))
	for _, name := range names {
		e := c.Lookup(name)
		e.Variants = slices.Clone(e.Variants)
		slices.Sort(e.Variants)
		out = append(out, e)
	}
	return out
}

func valid(name, variant string) bool {
	if len(name)+1+len(variant) > MaxLine {
		return false
	}
	switch {
	case name == "systemctl":
		return unit.MatchString(variant)
	case Custom(name):
		if variant == "" {
			return true
		}
		words := strings.Split(variant, " ")
		if len(words) > 6 {
			return false
		}
		for _, word := range words {
			if !token.MatchString(word) {
				return false
			}
		}
		return true
	default:
		return slices.Contains(programs[name].variants, variant)
	}
}
func (c Catalog) Validate() error {
	if len(c) > 128 {
		return errors.New("в каталоге допускается до 128 операций")
	}
	seen := map[string]bool{}
	for _, e := range c {
		if _, ok := programs[e.Name]; !ok && !Custom(e.Name) {
			return errors.New("выберите встроенную операцию или имя с префиксом ops-")
		}
		if seen[e.Name] {
			return fmt.Errorf("операция %s повторяется", e.Name)
		}
		seen[e.Name] = true
		if len(e.Variants) == 0 || len(e.Variants) > 32 {
			return fmt.Errorf("%s — укажите от 1 до 32 вариантов запуска", e.Name)
		}
		args := map[string]bool{}
		for _, v := range e.Variants {
			if args[v] || !valid(e.Name, v) {
				return fmt.Errorf("%s — уберите повторяющиеся или недопустимые параметры", e.Name)
			}
			args[v] = true
		}
	}
	return nil
}

// split performs only the syntax and type checks common to both ends.
func split(line string) (string, []string, bool) {
	if len(line) > MaxLine {
		return "", nil, false
	}
	for i := range len(line) {
		if line[i] != '\t' && (line[i] < ' ' || line[i] > '~') {
			return "", nil, false
		}
	}
	words := strings.Fields(line)
	if len(words) == 0 {
		return "", nil, false
	}
	name, args := words[0], words[1:]
	v := strings.Join(args, " ")
	if !valid(name, v) {
		return "", nil, false
	}
	return name, args, true
}

// Match is also used on the target with a separate, root-owned catalog.
// A shared syntax check alone cannot activate a custom program.
func (c Catalog) Match(line string) (string, []string, bool) {
	name, args, ok := split(line)
	if !ok || !slices.Contains(c.Lookup(name).Variants, strings.Join(args, " ")) {
		return "", nil, false
	}
	return name, args, true
}

// Parse resolves only built-ins. Service checks are limited to read-only
// verbs and one literal unit, independently of the gateway policy.
func Parse(line string) (string, []string, bool) {
	name, args, ok := split(line)
	if !ok || Custom(name) {
		return "", nil, false
	}
	return "/usr/bin/" + name, args, true
}

// Complete makes the legacy/static defaults explicit before editing so that
// newly introduced options can never broaden an existing saved policy.
func (c Catalog) Complete(allow []string) Catalog {
	out := c.Clone()
	for _, name := range allow {
		if !slices.ContainsFunc(out, func(e Entry) bool { return e.Name == name }) {
			out = append(out, Entry{name, slices.Clone(programs[name].variants)})
		}
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	for _, e := range out {
		slices.Sort(e.Variants)
	}
	return out
}

func (c Catalog) Covers(allow []string) bool {
	if c == nil {
		return false
	}
	for _, name := range allow {
		if !slices.ContainsFunc(c, func(e Entry) bool { return e.Name == name }) {
			return false
		}
	}
	return true
}
