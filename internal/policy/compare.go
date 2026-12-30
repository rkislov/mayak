// Package policy compares decisions over immutable facts. Adapters supply a
// protocol's own evaluator. This package has no dispatcher or journal access.
package policy

import "slices"

type Effect string

const (
	Allow   Effect = "allow"
	Deny    Effect = "deny"
	Unknown Effect = "unknown"
)

type Decision struct {
	Effect      Effect   `json:"effect"`
	Reason      string   `json:"reason"`
	Obligations []string `json:"obligations,omitempty"`
}

type Change string

const (
	Unchanged    Change = "unchanged"
	NewAllow     Change = "newAllow"
	NewDeny      Change = "newDeny"
	Obligations  Change = "obligations"
	Insufficient Change = "insufficient"
)

type Comparison struct {
	Baseline Decision `json:"baseline"`
	Draft    Decision `json:"draft"`
	Change   Change   `json:"change"`
}

type Evaluator[F any] func(F) Decision

// The recorded decision is independent of both evaluations. Even an
// unrecognized effect on one side prevents counting a permission transition.
func Compare[F any](facts F, baseline, draft Evaluator[F]) Comparison {
	a, b := baseline(facts), draft(facts)
	c := Comparison{Baseline: a, Draft: b, Change: Insufficient}
	if (a.Effect != Allow && a.Effect != Deny) || (b.Effect != Allow && b.Effect != Deny) {
		return c
	}
	switch {
	case a.Effect != b.Effect:
		c.Change = NewDeny
		if b.Effect == Allow {
			c.Change = NewAllow
		}
	case !slices.Equal(canonical(a.Obligations), canonical(b.Obligations)):
		c.Change = Obligations
	default:
		c.Change = Unchanged
	}
	return c
}

func canonical(s []string) []string {
	v := slices.Clone(s)
	slices.Sort(v)
	return slices.Compact(v)
}

type Summary struct {
	Total        int            `json:"total"`
	Unchanged    int            `json:"unchanged"`
	NewAllow     int            `json:"newAllow"`
	NewDeny      int            `json:"newDeny"`
	Obligations  int            `json:"obligations"`
	Insufficient int            `json:"insufficient"`
	Added        map[string]int `json:"added,omitempty"`
}

func (s *Summary) Add(c Comparison) {
	s.Total++
	switch c.Change {
	case NewAllow:
		s.NewAllow++
	case NewDeny:
		s.NewDeny++
	case Unchanged:
		s.Unchanged++
	case Obligations:
		s.Obligations++
	default:
		s.Insufficient++
		return
	}
	for _, obligation := range canonical(c.Draft.Obligations) {
		if !slices.Contains(c.Baseline.Obligations, obligation) {
			if s.Added == nil {
				s.Added = map[string]int{}
			}
			s.Added[obligation]++
		}
	}
}
