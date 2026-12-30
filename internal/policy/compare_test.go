package policy

import "testing"

func TestAcceptanceSample(t *testing.T) {
	var result Summary
	baseline := func(i int) Decision {
		if i >= 84 && i < 87 {
			return Decision{Effect: Deny}
		}
		return Decision{Effect: Allow, Obligations: []string{"record", "watch"}}
	}
	draft := func(i int) Decision {
		switch {
		case i < 72:
			return Decision{Effect: Allow, Obligations: []string{"watch", "record"}}
		case i < 84:
			return Decision{Effect: Deny}
		case i < 87:
			return Decision{Effect: Allow}
		case i < 95:
			return Decision{Effect: Allow, Obligations: []string{"record", "watch", "approval"}}
		default:
			return Decision{Effect: Unknown}
		}
	}
	for i := range 100 {
		result.Add(Compare(i, baseline, draft))
	}
	if result.Total != 100 || result.Unchanged != 72 || result.NewDeny != 12 || result.NewAllow != 3 || result.Obligations != 8 || result.Insufficient != 5 || result.Added["approval"] != 8 {
		t.Fatalf("bad counts %#v", result)
	}
	if Compare(99, draft, baseline).Change != Insufficient {
		t.Fatal("missing baseline counted as permission change")
	}
}
