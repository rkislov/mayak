package operation

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestCatalogExactVariants(t *testing.T) {
	c := Catalog{
		{"id", Variants{"-un"}},
		{"free", Variants{"-h -t", ""}},
		{"ops-health", Variants{"--short", "--detail cpu"}},
		{"systemctl", Variants{"is-active nginx.service"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"id\t-un", "free", "free -h  -t", "ops-health --short", "ops-health --detail cpu", "systemctl is-active nginx.service"} {
		name, args, ok := c.Match(line)
		words := strings.Fields(line)
		if !ok || name != words[0] || !slices.Equal(args, words[1:]) {
			t.Errorf("rejected %q", line)
		}
	}
	for _, line := range []string{"id", "id -u", "id -un root", "free -t", "free -h", "free -t -h", "free -h -t\n", "ops-health", "ops-health --detail", "ops-health --detail mem", "ops-other --short", "systemctl is-active ssh.service", "systemctl is-enabled nginx.service"} {
		if _, _, ok := c.Match(line); ok {
			t.Errorf("allowed %q", line)
		}
	}
	if _, _, ok := Parse("ops-health --short"); ok {
		t.Fatal("custom command treated as built-in")
	}
	for _, line := range []string{"df -hT", "lsblk -d -b", "free -m -t", "nproc --all", "whoami", "systemctl is-failed ssh.service"} {
		path, args, ok := Parse(line)
		words := strings.Fields(line)
		if !ok || path != "/usr/bin/"+words[0] || !slices.Equal(args, words[1:]) {
			t.Errorf("invalid target argv %q", line)
		}
	}
}

func TestCatalogInvalid(t *testing.T) {
	for _, c := range []Catalog{
		{{"sh", Variants{""}}}, {{"ops-../a", Variants{""}}}, {{"ops-list", nil}},
		{{"date", Variants{"-s"}}}, {{"id", Variants{"-un", "-un"}}}, {{"id", Variants{"-un"}}, {"id", Variants{"-u"}}},
		{{"ops-new", Variants{"a b c d e f g"}}}, {{"ops-new", Variants{"--file /tmp/file"}}}, {{"ops-a", Variants{"secret\n"}}},
		{{"ops-new", Variants{"a  b"}}}, {{"ops-new", Variants{"a;exit"}}}, {{"ops-new", Variants{"a " + strings.Repeat("x", 48) + " " + strings.Repeat("a", 48) + " " + strings.Repeat("b", 48)}}},
		{{"systemctl", Variants{""}}}, {{"systemctl", Variants{"is-active *.service"}}}, {{"systemctl", Variants{"restart ssh.service"}}}, {{"systemctl", Variants{"is-active -x.service"}}},
	} {
		if c.Validate() == nil {
			t.Fatalf("invalid catalog accepted: %+v", c)
		}
	}
	var v Variants
	if json.Unmarshal([]byte(`[null]`), &v) == nil {
		t.Fatal("null granted no-argument call")
	}
}

func TestCatalogPinnedDefaults(t *testing.T) {
	c := Catalog(nil).Complete([]string{"id", "date"})
	if !c.Covers([]string{"date", "id"}) || c.Covers([]string{"free"}) {
		t.Fatal("incomplete cover")
	}
	a := c.Clone()
	a[0].Variants[0] = "changed"
	a[1].Name = "changed"
	if c[0].Variants[0] != "" || c[1].Name != "id" {
		t.Fatal("catalog aliases original")
	}
	for _, e := range Templates() {
		if e.Name == "systemctl" {
			continue
		}
		for _, v := range e.Variants {
			if _, _, ok := Parse(strings.TrimSpace(e.Name + " " + v)); !ok {
				t.Fatalf("template %s %s not executable", e.Name, v)
			}
		}
	}
}
