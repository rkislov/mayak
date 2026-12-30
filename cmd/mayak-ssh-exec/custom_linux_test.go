package main

import (
	"slices"
	"strings"
	"testing"
)

func TestLocalExtensionGrants(t *testing.T) {
	const good = `{"name":"ops-health","variants":["--short","--detail cpu"]}`
	if args, ok := checkManifest(strings.NewReader(good), "ops-health", "ops-health --detail cpu"); !ok || !slices.Equal(args, []string{"--detail", "cpu"}) {
		t.Fatal("approved argv rejected")
	}
	for _, line := range []string{"id", "ops-other --short", "ops-health", "ops-health --detail", "ops-health --detail mem", "ops-health --short\n"} {
		if _, ok := checkManifest(strings.NewReader(good), "ops-health", line); ok {
			t.Fatal("allowed", line)
		}
	}
	for _, invalid := range []string{good + good, good + strings.Repeat(" ", 8192), `{"name":"ops-other","variants":["--short"]}`, `{"name":"ops-health","path":"id","variants":["--short"]}`} {
		if _, ok := checkManifest(strings.NewReader(invalid), "ops-health", "ops-health --short"); ok {
			t.Fatal("invalid extension manifest")
		}
	}
}
