package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/arndt-s/spiffe-conformance-test-suite/internal/result"
)

func TestNaturalLess(t *testing.T) {
	ordered := []string{
		"go-spiffe@v2.6.0",
		"go-spiffe@v2.10.0",
		"java-spiffe@0.8.9",
		"java-spiffe@0.8.17",
		"java-spiffe@0.9.0",
	}
	for i := range ordered {
		for j := range ordered {
			if got, want := naturalLess(ordered[i], ordered[j]), i < j; got != want {
				t.Errorf("naturalLess(%q, %q) = %v, want %v", ordered[i], ordered[j], got, want)
			}
		}
	}
}

func TestWriteSummary(t *testing.T) {
	report := func(version string, jb6 result.Status) result.Report {
		var r result.Report
		r.SDK = &result.SDK{Name: "go-spiffe", Version: version}
		r.Add(result.Result{Name: "JV-1", Level: result.LevelMust, Feature: result.FeatureJWTValidate, Status: result.StatusPass})
		r.Add(result.Result{Name: "JB-6", Level: result.LevelMust, Feature: result.FeatureJWTValidate, Status: jb6})
		return r
	}
	runs := []run{
		{label: "go-spiffe@v2.6.0", report: report("v2.6.0", result.StatusFail)},
		{label: "go-spiffe@v2.10.0", report: report("v2.10.0", result.StatusPass)},
	}
	var buf bytes.Buffer
	writeSummary(&buf, runs)
	out := buf.String()

	for _, want := range []string{
		"| go-spiffe | v2.6.0 | 1 | 1 | 0 | 0 | not-run | not-run | non-conformant | not-run |",
		"| go-spiffe | v2.10.0 | 2 | 0 | 0 | 0 | not-run | not-run | conformant | not-run |",
		"| Test | Level | v2.6.0 | v2.10.0 |",
		"| JB-6 | MUST | FAIL | PASS |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "| JV-1 ") {
		t.Errorf("summary lists JV-1, whose result is the same in every version:\n%s", out)
	}
}
