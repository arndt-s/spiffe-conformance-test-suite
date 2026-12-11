package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/arndt-s/spiffe-conformance-test-suite/internal/result"
	"github.com/spf13/cobra"
)

func newSummaryCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "summary RESULTS.json...",
		Short: "Compare results files of several SDKs or SDK versions",
		Long: `Compare the results files (--results-file) of several runs, e.g. one per
SDK version, and print a Markdown summary: totals and conformance claims per
run, and every test case that did not pass in all of them.

Runs are labelled name@version from the report's SDK details and ordered by
that label, with version numbers compared numerically.`,
		Args:         cobra.MinimumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, files []string) error {
			runs, err := loadRuns(files)
			if err != nil {
				return err
			}
			writeSummary(cmd.OutOrStdout(), runs)
			return nil
		},
	}
}

type run struct {
	label  string
	report result.Report
}

func loadRuns(files []string) ([]run, error) {
	runs := make([]run, 0, len(files))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var r result.Report
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		label := r.SDK.Label()
		if label == "unknown" {
			label = f
		}
		runs = append(runs, run{label: label, report: r})
	}
	sort.SliceStable(runs, func(i, j int) bool { return naturalLess(runs[i].label, runs[j].label) })
	return runs, nil
}

func writeSummary(w io.Writer, runs []run) {
	header := func(first string) {
		fmt.Fprintf(w, "| %s |", first)
		for _, r := range runs {
			fmt.Fprintf(w, " %s |", mdEscape(r.label))
		}
		fmt.Fprint(w, "\n|---|")
		for range runs {
			fmt.Fprint(w, "---|")
		}
		fmt.Fprintln(w)
	}
	row := func(first string, cell func(i int, r run) string) {
		fmt.Fprintf(w, "| %s |", first)
		for i, r := range runs {
			fmt.Fprintf(w, " %s |", cell(i, r))
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintln(w, "### SPIFFE conformance by SDK version")
	fmt.Fprintln(w)
	header("")
	row("Passed", func(_ int, r run) string { return fmt.Sprint(r.report.Passed) })
	row("Failed", func(_ int, r run) string { return fmt.Sprint(r.report.Failed) })
	row("Skipped", func(_ int, r run) string { return fmt.Sprint(r.report.Skipped) })
	row("Errors", func(_ int, r run) string { return fmt.Sprint(r.report.Errors) })
	for _, f := range result.Features {
		row("Claim: "+string(f), func(_ int, r run) string {
			for _, c := range r.report.Claims {
				if c.Feature == f {
					return string(c.Status)
				}
			}
			return "not-run"
		})
	}

	// Test cases that did not pass everywhere, in catalogue order of first
	// appearance.
	var names []string
	seen := map[string]bool{}
	status := make([]map[string]result.Result, len(runs))
	for i, r := range runs {
		status[i] = map[string]result.Result{}
		for _, res := range r.report.Results {
			status[i][res.Name] = res
			if !seen[res.Name] {
				seen[res.Name] = true
				names = append(names, res.Name)
			}
		}
	}
	var differing []string
	for _, n := range names {
		for i := range runs {
			if res, ok := status[i][n]; !ok || res.Status != result.StatusPass {
				differing = append(differing, n)
				break
			}
		}
	}

	fmt.Fprintln(w)
	if len(differing) == 0 {
		fmt.Fprintln(w, "Every test case passed in every run.")
		return
	}
	fmt.Fprintln(w, "#### Test cases that did not pass in every run")
	fmt.Fprintln(w)
	header("Test")
	for _, n := range differing {
		level := ""
		for i := range runs {
			if res, ok := status[i][n]; ok {
				level = string(res.Level)
				break
			}
		}
		row(fmt.Sprintf("%s (%s)", mdEscape(n), level), func(i int, _ run) string {
			res, ok := status[i][n]
			if !ok {
				return "–"
			}
			return string(res.Status)
		})
	}
}

func mdEscape(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

// naturalLess orders strings with embedded numbers numerically, so that
// go-spiffe@v2.6.0 sorts before go-spiffe@v2.10.0.
func naturalLess(a, b string) bool {
	for a != "" && b != "" {
		da, db := isDigit(a[0]), isDigit(b[0])
		if da && db {
			na, ra := splitNum(a)
			nb, rb := splitNum(b)
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			a, b = ra, rb
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// splitNum splits a leading run of digits (without leading zeros) off s.
func splitNum(s string) (num, rest string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return strings.TrimLeft(s[:i], "0"), s[i:]
}
