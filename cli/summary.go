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
run and, for each SDK run at several versions, the test cases whose result
differs between those versions.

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
	fmt.Fprintln(w, "### SPIFFE conformance by SDK version")
	fmt.Fprintln(w)
	fmt.Fprint(w, "| SDK | Version | Passed | Failed | Skipped | Errors |")
	for _, f := range result.Features {
		fmt.Fprintf(w, " %s |", f)
	}
	fmt.Fprint(w, "\n|---|---|---|---|---|---|")
	for range result.Features {
		fmt.Fprint(w, "---|")
	}
	fmt.Fprintln(w)
	for _, r := range runs {
		name, version := r.label, ""
		if r.report.SDK != nil && r.report.SDK.Name != "" {
			name, version = r.report.SDK.Name, r.report.SDK.Version
		}
		fmt.Fprintf(w, "| %s | %s | %d | %d | %d | %d |", mdEscape(name), mdEscape(version),
			r.report.Passed, r.report.Failed, r.report.Skipped, r.report.Errors)
		for _, f := range result.Features {
			fmt.Fprintf(w, " %s |", claimStatus(r.report, f))
		}
		fmt.Fprintln(w)
	}

	// Per SDK, the test cases whose result differs between its versions.
	for _, group := range groupBySDK(runs) {
		if len(group) < 2 {
			continue
		}
		fmt.Fprintf(w, "\n#### %s: results that differ between versions\n\n", mdEscape(sdkName(group[0])))
		names, byRun := indexResults(group)
		var changed []string
		for _, n := range names {
			first, ok0 := byRun[0][n]
			for i := 1; i < len(group); i++ {
				if res, ok := byRun[i][n]; ok != ok0 || res.Status != first.Status {
					changed = append(changed, n)
					break
				}
			}
		}
		if len(changed) == 0 {
			fmt.Fprintln(w, "Every test case has the same result in every version.")
			continue
		}
		fmt.Fprint(w, "| Test | Level |")
		for _, r := range group {
			fmt.Fprintf(w, " %s |", mdEscape(sdkVersion(r)))
		}
		fmt.Fprint(w, "\n|---|---|")
		for range group {
			fmt.Fprint(w, "---|")
		}
		fmt.Fprintln(w)
		for _, n := range changed {
			level := ""
			for i := range group {
				if res, ok := byRun[i][n]; ok {
					level = string(res.Level)
					break
				}
			}
			fmt.Fprintf(w, "| %s | %s |", mdEscape(n), level)
			for i := range group {
				cell := "–"
				if res, ok := byRun[i][n]; ok {
					cell = string(res.Status)
				}
				fmt.Fprintf(w, " %s |", cell)
			}
			fmt.Fprintln(w)
		}
	}
}

func claimStatus(r result.Report, f result.Feature) result.ClaimStatus {
	for _, c := range r.Claims {
		if c.Feature == f {
			return c.Status
		}
	}
	return result.ClaimNotRun
}

func sdkName(r run) string {
	if r.report.SDK != nil && r.report.SDK.Name != "" {
		return r.report.SDK.Name
	}
	return r.label
}

func sdkVersion(r run) string {
	if r.report.SDK != nil && r.report.SDK.Version != "" {
		return r.report.SDK.Version
	}
	return r.label
}

// groupBySDK splits runs (already sorted by label) into runs of the same SDK.
func groupBySDK(runs []run) [][]run {
	var groups [][]run
	for _, r := range runs {
		if n := len(groups); n > 0 && sdkName(groups[n-1][0]) == sdkName(r) {
			groups[n-1] = append(groups[n-1], r)
			continue
		}
		groups = append(groups, []run{r})
	}
	return groups
}

// indexResults returns the test case names in order of first appearance and,
// per run, its results by name.
func indexResults(runs []run) ([]string, []map[string]result.Result) {
	var names []string
	seen := map[string]bool{}
	byRun := make([]map[string]result.Result, len(runs))
	for i, r := range runs {
		byRun[i] = map[string]result.Result{}
		for _, res := range r.report.Results {
			byRun[i][res.Name] = res
			if !seen[res.Name] {
				seen[res.Name] = true
				names = append(names, res.Name)
			}
		}
	}
	return names, byRun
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
