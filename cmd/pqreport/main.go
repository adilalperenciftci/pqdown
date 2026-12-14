package main

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/adilalperenciftci/pqdown/internal/audit"
)

//go:embed report.html
var layout string

type key struct {
	Policy, Date, Protocol, Target string
}

func identify(p audit.Page) key {
	return key{p.Policy.Name, p.Policy.Date, p.Protocol, p.Target}
}

type row struct {
	audit.Page
	Previous string `json:"previous_grade,omitempty"`
	Change   string `json:"change,omitempty"`
}

type summary struct {
	Policy string         `json:"policy"`
	Date   string         `json:"date"`
	Counts map[string]int `json:"counts"`
}

type report struct {
	Policies []summary    `json:"policies"`
	Rows     []row        `json:"rows"`
	Removed  []audit.Page `json:"removed,omitempty"`
}

func readPages(paths []string) ([]audit.Page, error) {
	var pages []audit.Page
	seen := make(map[key]bool)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		data = bytes.TrimSpace(data)
		if len(data) > 0 && data[0] == '{' {
			data = append(append([]byte{'['}, data...), ']')
		}
		var batch []audit.Page
		if err := json.Unmarshal(data, &batch); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(batch) == 0 {
			return nil, fmt.Errorf("%s: no audit pages", path)
		}
		for i, p := range batch {
			k := identify(p)
			if p.SchemaVersion != "1" || strings.TrimSpace(k.Target) == "" ||
				k.Policy == "" || k.Date == "" || p.Time.IsZero() ||
				(k.Protocol != "tls" && k.Protocol != "ssh" && !(k.Protocol == "" && p.Grade == "inconclusive")) ||
				!slices.Contains([]string{"pass", "mixed", "fail", "inconclusive"}, p.Grade) {
				return nil, fmt.Errorf("%s: invalid audit page %d", path, i+1)
			}
			if seen[k] {
				return nil, fmt.Errorf("%s: duplicate audit for %s %s under %s (%s)", path, k.Protocol, k.Target, k.Policy, k.Date)
			}
			seen[k] = true
			pages = append(pages, p)
		}
	}
	slices.SortFunc(pages, func(a, b audit.Page) int {
		return cmp.Or(cmp.Compare(a.Policy.Name, b.Policy.Name), cmp.Compare(a.Policy.Date, b.Policy.Date), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Target, b.Target))
	})
	return pages, nil
}

func change(before, after string) string {
	switch {
	case before == "":
		return "added"
	case before == "inconclusive" || after == "inconclusive":
		return "unresolved"
	case before == after:
		return "unchanged"
	case after == "pass" || before == "fail":
		return "improved"
	default:
		return "regressed"
	}
}

func compare(current, baseline []audit.Page) report {
	old := make(map[key]string)
	for _, p := range baseline {
		old[identify(p)] = p.Grade
	}
	var r report
	var s *summary
	for _, p := range current {
		k := identify(p)
		if s == nil || s.Policy != k.Policy || s.Date != k.Date {
			r.Policies = append(r.Policies, summary{k.Policy, k.Date, map[string]int{"pass": 0, "mixed": 0, "fail": 0, "inconclusive": 0}})
			s = &r.Policies[len(r.Policies)-1]
		}
		s.Counts[p.Grade]++
		item := row{Page: p}
		if len(baseline) != 0 {
			item.Previous = old[k]
			item.Change = change(item.Previous, p.Grade)
			delete(old, k)
		}
		r.Rows = append(r.Rows, item)
	}
	for _, p := range baseline {
		if _, ok := old[identify(p)]; ok {
			r.Removed = append(r.Removed, p)
		}
	}
	return r
}

func render(w io.Writer, format string, pages, baseline []audit.Page) error {
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(compare(pages, baseline))
	case "html":
		t, err := template.New("report").Parse(layout)
		if err != nil {
			return err
		}
		return t.Execute(w, compare(pages, baseline))
	case "sarif":
		if len(baseline) != 0 {
			return errors.New("use html or json for comparisons")
		}
		return audit.WriteSARIF(w, pages)
	default:
		return fmt.Errorf("unknown report format %q", format)
	}
}

func run(args []string, w, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqreport", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "html", "html, json or sarif")
	base := fs.String("baseline", "", "previous audit JSON file")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pqreport [options] audit.json [more.json ...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	var baseline []audit.Page
	pages, err := readPages(fs.Args())
	if err == nil && *base != "" {
		baseline, err = readPages([]string{*base})
	}
	if err == nil {
		err = render(w, *format, pages, baseline)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	code := 0
	for _, p := range pages {
		code = max(code, audit.ExitCode(p))
	}
	return code
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
