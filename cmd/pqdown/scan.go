package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/audit"
	"github.com/adilalperenciftci/pqdown/internal/report"
)

//go:embed scan.html
var scanHTML string

type scanTarget struct {
	name, serverName string
	addresses        []string
}

type scanSummary struct {
	Policy       string `json:"policy"`
	Pass         int    `json:"pass"`
	Mixed        int    `json:"mixed"`
	Fail         int    `json:"fail"`
	Inconclusive int    `json:"inconclusive"`
}

type scanChange struct {
	Target   string `json:"target"`
	Protocol string `json:"protocol"`
	Policy   string `json:"policy"`
	Before   string `json:"before,omitempty"`
	After    string `json:"after,omitempty"`
	Status   string `json:"status"`
}

type scanReport struct {
	SchemaVersion string        `json:"schema_version"`
	Time          time.Time     `json:"time"`
	Summary       []scanSummary `json:"summary"`
	Pages         []audit.Page  `json:"pages"`
	Changes       []scanChange  `json:"changes,omitempty"`
}

type scanOptions struct {
	policies   []audit.Policy
	roots      *x509.CertPool
	hostKey    string
	insecure   bool
	timeout    time.Duration
	interval   time.Duration
	concurrent int
	rate       int
}

func scanAddresses(path, cidrs, serverName string) ([]scanTarget, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	prefixes := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	if cidrs != "" {
		for _, raw := range strings.Split(cidrs, ",") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return nil, fmt.Errorf("invalid allowed CIDR %q: %w", raw, err)
			}
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	var targets []scanTarget
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		host, port, err := net.SplitHostPort(raw)
		if err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("target %q must be host:port", raw)
		}
		if _, err := auditAddress(raw, "auto"); err != nil {
			return nil, err
		}
		if seen[raw] {
			return nil, fmt.Errorf("duplicate target %q", raw)
		}
		seen[raw] = true
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		cancel()
		if err != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("resolve %q: %v", host, err)
		}
		for _, address := range addresses {
			ip, ok := netip.AddrFromSlice(address.IP)
			if !ok {
				return nil, fmt.Errorf("invalid address for %q", host)
			}
			allowed := false
			for _, prefix := range prefixes {
				if prefix.Contains(ip.Unmap()) {
					allowed = true
					break
				}
			}
			if !allowed {
				return nil, fmt.Errorf("%q resolves outside the allowed CIDRs: %s", host, ip)
			}
		}
		name := host
		if serverName != "" {
			name = serverName
		}
		candidateAddresses := make([]string, len(addresses))
		for i, address := range addresses {
			candidateAddresses[i] = net.JoinHostPort(address.IP.String(), port)
		}
		targets = append(targets, scanTarget{name: raw, serverName: name, addresses: candidateAddresses})
		if len(targets) > 10000 {
			return nil, errors.New("targets file exceeds 10000 endpoints")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, errors.New("targets file is empty")
	}
	return targets, nil
}

func scanOne(target scanTarget, options scanOptions) []audit.Page {
	var kind, address string
	var err error
	for _, candidate := range target.addresses {
		kind, err = auditDetect(candidate, options.timeout)
		if err == nil {
			address = candidate
			break
		}
	}
	var inv audit.Inventory
	if err == nil {
		switch kind {
		case "ssh":
			inv, err = audit.ProbeSSH(address, options.timeout, options.interval, options.hostKey)
		case "tls":
			inv, err = audit.ProbeTLS(address, target.serverName, options.roots, options.timeout, options.interval, options.insecure)
		}
	}
	pages := make([]audit.Page, len(options.policies))
	for i, policy := range options.policies {
		pages[i] = audit.NewPage(report.ToolVersion, target.name, kind, time.Now(), policy, inv, err)
	}
	return pages
}

func scanTargets(targets []scanTarget, options scanOptions) []audit.Page {
	results := make([][]audit.Page, len(targets))
	jobs := make(chan int)
	ticker := time.NewTicker(time.Second / time.Duration(options.rate))
	defer ticker.Stop()
	var workers sync.WaitGroup
	for range options.concurrent {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for index := range jobs {
				<-ticker.C
				results[index] = scanOne(targets[index], options)
			}
		}()
	}
	for index := range targets {
		jobs <- index
	}
	close(jobs)
	workers.Wait()
	pages := make([]audit.Page, 0, len(targets)*len(options.policies))
	for _, batch := range results {
		pages = append(pages, batch...)
	}
	return pages
}

func scanReadBaseline(path string) ([]audit.Page, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var prior scanReport
	if len(bytes.TrimSpace(data)) > 0 && bytes.TrimSpace(data)[0] == '[' {
		err = json.Unmarshal(data, &prior.Pages)
	} else {
		err = json.Unmarshal(data, &prior)
	}
	if err != nil || len(prior.Pages) == 0 {
		return nil, fmt.Errorf("invalid baseline %q", path)
	}
	return prior.Pages, nil
}

func scanCompare(pages, baseline []audit.Page) scanReport {
	result := scanReport{SchemaVersion: "scan-1", Time: time.Now().UTC(), Pages: pages}
	summaries := make(map[string]*scanSummary)
	old := make(map[string]audit.Page)
	key := func(p audit.Page) string {
		return p.Target + "\x00" + p.Protocol + "\x00" + p.Policy.Name + "\x00" + p.Policy.Date
	}
	for _, p := range baseline {
		old[key(p)] = p
	}
	for _, p := range pages {
		s := summaries[p.Policy.Name]
		if s == nil {
			s = &scanSummary{Policy: p.Policy.Name}
			summaries[p.Policy.Name] = s
		}
		switch p.Grade {
		case "pass":
			s.Pass++
		case "mixed":
			s.Mixed++
		case "fail":
			s.Fail++
		default:
			s.Inconclusive++
		}
		if len(baseline) > 0 {
			previous, found := old[key(p)]
			status := "added"
			if found {
				status = scanGradeChange(previous.Grade, p.Grade)
				delete(old, key(p))
			}
			result.Changes = append(result.Changes, scanChange{p.Target, p.Protocol, p.Policy.Name, previous.Grade, p.Grade, status})
		}
	}
	for _, s := range summaries {
		result.Summary = append(result.Summary, *s)
	}
	sort.Slice(result.Summary, func(i, j int) bool { return result.Summary[i].Policy < result.Summary[j].Policy })
	for _, p := range old {
		result.Changes = append(result.Changes, scanChange{p.Target, p.Protocol, p.Policy.Name, p.Grade, "", "removed"})
	}
	sort.Slice(result.Changes, func(i, j int) bool {
		a, b := result.Changes[i], result.Changes[j]
		return a.Target+"\x00"+a.Policy < b.Target+"\x00"+b.Policy
	})
	return result
}

func scanGradeChange(before, after string) string {
	switch {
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

func scanWrite(w io.Writer, format string, result scanReport) error {
	switch format {
	case "json":
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	case "sarif":
		return audit.WriteSARIF(w, result.Pages)
	case "html":
		layout, err := template.New("scan").Parse(scanHTML)
		if err != nil {
			return err
		}
		return layout.Execute(w, result)
	default:
		return fmt.Errorf("unknown format %q", format)
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pqdown scan --targets FILE [--format json|sarif|html] [--baseline FILE] [--allow-cidr CIDR[,CIDR...]]")
	}
	file := fs.String("targets", "", "one host:port per line")
	format := fs.String("format", "html", "json, sarif or html")
	baseline := fs.String("baseline", "", "previous scan JSON")
	allow := fs.String("allow-cidr", "", "additional authorized network ranges")
	policies := fs.String("policies", "baseline,nsa-2026-12,cnsa-2.0", "comma-separated policy names")
	concurrency := fs.Int("concurrency", 8, "simultaneous targets (1 to 32)")
	rate := fs.Int("rate", 10, "target starts per second (1 to 100)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection deadline")
	interval := fs.Duration("interval", 200*time.Millisecond, "per-target connection spacing")
	insecure := fs.Bool("insecure", false, "skip TLS certificate chain verification")
	caFile := fs.String("ca-file", "", "additional PEM trust root")
	serverName := fs.String("server-name", "", "TLS name override")
	hostKey := fs.String("host-key", "", "SSH host key fingerprint")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *file == "" || fs.NArg() != 0 || *concurrency < 1 || *concurrency > 32 || *rate < 1 || *rate > 100 || *timeout <= 0 || *interval < 0 || (*insecure && *caFile != "") || (*baseline != "" && *format == "sarif") {
		fs.Usage()
		return 2
	}
	if *format != "json" && *format != "sarif" && *format != "html" {
		fs.Usage()
		return 2
	}
	var options scanOptions
	options.concurrent, options.rate, options.timeout, options.interval = *concurrency, *rate, *timeout, *interval
	options.insecure, options.hostKey = *insecure, *hostKey
	for _, name := range strings.Split(*policies, ",") {
		policy, err := audit.LoadPolicy(strings.TrimSpace(name))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		options.policies = append(options.policies, policy)
	}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		options.roots, err = x509.SystemCertPool()
		if err != nil {
			options.roots = x509.NewCertPool()
		}
		if !options.roots.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "no PEM certificates in trust file")
			return 2
		}
	}
	targets, err := scanAddresses(*file, *allow, *serverName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var prior []audit.Page
	if *baseline != "" {
		prior, err = scanReadBaseline(*baseline)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	fmt.Fprintln(os.Stderr, "Scan only systems you own or have permission to assess.")
	pages := scanTargets(targets, options)
	result := scanCompare(pages, prior)
	if err := scanWrite(os.Stdout, *format, result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	code := 0
	for _, p := range pages {
		code = max(code, audit.ExitCode(p))
	}
	return code
}
