package main

import (
	"bufio"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/audit"
	"github.com/adilalperenciftci/pqdown/internal/report"
)

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { auditUsage(os.Stdout) }
	proto := fs.String("proto", "auto", "auto, tls, or ssh")
	policyName := fs.String("policy", "baseline", "policy profile name")
	caFile := fs.String("ca-file", "", "additional PEM trust root file (tls)")
	serverName := fs.String("server-name", "", "certificate name and SNI override (tls)")
	insecure := fs.Bool("insecure", false, "skip certificate chain verification (tls)")
	hostKey := fs.String("host-key", "", "trusted host key fingerprint, SHA256:... (ssh)")
	targetsFile := fs.String("targets", "", "file with one authorized target per line")
	jsonOut := fs.Bool("json", false, "write stable JSON")
	sarifOut := fs.Bool("sarif", false, "write SARIF 2.1.0")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection deadline")
	interval := fs.Duration("interval", 200*time.Millisecond, "minimum connection spacing")
	var targetArg string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		targetArg, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(fs.Args()) != 0 || (targetArg == "") == (*targetsFile == "") {
		auditUsage(os.Stderr)
		return 2
	}
	if *proto != "auto" && *proto != "tls" && *proto != "ssh" {
		fmt.Fprintln(os.Stderr, "--proto must be auto, tls or ssh")
		return 2
	}
	if *timeout <= 0 || *interval < 0 || (*jsonOut && *sarifOut) || (*insecure && *caFile != "") {
		fmt.Fprintln(os.Stderr, "invalid audit flag combination")
		return 2
	}
	if *hostKey != "" && !strings.HasPrefix(*hostKey, "SHA256:") {
		fmt.Fprintln(os.Stderr, "--host-key expects a SHA256: fingerprint")
		return 2
	}
	policy, err := audit.LoadPolicy(*policyName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var roots *x509.CertPool
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		roots, err = x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "no PEM certificates in trust file")
			return 2
		}
	}
	targets := []string{targetArg}
	if *targetsFile != "" {
		data, err := os.ReadFile(*targetsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		targets = nil
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			targets = append(targets, line)
		}
		if len(targets) == 0 || len(targets) > 256 {
			fmt.Fprintln(os.Stderr, "targets file must contain 1 to 256 endpoints")
			return 2
		}
	}
	pages := make([]audit.Page, 0, len(targets))
	exitCode := 0
	for i, raw := range targets {
		if i != 0 && *interval > 0 {
			time.Sleep(*interval)
		}
		address, err := auditAddress(raw, *proto)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		kind := *proto
		if kind == "auto" {
			kind, err = auditDetect(address, *timeout)
		}
		var inv audit.Inventory
		if err == nil {
			if *interval > 0 {
				time.Sleep(*interval)
			}
			switch kind {
			case "ssh":
				inv, err = audit.ProbeSSH(address, *timeout, *interval, *hostKey)
			case "tls":
				inv, err = audit.ProbeTLS(address, *serverName, roots, *timeout, *interval, *insecure)
			}
		}
		page := audit.NewPage(report.ToolVersion, address, kind, time.Now(), policy, inv, err)
		pages = append(pages, page)
		if code := audit.ExitCode(page); code > exitCode {
			exitCode = code
		}
		if audit.LooksLikeRateLimit(err) {
			break
		}
	}
	if *sarifOut {
		err = audit.WriteSARIF(os.Stdout, pages)
	} else if *jsonOut {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if *targetsFile == "" {
			err = encoder.Encode(pages[0])
		} else {
			err = encoder.Encode(pages)
		}
	} else {
		for i, page := range pages {
			if i != 0 {
				fmt.Println()
			}
			if e := audit.WriteHuman(os.Stdout, page); e != nil {
				err = e
				break
			}
		}
	}
	if err != nil && !errors.Is(err, os.ErrClosed) {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return exitCode
}

func auditAddress(raw, proto string) (string, error) {
	address := raw
	if _, _, err := net.SplitHostPort(address); err != nil {
		port := "443"
		if proto == "ssh" {
			port = "22"
		}
		address = net.JoinHostPort(raw, port)
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return "", fmt.Errorf("invalid target %q", raw)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid target port %q", portText)
	}
	return address, nil
}

func auditDetect(address string, timeout time.Duration) (string, error) {
	_, port, _ := net.SplitHostPort(address)
	if port == "22" {
		return "ssh", nil
	}
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline := timeout
	if deadline > 350*time.Millisecond {
		deadline = 350 * time.Millisecond
	}
	conn.SetReadDeadline(time.Now().Add(deadline))
	reader := bufio.NewReaderSize(conn, 256)
	for i := 0; i < 50; i++ {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 && strings.HasPrefix(string(line), "SSH-") && err == nil {
			return "ssh", nil
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			if i == 0 && len(line) == 0 {
				return "tls", nil
			}
			return "", fmt.Errorf("incomplete SSH identification from %s", address)
		}
		if err == bufio.ErrInvalidUnreadByte || err == bufio.ErrInvalidUnreadRune {
			return "", err
		}
		if err == bufio.ErrBufferFull {
			return "", fmt.Errorf("oversized identification line from %s", address)
		}
		if err == io.EOF {
			return "", fmt.Errorf("connection closed before protocol detection")
		}
		if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("too many SSH pre-identification lines from %s", address)
}

func auditUsage(w io.Writer) {
	fmt.Fprintln(w, `usage: pqdown audit host[:port] [flags]
       pqdown audit --targets FILE [flags]

flags:
  --proto auto|tls|ssh  detect or select protocol (default auto)
  --policy NAME        baseline, nsa-2026-12, cnsa-2.0
  --ca-file FILE       additional PEM trust root (tls)
  --server-name NAME   certificate name and SNI override (tls)
  --insecure           skip certificate chain verification (tls)
  --host-key FP        trusted host key fingerprint, SHA256:... (ssh)
  --targets FILE       one authorized target per line, up to 256
  --json               write JSON
  --sarif              write SARIF 2.1.0
  --timeout DURATION   per-connection deadline (default 5s)
  --interval DURATION  minimum connection spacing (default 200ms)`)
}
