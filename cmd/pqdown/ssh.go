package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/report"
	"github.com/adilalperenciftci/pqdown/internal/sshprobe"
)

func runSSH(args []string) int {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { usage(os.Stdout) }
	jsonOut := fs.Bool("json", false, "write JSON")
	verbose := fs.Bool("verbose", false, "show attempts in the human report")
	requirePQ := fs.Bool("require-pq", false, "fail on a completed classical key exchange")
	tests := fs.String("tests", "", "comma-separated stable test IDs")
	explain := fs.String("explain", "", "explain one stable test ID")
	hostKey := fs.String("host-key", "", "expected host key fingerprint, SHA256:...")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection deadline")
	interval := fs.Duration("interval", 200*time.Millisecond, "minimum spacing between connections")
	var targetArg string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		targetArg = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *explain != "" {
		if text, ok := sshprobe.Explain(*explain); ok {
			fmt.Println(text)
			return 0
		}
		fmt.Fprintf(os.Stderr, "unknown test ID %q\n", *explain)
		return 2
	}
	if targetArg == "" || len(fs.Args()) != 0 {
		usage(os.Stderr)
		return 2
	}
	if _, _, err := net.SplitHostPort(targetArg); err != nil {
		targetArg = net.JoinHostPort(targetArg, "22")
	}
	host, portText, err := net.SplitHostPort(targetArg)
	port, portErr := strconv.Atoi(portText)
	if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 {
		fmt.Fprintf(os.Stderr, "invalid target %q\n", targetArg)
		return 2
	}
	if *timeout <= 0 || *interval < 0 {
		fmt.Fprintln(os.Stderr, "timeout must be positive and interval cannot be negative")
		return 2
	}
	if *hostKey != "" && !strings.HasPrefix(*hostKey, "SHA256:") {
		fmt.Fprintln(os.Stderr, "--host-key expects a SHA256: fingerprint")
		return 2
	}
	var selected []string
	if *tests != "" {
		selected = strings.Split(*tests, ",")
		for _, id := range selected {
			if _, ok := sshprobe.Explain(id); !ok {
				fmt.Fprintf(os.Stderr, "unknown test ID %q\n", id)
				return 2
			}
		}
	}
	results := sshprobe.Run(sshprobe.Config{Address: targetArg, Timeout: *timeout, Interval: *interval, RequirePQ: *requirePQ, Fingerprint: *hostKey}, selected)
	r := report.New(targetArg, results, time.Now())
	r.SpecVersions = map[string]string{"ssh_transport": "RFC 4253", "curve25519": "RFC 8731", "mlkem_hybrid": "draft-ietf-sshm-mlkem-hybrid-kex", "mlkem": "FIPS 203", "strict_kex": "OpenSSH PROTOCOL 1.9"}
	if *hostKey == "" {
		r.CertificateNote = "host key not pinned"
	}
	if *jsonOut {
		err = report.WriteJSON(os.Stdout, r)
	} else {
		err = report.WriteHuman(os.Stdout, r, *verbose)
	}
	if err != nil && !errors.Is(err, os.ErrClosed) {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return report.ExitCode(results)
}
