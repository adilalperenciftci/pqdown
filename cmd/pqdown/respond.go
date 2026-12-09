package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/adilalperenciftci/pqdown/internal/handshake"
	"github.com/adilalperenciftci/pqdown/internal/sshprobe"
)

func runRespond(args []string) int {
	if len(args) == 0 || (args[0] != "ssh" && args[0] != "tls") {
		fmt.Fprintln(os.Stderr, "usage: pqdown respond tls|ssh --listen 127.0.0.1:PORT --case ID [--ca-out FILE] [--leaf-out FILE]")
		return 2
	}
	protocol := args[0]
	fs := flag.NewFlagSet("respond "+protocol, flag.ContinueOnError)
	listen := fs.String("listen", "", "loopback listening address")
	testCase := fs.String("case", "", "responder case")
	caOut := fs.String("ca-out", "", "write temporary TLS test root certificate")
	leafOut := fs.String("leaf-out", "", "write temporary TLS test leaf certificate")
	if err := fs.Parse(args[1:]); err != nil || len(fs.Args()) != 0 || *listen == "" || *testCase == "" {
		fmt.Fprintln(os.Stderr, "usage: pqdown respond tls|ssh --listen 127.0.0.1:PORT --case ID [--ca-out FILE] [--leaf-out FILE]")
		return 2
	}
	fmt.Fprintln(os.Stderr, "Authorized local lab only. The responder sends one changed server reply per connection.")
	if protocol == "tls" {
		if err := handshake.RespondTLS(*listen, *testCase, *caOut, *leafOut, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		return 0
	}
	if *caOut != "" || *leafOut != "" {
		fmt.Fprintln(os.Stderr, "--ca-out and --leaf-out apply only to TLS")
		return 2
	}
	if err := sshprobe.RespondSSH(*listen, *testCase, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}
