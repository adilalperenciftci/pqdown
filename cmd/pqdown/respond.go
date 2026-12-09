package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/adilalperenciftci/pqdown/internal/sshprobe"
)

func runRespond(args []string) int {
	if len(args) == 0 || args[0] != "ssh" {
		fmt.Fprintln(os.Stderr, "usage: pqdown respond ssh --listen 127.0.0.1:PORT --case ID")
		return 2
	}
	fs := flag.NewFlagSet("respond ssh", flag.ContinueOnError)
	listen := fs.String("listen", "", "loopback listening address")
	testCase := fs.String("case", "", "responder case")
	if err := fs.Parse(args[1:]); err != nil || len(fs.Args()) != 0 || *listen == "" || *testCase == "" {
		fmt.Fprintln(os.Stderr, "usage: pqdown respond ssh --listen 127.0.0.1:PORT --case ID")
		return 2
	}
	fmt.Fprintln(os.Stderr, "Authorized local lab only. The responder sends one changed server reply per connection.")
	if err := sshprobe.RespondSSH(*listen, *testCase, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}
