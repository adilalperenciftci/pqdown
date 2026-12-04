# Contributing

Open an issue for a proposed new test ID or protocol change before changing its public meaning. Keep each test's rule, specification reference, wire evidence, and `--explain` text aligned. Add a unit or fixture regression that fails before a behavior change and passes afterward. Run `go build ./...`, `go test ./... -race`, and `go vet ./...` before a pull request.

Do not include private keys, tickets, tokens, or reports about third-party systems in the repository. Fixture certificates should be generated locally. Changes to a test verdict need a concrete positive and negative control.
