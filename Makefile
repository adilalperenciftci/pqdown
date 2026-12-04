GO ?= go

.PHONY: build test vet fuzz

build:
	CGO_ENABLED=0 $(GO) build -o pqdown ./cmd/pqdown

test:
	$(GO) test ./... -race

vet:
	$(GO) vet ./...

fuzz:
	$(GO) test ./internal/wire -fuzz Fuzz -fuzztime 1m
