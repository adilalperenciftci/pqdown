package audit

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
)

//go:embed policies/*.json
var policyFiles embed.FS

type Policy struct {
	Name                   string   `json:"name"`
	Date                   string   `json:"date"`
	SourceURL              string   `json:"source_url"`
	Quotes                 []string `json:"quotes"`
	WarnWithoutPQ          bool     `json:"warn_without_pq"`
	WarnClassicalPreferred bool     `json:"warn_classical_preferred"`
	InventoryAlgorithms    []string `json:"inventory_algorithms"`
	RequireKEX             []string `json:"require_kex"`
	RequireAuth            []string `json:"require_auth"`
	MinTLSVersion          string   `json:"min_tls_version"`
}

func LoadPolicy(name string) (Policy, error) {
	data, err := policyFiles.ReadFile("policies/" + name + ".json")
	if err != nil {
		return Policy{}, fmt.Errorf("unknown policy %q", name)
	}
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return Policy{}, err
	}
	if p.Name != name || p.Date == "" || p.SourceURL == "" || len(p.Quotes) == 0 {
		return Policy{}, fmt.Errorf("invalid policy %q", name)
	}
	return p, nil
}

func PolicyNames() ([]string, error) {
	names, err := fs.Glob(policyFiles, "policies/*.json")
	if err != nil {
		return nil, err
	}
	for i, name := range names {
		names[i] = name[len("policies/") : len(name)-len(".json")]
	}
	return names, nil
}
