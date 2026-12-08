package audit

import (
	"encoding/json"
	"io"
)

func WriteSARIF(w io.Writer, pages []Page) error {
	type message struct {
		Text string `json:"text"`
	}
	type result struct {
		RuleID     string            `json:"ruleId"`
		Level      string            `json:"level"`
		Message    message           `json:"message"`
		Locations  []any             `json:"locations"`
		Properties map[string]string `json:"properties"`
	}
	results := []result{}
	for _, page := range pages {
		for _, finding := range page.Findings {
			level := "note"
			if finding.Level == "warn" {
				level = "warning"
			}
			if finding.Level == "fail" {
				level = "error"
			}
			location := map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": page.Protocol + "://" + page.Target}}}
			results = append(results, result{RuleID: "PQDOWN-AUDIT", Level: level, Message: message{finding.Observation}, Locations: []any{location}, Properties: map[string]string{"policy": page.Policy.Name, "policy_line": finding.PolicyLine, "source_url": finding.SourceURL, "change": finding.Change}})
		}
	}
	version := "0.2.0"
	if len(pages) != 0 {
		version = pages[0].ToolVersion
	}
	doc := map[string]any{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "pqdown", "version": version, "rules": []any{map[string]any{"id": "PQDOWN-AUDIT", "shortDescription": message{"Endpoint cryptography inventory finding"}}}}}, "results": results}}}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(doc)
}
