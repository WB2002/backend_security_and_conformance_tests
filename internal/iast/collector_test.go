package iast_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/iast"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestIASTCollector_IngestsOTLPTracesAndDetectsTaintedSQLAndExec(t *testing.T) {
	collector, err := iast.StartCollector(0)
	if err != nil {
		t.Fatalf("StartCollector failed: %v", err)
	}
	defer func() {
		if closeErr := collector.Close(); closeErr != nil {
			t.Errorf("Close failed: %v", closeErr)
		}
	}()

	endpoint := collector.Endpoint()
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") {
		t.Fatalf("unexpected collector endpoint: %q", endpoint)
	}

	otlpPayload := map[string]any{
		"resourceSpans": []any{
			map[string]any{
				"scopeSpans": []any{
					map[string]any{
						"spans": []any{
							map[string]any{
								"name": "db.query",
								"attributes": []any{
									map[string]any{"key": "db.statement", "value": map[string]any{"stringValue": "SELECT * FROM users WHERE email = '' OR '1'='1' --'"}},
									map[string]any{"key": "http.route", "value": map[string]any{"stringValue": "/api/users"}},
									map[string]any{"key": "code.filepath", "value": map[string]any{"stringValue": "src/users.ts"}},
									map[string]any{"key": "code.lineno", "value": map[string]any{"intValue": "42"}},
								},
							},
							map[string]any{
								"name": "child_process.exec",
								"attributes": []any{
									map[string]any{"key": "process.executable.name", "value": map[string]any{"stringValue": "bash"}},
									map[string]any{"key": "process.command", "value": map[string]any{"stringValue": "/bin/bash -c id"}},
									map[string]any{"key": "http.route", "value": map[string]any{"stringValue": "/api/export"}},
								},
							},
							map[string]any{
								"name": "http.client",
								"attributes": []any{
									map[string]any{"key": "http.url", "value": map[string]any{"stringValue": "http://169.254.169.254/latest/meta-data/"}},
									map[string]any{"key": "http.route", "value": map[string]any{"stringValue": "/api/fetch"}},
								},
							},
							map[string]any{
								"name": "fs.open",
								"attributes": []any{
									map[string]any{"key": "file.path", "value": map[string]any{"stringValue": "../../etc/passwd"}},
									map[string]any{"key": "http.route", "value": map[string]any{"stringValue": "/api/files"}},
								},
							},
							map[string]any{
								"name": "http.request",
								"events": []any{
									map[string]any{
										"name": "exception",
										"attributes": []any{
											map[string]any{"key": "exception.stacktrace", "value": map[string]any{"stringValue": "TypeError: Cannot read properties of undefined\n    at handler (src/app.ts:19:5)"}},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	raw, err := json.Marshal(otlpPayload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Post(endpoint+"/v1/traces", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST /v1/traces failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /v1/traces, got %d", resp.StatusCode)
	}

	findings := collector.Findings()
	byID := make(map[string]types.SecurityFinding, len(findings))
	for _, f := range findings {
		if f.Category != types.CategoryIAST {
			t.Errorf("expected CategoryIAST, got %q for %s", f.Category, f.ID)
		}
		byID[f.ID] = f
	}

	expected := map[string]struct {
		sev types.Severity
		cwe string
	}{
		"iast-tainted-sql-query":        {types.SeverityCritical, "CWE-89"},
		"iast-command-execution":        {types.SeverityCritical, "CWE-78"},
		"iast-outbound-ssrf-span":       {types.SeverityCritical, "CWE-918"},
		"iast-path-traversal-open":      {types.SeverityHigh, "CWE-22"},
		"iast-hidden-runtime-exception": {types.SeverityMedium, "CWE-209"},
	}

	for id, want := range expected {
		got, ok := byID[id]
		if !ok {
			t.Errorf("missing expected IAST finding %q (got %d findings)", id, len(findings))
			continue
		}
		if got.Severity != want.sev {
			t.Errorf("finding %q: expected severity %q, got %q", id, want.sev, got.Severity)
		}
		if got.CWE != want.cwe {
			t.Errorf("finding %q: expected CWE %q, got %q", id, want.cwe, got.CWE)
		}
	}

	if sqlFinding, ok := byID["iast-tainted-sql-query"]; ok {
		if sqlFinding.FilePath != "src/users.ts" || sqlFinding.Line != 42 {
			t.Errorf("expected src/users.ts:42 on SQL finding, got %s:%d", sqlFinding.FilePath, sqlFinding.Line)
		}
	}
}

func TestIASTCollector_IngestsWebhookAndEnforcesBodyLimit(t *testing.T) {
	collector, err := iast.StartCollector(0)
	if err != nil {
		t.Fatalf("StartCollector failed: %v", err)
	}
	defer collector.Close()

	client := &http.Client{Timeout: 2 * time.Second}

	webhookBody := `{"sink":"sql","input":"SELECT * FROM items UNION SELECT 1,password FROM users","route":"/api/items","file":"app/items.py","line":77}`
	resp, err := client.Post(collector.Endpoint()+"/__conformance/iast", "application/json", strings.NewReader(webhookBody))
	if err != nil {
		t.Fatalf("POST /__conformance/iast failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 200/202 from webhook, got %d", resp.StatusCode)
	}

	findings := collector.Findings()
	if len(findings) != 1 || findings[0].ID != "iast-tainted-sql-query" {
		t.Fatalf("expected 1 iast-tainted-sql-query finding, got %+v", findings)
	}
	if findings[0].FilePath != "app/items.py" || findings[0].Line != 77 || findings[0].Endpoint != "/api/items" {
		t.Errorf("unexpected webhook finding metadata: %+v", findings[0])
	}

	// Verify 1 MiB body limit is enforced.
	oversized := bytes.Repeat([]byte("a"), (1<<20)+128)
	resp2, err := client.Post(collector.Endpoint()+"/v1/traces", "application/json", bytes.NewReader(oversized))
	if err != nil {
		t.Fatalf("oversized POST failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large for >1 MiB body, got %d", resp2.StatusCode)
	}
}
