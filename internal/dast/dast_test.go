package dast_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/dast"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestDASTParsers(t *testing.T) {
	zapJSON := []byte(`{
  "site": [
    {
      "@name": "http://127.0.0.1:3000",
      "alerts": [
        {
          "pluginid": "10038",
          "alert": "Content Security Policy (CSP) Header Not Set",
          "riskcode": "2",
          "desc": "CSP header missing",
          "cweid": "693",
          "instances": [{ "uri": "http://127.0.0.1:3000/api/v1/users", "method": "GET" }]
        }
      ]
    }
  ]
}`)
	zFindings, err := dast.ParseZAPJSONOutput(zapJSON)
	if err != nil || len(zFindings) != 1 || zFindings[0].Severity != types.SeverityMedium || zFindings[0].CWE != "CWE-693" {
		t.Fatalf("zap parse failed: err=%v findings=%+v", err, zFindings)
	}

	nucleiJSONL := []byte(`{"template-id":"cors-misconfig","info":{"name":"Arbitrary Origin CORS Reflection","severity":"high","description":"Reflects Origin"},"matched-at":"http://127.0.0.1:3000/api/v1/auth/login"}` + "\n")
	nFindings, err := dast.ParseNucleiJSONLOutput(nucleiJSONL)
	if err != nil || len(nFindings) != 1 || nFindings[0].Severity != types.SeverityHigh {
		t.Fatalf("nuclei parse failed: err=%v findings=%+v", err, nFindings)
	}

	schemaOut := `
=== FAILURES ===
_ POST /api/v1/projects _
- Server error: 500 Internal Server Error
`
	sFindings := dast.ParseSchemathesisOutput(schemaOut, 1)
	if len(sFindings) != 1 || sFindings[0].Endpoint != "POST /api/v1/projects" {
		t.Fatalf("schemathesis parse failed: %+v", sFindings)
	}

	// Verify RunDASTSuite propagates tool errors and rewrites URL in ModeAuto/ModeDocker
	_, err = dast.RunDASTSuite(context.Background(), "http://127.0.0.1:3000", "/openapi.json", runner.ModeDocker, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		joined := strings.Join(cmd.Args, " ")
		if strings.Contains(joined, "127.0.0.1") {
			t.Fatalf("expected 127.0.0.1 rewritten to host.docker.internal in docker mode: %v", cmd.Args)
		}
		return runner.ToolExecutionResult{ExitCode: 3, Stderr: "scanner crashed"}, nil
	})
	if err == nil {
		t.Fatalf("expected RunDASTSuite to propagate scanner execution error")
	}
}

func TestAuthenticatedAndFailClosedDAST(t *testing.T) {
	// 1. Missing OpenAPI with RequireOpenAPI: true MUST produce a high-severity dast-openapi-missing finding
	srvNoSpec := httptest.NewServer(http.NotFoundHandler())
	defer srvNoSpec.Close()

	findings, err := dast.RunDASTSuiteWithOptions(context.Background(), dast.DASTOptions{
		BaseURL:        srvNoSpec.URL,
		RequireOpenAPI: true,
		Mode:           runner.ModeLocal,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil || len(findings) != 1 || findings[0].ID != "dast-openapi-missing" || findings[0].Severity != types.SeverityHigh {
		t.Fatalf("expected fail-closed dast-openapi-missing finding, got %+v (err=%v)", findings, err)
	}

	// 2. Auto-discovery of /openapi.json + Bearer token header propagation to Nuclei and Schemathesis
	srvWithSpec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/openapi.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"API","version":"1.0"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvWithSpec.Close()

	var cmds []runner.ResolvedCommand
	_, err = dast.RunDASTSuiteWithOptions(context.Background(), dast.DASTOptions{
		BaseURL:        srvWithSpec.URL,
		BearerToken:    "jwt-secret-123",
		RequireOpenAPI: true,
		Mode:           runner.ModeLocal,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		cmds = append(cmds, cmd)
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil || len(cmds) != 3 {
		t.Fatalf("expected all 3 DAST tools (nuclei, zap, schemathesis) to run via auto-discovered /api/openapi.json, got %d (err=%v)", len(cmds), err)
	}
	if !strings.Contains(strings.Join(cmds[0].Args, " "), "Authorization: Bearer jwt-secret-123") ||
		!strings.Contains(strings.Join(cmds[2].Args, " "), "Authorization: Bearer jwt-secret-123") {
		t.Fatalf("expected Bearer token injected into nuclei and schemathesis args: %v / %v", cmds[0].Args, cmds[2].Args)
	}

	// 3. Verify ZAP Docker invocation receives ZAP_AUTH_HEADER env vars and uses isolated 0700/0777 workdir
	var dockerCmds []runner.ResolvedCommand
	_, err = dast.RunDASTSuiteWithOptions(context.Background(), dast.DASTOptions{
		BaseURL:        srvWithSpec.URL,
		BearerToken:    "jwt-secret-123",
		RequireOpenAPI: true,
		Mode:           runner.ModeDocker,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		dockerCmds = append(dockerCmds, cmd)
		// Check ZAP workdir permissions while it exists during execution
		if len(dockerCmds) == 2 {
			foundMount := false
			for i, a := range cmd.Args {
				if a == "-v" && i+1 < len(cmd.Args) && strings.HasSuffix(cmd.Args[i+1], ":/zap/wrk:rw") {
					foundMount = true
					hostDir := strings.TrimSuffix(cmd.Args[i+1], ":/zap/wrk:rw")
					dirInfo, statErr := os.Stat(hostDir)
					if statErr != nil {
						t.Fatalf("failed to stat ZAP outDir %s: %v", hostDir, statErr)
					}
					if dirInfo.Mode().Perm()&0o007 != 0o007 {
						t.Fatalf("expected ZAP outDir %s to be 0777, got %o", hostDir, dirInfo.Mode().Perm())
					}
					parentInfo, statErr := os.Stat(filepath.Dir(hostDir))
					if statErr != nil {
						t.Fatalf("failed to stat ZAP parentDir: %v", statErr)
					}
					if parentInfo.Mode().Perm() != 0o700 {
						t.Fatalf("expected ZAP parentDir to be 0700, got %o", parentInfo.Mode().Perm())
					}
				}
			}
			if !foundMount {
				t.Fatalf("expected :/zap/wrk:rw mount in ZAP docker args: %v", cmd.Args)
			}
		}
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil || len(dockerCmds) != 3 {
		t.Fatalf("expected 3 docker DAST commands, got %d (err=%v)", len(dockerCmds), err)
	}
	zapArgs := strings.Join(dockerCmds[1].Args, " ")
	if !strings.Contains(zapArgs, "-e ZAP_AUTH_HEADER=Authorization") ||
		!strings.Contains(zapArgs, "-e ZAP_AUTH_HEADER_VALUE=Bearer jwt-secret-123") {
		t.Fatalf("expected ZAP_AUTH_HEADER env vars in docker ZAP command, got: %v", dockerCmds[1].Args)
	}
}

func TestDiscoverOpenAPIURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/swagger/doc.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"swagger":"2.0","info":{"title":"Legacy"}}`))
			return
		}
		if r.URL.Path == "/openapi.json" {
			// 200 OK but not an OpenAPI/Swagger document
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>not found</html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	got := dast.DiscoverOpenAPIURL(srv.URL)
	if got != "/swagger/doc.json" {
		t.Fatalf("expected /swagger/doc.json, got %q", got)
	}

	srvEmpty := httptest.NewServer(http.NotFoundHandler())
	defer srvEmpty.Close()
	if got := dast.DiscoverOpenAPIURL(srvEmpty.URL); got != "" {
		t.Fatalf("expected empty string when no spec exists, got %q", got)
	}
}

func TestRunDASTSuiteWithOptions_PropagatesCookiesCSRFAndScopedTags(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"API","version":"1.0"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var cmds []runner.ResolvedCommand
	_, err := dast.RunDASTSuiteWithOptions(context.Background(), dast.DASTOptions{
		BaseURL:      srv.URL,
		OpenAPIURL:   "/openapi.json",
		BearerToken:  "jwt-abc",
		CookieHeader: "session_id=sid-1; csrf_token=csrf-1",
		ExtraHeaders: map[string]string{
			"X-CSRF-Token": "csrf-1",
		},
		Mode: runner.ModeLocal,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		cmds = append(cmds, cmd)
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil {
		t.Fatalf("RunDASTSuiteWithOptions failed: %v", err)
	}
	if len(cmds) != 3 {
		t.Fatalf("expected 3 commands (nuclei, zap, schemathesis), got %d", len(cmds))
	}

	nucleiJoined := strings.Join(cmds[0].Args, " ")
	for _, want := range []string{
		"-tags cve,misconfig,exposure,token,api,jwt",
		"Authorization: Bearer jwt-abc",
		"Cookie: session_id=sid-1; csrf_token=csrf-1",
		"X-CSRF-Token: csrf-1",
	} {
		if !strings.Contains(nucleiJoined, want) {
			t.Fatalf("expected nuclei args to contain %q, got: %v", want, cmds[0].Args)
		}
	}

	zapJoined := strings.Join(cmds[1].Args, " ")
	for _, want := range []string{
		"-config 'replacer.full_list(0).matchstr=Cookie'",
		"-config 'replacer.full_list(0).replacement=session_id=sid-1; csrf_token=csrf-1'",
		"-config 'replacer.full_list(1).matchstr=X-CSRF-Token'",
		"-config 'replacer.full_list(1).replacement=csrf-1'",
	} {
		if !strings.Contains(zapJoined, want) {
			t.Fatalf("expected zap args to contain properly shell-quoted %q, got: %v", want, cmds[1].Args)
		}
	}

	schemaJoined := strings.Join(cmds[2].Args, " ")
	for _, want := range []string{
		"--stateful=links",
		"Authorization: Bearer jwt-abc",
		"Cookie: session_id=sid-1; csrf_token=csrf-1",
		"X-CSRF-Token: csrf-1",
	} {
		if !strings.Contains(schemaJoined, want) {
			t.Fatalf("expected schemathesis args to contain %q, got: %v", want, cmds[2].Args)
		}
	}
}

func TestSchemathesisStatefulAndJUnitCoverage(t *testing.T) {
	// 1. Parse multi-testcase JUnit XML (<testsuite> root and <testsuites> root)
	rawSuiteXML := []byte(`<testsuite name="schemathesis" tests="2" failures="1">
  <testcase name="GET /api/v1/users/{id}" time="0.12"/>
  <testcase name="POST /api/v1/orders" time="0.25">
    <failure message="500 Internal Server Error">Server returned 500 on POST /api/v1/orders</failure>
  </testcase>
</testsuite>`)

	findings, testedOps, err := dast.ParseSchemathesisJUnitXML(rawSuiteXML)
	if err != nil {
		t.Fatalf("ParseSchemathesisJUnitXML failed: %v", err)
	}
	wantOps := []string{"GET /api/v1/users/{}", "POST /api/v1/orders"}
	if !reflect.DeepEqual(testedOps, wantOps) {
		t.Fatalf("expected testedOps %v, got %v", wantOps, testedOps)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %+v", findings)
	}
	if findings[0].Tool != "schemathesis" || findings[0].Severity != types.SeverityHigh ||
		findings[0].Endpoint != "POST /api/v1/orders" || findings[0].CWE != "CWE-755" {
		t.Fatalf("unexpected schemathesis JUnit finding: %+v", findings[0])
	}

	// Also verify <testsuites> root with duplicate operations and <error> element
	rawSuitesXML := []byte(`<testsuites>
  <testsuite name="suite1">
    <testcase name="GET /api/v1/users/{userId}"/>
    <testcase name="DELETE /api/v1/orders/{id}">
      <error message="Connection error">Broken pipe</error>
    </testcase>
  </testsuite>
</testsuites>`)
	findings2, testedOps2, err := dast.ParseSchemathesisJUnitXML(rawSuitesXML)
	if err != nil {
		t.Fatalf("ParseSchemathesisJUnitXML (<testsuites>) failed: %v", err)
	}
	wantOps2 := []string{"DELETE /api/v1/orders/{}", "GET /api/v1/users/{}"}
	if !reflect.DeepEqual(testedOps2, wantOps2) {
		t.Fatalf("expected testedOps %v, got %v", wantOps2, testedOps2)
	}
	if len(findings2) != 1 || findings2[0].CWE != "CWE-755" || findings2[0].Endpoint != "DELETE /api/v1/orders/{}" {
		t.Fatalf("unexpected <testsuites> finding: %+v", findings2)
	}

	// 2a. RunDASTSuiteWithOutcome in ModeDocker with HTTP OpenAPI spec
	srvWithSpec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"API","version":"1.0"},"paths":{}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvWithSpec.Close()

	var dockerCmds []runner.ResolvedCommand
	dockerOutcome, err := dast.RunDASTSuiteWithOutcome(context.Background(), dast.DASTOptions{
		BaseURL:        srvWithSpec.URL,
		RequireOpenAPI: true,
		Mode:           runner.ModeDocker,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		dockerCmds = append(dockerCmds, cmd)
		if len(dockerCmds) == 3 {
			joined := strings.Join(cmd.Args, " ")
			if !strings.Contains(joined, "--stateful=links") {
				t.Fatalf("expected --stateful=links in Docker Schemathesis args: %v", cmd.Args)
			}
			if !strings.Contains(joined, "--junit-xml=/out/schemathesis-junit.xml") {
				t.Fatalf("expected --junit-xml=/out/schemathesis-junit.xml in Docker Schemathesis args: %v", cmd.Args)
			}
			// Simulate Schemathesis writing JUnit XML inside /out mount
			for i, a := range cmd.Args {
				if a == "-v" && i+1 < len(cmd.Args) && strings.HasSuffix(cmd.Args[i+1], ":/out:rw") {
					hostOut := strings.TrimSuffix(cmd.Args[i+1], ":/out:rw")
					if wErr := os.WriteFile(filepath.Join(hostOut, "schemathesis-junit.xml"), rawSuiteXML, 0o644); wErr != nil {
						t.Fatalf("failed to write mock JUnit XML: %v", wErr)
					}
				}
			}
		}
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil {
		t.Fatalf("RunDASTSuiteWithOutcome (ModeDocker) failed: %v", err)
	}
	if len(dockerCmds) != 3 {
		t.Fatalf("expected 3 DAST commands in ModeDocker, got %d", len(dockerCmds))
	}
	if !reflect.DeepEqual(dockerOutcome.TestedOperationIDs, wantOps) {
		t.Fatalf("expected Docker TestedOperationIDs %v, got %v", wantOps, dockerOutcome.TestedOperationIDs)
	}
	if len(dockerOutcome.Findings) != 1 || dockerOutcome.Findings[0].CWE != "CWE-755" {
		t.Fatalf("expected 1 CWE-755 finding from Docker JUnit XML, got %+v", dockerOutcome.Findings)
	}

	// 2b. RunDASTSuiteWithOutcome in ModeLocal with local-only OpenAPISpecBytes (server does not expose /openapi.json)
	srvNoSpec := httptest.NewServer(http.NotFoundHandler())
	defer srvNoSpec.Close()

	localSpec := []byte(`{"openapi":"3.0.0","info":{"title":"Local","version":"1.0"},"paths":{"/api/v1/users/{id}":{"get":{"responses":{"200":{"description":"ok"}}}}}}`)
	var localCmds []runner.ResolvedCommand
	var stagedZAPFound, stagedSchemaFound bool

	localOutcome, err := dast.RunDASTSuiteWithOutcome(context.Background(), dast.DASTOptions{
		BaseURL:          srvNoSpec.URL,
		TargetDir:        t.TempDir(),
		OpenAPISpecBytes: localSpec,
		RequireOpenAPI:   true,
		Mode:             runner.ModeLocal,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		localCmds = append(localCmds, cmd)
		switch len(localCmds) {
		case 2: // ZAP
			for i, a := range cmd.Args {
				if a == "-t" && i+1 < len(cmd.Args) {
					specContent, rErr := os.ReadFile(cmd.Args[i+1])
					if rErr == nil && bytes.Equal(specContent, localSpec) {
						stagedZAPFound = true
					}
				}
			}
		case 3: // Schemathesis
			joined := strings.Join(cmd.Args, " ")
			if !strings.Contains(joined, "--stateful=links") {
				t.Fatalf("expected --stateful=links in Local Schemathesis args: %v", cmd.Args)
			}
			if !strings.Contains(joined, "--base-url "+srvNoSpec.URL) {
				t.Fatalf("expected --base-url %s in Local Schemathesis args: %v", srvNoSpec.URL, cmd.Args)
			}
			var junitPath string
			for _, a := range cmd.Args {
				if strings.HasPrefix(a, "--junit-xml=") {
					junitPath = strings.TrimPrefix(a, "--junit-xml=")
				}
			}
			if junitPath == "" || !strings.HasSuffix(junitPath, string(filepath.Separator)+"schemathesis-junit.xml") {
				t.Fatalf("expected --junit-xml=<outDir>/schemathesis-junit.xml in Local mode, got args: %v", cmd.Args)
			}
			if len(cmd.Args) >= 2 && cmd.Args[0] == "run" {
				specContent, rErr := os.ReadFile(cmd.Args[1])
				if rErr == nil && bytes.Equal(specContent, localSpec) {
					stagedSchemaFound = true
				}
			}
			if wErr := os.WriteFile(junitPath, rawSuiteXML, 0o644); wErr != nil {
				t.Fatalf("failed to write local mock JUnit XML: %v", wErr)
			}
		}
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil {
		t.Fatalf("RunDASTSuiteWithOutcome (ModeLocal + OpenAPISpecBytes) failed: %v", err)
	}
	if len(localCmds) != 3 {
		t.Fatalf("expected all 3 tools to run with local OpenAPISpecBytes, got %d", len(localCmds))
	}
	if !stagedZAPFound || !stagedSchemaFound {
		t.Fatalf("expected staged OpenAPI spec file in ZAP (%v) and Schemathesis (%v) workdirs", stagedZAPFound, stagedSchemaFound)
	}
	for _, f := range localOutcome.Findings {
		if f.ID == "dast-openapi-missing" {
			t.Fatalf("did not expect dast-openapi-missing when OpenAPISpecBytes is provided")
		}
	}
	if !reflect.DeepEqual(localOutcome.TestedOperationIDs, wantOps) {
		t.Fatalf("expected Local TestedOperationIDs %v, got %v", wantOps, localOutcome.TestedOperationIDs)
	}

	// 2c. RunDASTSuiteWithOutcome in ModeDocker with local-only OpenAPISpecBytes
	var dockerStagedCmds []runner.ResolvedCommand
	_, err = dast.RunDASTSuiteWithOutcome(context.Background(), dast.DASTOptions{
		BaseURL:          "http://127.0.0.1:3000",
		OpenAPISpecBytes: localSpec,
		RequireOpenAPI:   true,
		Mode:             runner.ModeDocker,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		dockerStagedCmds = append(dockerStagedCmds, cmd)
		if len(dockerStagedCmds) == 2 {
			joined := strings.Join(cmd.Args, " ")
			if !strings.Contains(joined, "-t /zap/wrk/openapi-spec") {
				t.Fatalf("expected ZAP docker target /zap/wrk/openapi-spec, got: %v", cmd.Args)
			}
		}
		if len(dockerStagedCmds) == 3 {
			joined := strings.Join(cmd.Args, " ")
			if !strings.Contains(joined, "run /out/openapi-spec") ||
				!strings.Contains(joined, "--base-url http://host.docker.internal:3000") ||
				!strings.Contains(joined, "--stateful=links") ||
				!strings.Contains(joined, "--junit-xml=/out/schemathesis-junit.xml") {
				t.Fatalf("unexpected Docker staged Schemathesis args: %v", cmd.Args)
			}
		}
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil {
		t.Fatalf("RunDASTSuiteWithOutcome (ModeDocker + OpenAPISpecBytes) failed: %v", err)
	}
	if len(dockerStagedCmds) != 3 {
		t.Fatalf("expected 3 Docker commands with staged spec, got %d", len(dockerStagedCmds))
	}
}

func TestSchemathesisNonZeroExitEmptyJUnitAndSkippedTestcase(t *testing.T) {
	// 1. Skipped testcases (<skipped/>) must NOT be recorded in testedOps.
	rawWithSkip := []byte(`<testsuite name="schemathesis" tests="3" skipped="2">
  <testcase name="GET /v1/ok" time="0.05"/>
  <testcase name="GET /v1/skip"><skipped/></testcase>
  <testcase name="POST /v1/skip-msg"><skipped message="no examples"/></testcase>
</testsuite>`)
	findings, testedOps, err := dast.ParseSchemathesisJUnitXML(rawWithSkip)
	if err != nil {
		t.Fatalf("ParseSchemathesisJUnitXML failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for passing+skipped suite, got %+v", findings)
	}
	wantOps := []string{"GET /v1/ok"}
	if !reflect.DeepEqual(testedOps, wantOps) {
		t.Fatalf("expected testedOps %v (excluding skipped), got %v", wantOps, testedOps)
	}

	// 2. Empty passing JUnit XML (<testsuite tests="0"/>) combined with ExitCode: 1 must emit a finding.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"API","version":"1.0"},"paths":{}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	emptySuiteXML := []byte(`<testsuite tests="0"/>`)
	callIdx := 0
	outcome, err := dast.RunDASTSuiteWithOutcome(context.Background(), dast.DASTOptions{
		BaseURL:        srv.URL,
		RequireOpenAPI: true,
		Mode:           runner.ModeLocal,
	}, func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		callIdx++
		if callIdx == 3 {
			for _, a := range cmd.Args {
				if strings.HasPrefix(a, "--junit-xml=") {
					junitPath := strings.TrimPrefix(a, "--junit-xml=")
					if wErr := os.WriteFile(junitPath, emptySuiteXML, 0o644); wErr != nil {
						t.Fatalf("failed to write empty JUnit XML: %v", wErr)
					}
				}
			}
			return runner.ToolExecutionResult{
				ExitCode: 1,
				OK:       false,
				Stdout:   "Schema loading failed with internal error",
			}, nil
		}
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	})
	if err != nil {
		t.Fatalf("RunDASTSuiteWithOutcome failed: %v", err)
	}
	if len(outcome.TestedOperationIDs) != 0 {
		t.Fatalf("expected 0 tested operations for empty testsuite, got %v", outcome.TestedOperationIDs)
	}
	if len(outcome.Findings) != 1 || outcome.Findings[0].Tool != "schemathesis" || outcome.Findings[0].Severity != types.SeverityHigh {
		t.Fatalf("expected 1 high-severity schemathesis fallback finding on ExitCode=1 with empty JUnit XML, got %+v", outcome.Findings)
	}
}
