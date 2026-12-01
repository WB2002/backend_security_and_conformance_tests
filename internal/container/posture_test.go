package container

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func findContainerRule(findings []types.SecurityFinding, id string) *types.SecurityFinding {
	for i := range findings {
		if findings[i].ID == id {
			return &findings[i]
		}
	}
	return nil
}

func TestAuditContainerAndImage_DistinguishesRuntimeEnvFromBakedImageSecret(t *testing.T) {
	noopTrivy := func(_ context.Context, _ runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
	}

	containerInspectJSON := `[{
		"Id": "sha256:container123",
		"Name": "/app-prod",
		"Config": {
			"User": "1000",
			"Env": ["PATH=/usr/bin", "JWT_SECRET=runtime-ok"]
		},
		"HostConfig": {
			"Privileged": false,
			"NetworkMode": "bridge",
			"PidMode": "",
			"ReadonlyRootfs": true,
			"Binds": []
		},
		"Mounts": []
	}]`

	t.Run("case A clean image env produces zero secret findings", func(t *testing.T) {
		imageInspectJSON := `[{
			"Id": "sha256:imgclean",
			"Config": {
				"User": "1000",
				"Env": ["PATH=/usr/bin"]
			}
		}]`
		inspectExec := func(_ context.Context, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
				return []byte(imageInspectJSON), nil
			}
			if len(args) >= 1 && args[0] == "inspect" {
				return []byte(containerInspectJSON), nil
			}
			return nil, fmt.Errorf("unexpected docker args: %v", args)
		}

		findings, err := AuditContainerAndImage(
			context.Background(),
			"example/api:1.0.0",
			"app-prod",
			runner.ModeLocal,
			noopTrivy,
			inspectExec,
		)
		if err != nil {
			t.Fatalf("AuditContainerAndImage returned error: %v", err)
		}
		if f := findContainerRule(findings, "container-baked-env-secret"); f != nil {
			t.Fatalf("expected 0 baked-secret findings for runtime-only env var, got %+v", f)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 total findings for hardened container + clean image, got %+v", findings)
		}
	})

	t.Run("case B baked image secret triggers container-baked-env-secret High", func(t *testing.T) {
		imageInspectJSON := `[{
			"Id": "sha256:imgdirty",
			"Config": {
				"User": "1000",
				"Env": ["PATH=/usr/bin", "JWT_SECRET=baked-bad"]
			}
		}]`
		inspectExec := func(_ context.Context, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
				return []byte(imageInspectJSON), nil
			}
			if len(args) >= 1 && args[0] == "inspect" {
				return []byte(containerInspectJSON), nil
			}
			return nil, fmt.Errorf("unexpected docker args: %v", args)
		}

		findings, err := AuditContainerAndImage(
			context.Background(),
			"example/api:1.0.0",
			"app-prod",
			runner.ModeLocal,
			noopTrivy,
			inspectExec,
		)
		if err != nil {
			t.Fatalf("AuditContainerAndImage returned error: %v", err)
		}
		f := findContainerRule(findings, "container-baked-env-secret")
		if f == nil {
			t.Fatalf("expected container-baked-env-secret finding, got %+v", findings)
		}
		if f.Severity != types.SeverityHigh {
			t.Errorf("expected High severity, got %s", f.Severity)
		}
		if strings.Contains(f.Description, "baked-bad") || strings.Contains(f.Title, "baked-bad") {
			t.Errorf("secret value must not be leaked in finding output: %+v", f)
		}
	})
}

func TestAuditContainerAndImage_PostureViolationsAndTrivyIntegration(t *testing.T) {
	trivyJSON := `{
		"Results": [
			{
				"Target": "example/api:1.0.0 (alpine 3.19)",
				"Vulnerabilities": [
					{
						"VulnerabilityID": "CVE-2024-0001",
						"PkgName": "openssl",
						"InstalledVersion": "3.1.0",
						"FixedVersion": "3.1.5",
						"Severity": "HIGH",
						"Title": "OpenSSL issue",
						"Description": "Example vuln"
					}
				]
			}
		]
	}`
	mockTrivy := func(_ context.Context, _ runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		return runner.ToolExecutionResult{ExitCode: 0, Stdout: trivyJSON, OK: true}, nil
	}

	insecureContainerJSON := `[{
		"Id": "sha256:badcontainer",
		"Name": "/bad-app",
		"Config": {
			"User": "",
			"Env": ["DB_PASSWORD=runtime-only-not-baked"]
		},
		"HostConfig": {
			"Privileged": true,
			"NetworkMode": "host",
			"PidMode": "host",
			"ReadonlyRootfs": false,
			"Binds": ["/var/run/docker.sock:/var/run/docker.sock"]
		},
		"Mounts": [
			{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}
		]
	}]`

	cleanImageJSON := `[{
		"Id": "sha256:img1",
		"Config": {
			"User": "0",
			"Env": ["PATH=/usr/bin"]
		}
	}]`

	inspectExec := func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return []byte(cleanImageJSON), nil
		}
		return []byte(insecureContainerJSON), nil
	}

	findings, err := AuditContainerAndImage(
		context.Background(),
		"example/api:1.0.0",
		"bad-app",
		runner.ModeLocal,
		mockTrivy,
		inspectExec,
	)
	if err != nil {
		t.Fatalf("AuditContainerAndImage returned error: %v", err)
	}

	wantRules := []string{
		"container-runs-as-root",
		"container-privileged-or-hostns",
		"container-docker-sock-mount",
		"container-writable-rootfs",
	}
	for _, id := range wantRules {
		if f := findContainerRule(findings, id); f == nil {
			t.Errorf("expected finding %s, got %+v", id, findings)
		}
	}

	if f := findContainerRule(findings, "container-baked-env-secret"); f != nil {
		t.Errorf("runtime container env var must never trigger container-baked-env-secret: %+v", f)
	}

	hasCVE := false
	for _, f := range findings {
		if f.CVE == "CVE-2024-0001" {
			hasCVE = true
		}
	}
	if !hasCVE {
		t.Errorf("expected Trivy image vulnerability CVE-2024-0001 in findings, got %+v", findings)
	}
}
