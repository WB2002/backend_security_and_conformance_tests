package iac

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func findRule(findings []types.SecurityFinding, id string) *types.SecurityFinding {
	for i := range findings {
		if findings[i].ID == id {
			return &findings[i]
		}
	}
	return nil
}

func noopExec(_ context.Context, _ runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
	return runner.ToolExecutionResult{ExitCode: 0, OK: true}, nil
}

func TestScanRepository_DockerfileHelmK8sAndTerraform(t *testing.T) {
	dir := t.TempDir()

	dockerfile := `FROM node:latest
WORKDIR /app
COPY . .
CMD ["node", "server.js"]
`
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}

	chartDir := filepath.Join(dir, "charts", "api")
	templatesDir := filepath.Join(chartDir, "templates")
	if err := os.MkdirAll(templatesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	chartYAML := `apiVersion: v2
name: api
version: 0.1.0
`
	valuesYAML := `securityContext:
  privileged: true
`
	deploymentYAML := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: example/api:1.0.0
          securityContext:
            privileged: {{ .Values.securityContext.privileged }}
`
	if err := os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte(chartYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chartDir, "values.yaml"), []byte(valuesYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(templatesDir, "deployment.yaml"), []byte(deploymentYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	mainTF := `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(mainTF), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanRepository(context.Background(), dir, runner.ModeLocal, noopExec)
	if err != nil {
		t.Fatalf("ScanRepository returned error: %v", err)
	}

	if f := findRule(findings, "iac-dockerfile-root-user"); f == nil {
		t.Fatalf("expected iac-dockerfile-root-user finding, got %+v", findings)
	} else if f.Severity != types.SeverityHigh || f.Category != types.CategoryIaC {
		t.Errorf("unexpected root-user finding metadata: %+v", f)
	}

	if f := findRule(findings, "iac-dockerfile-unpinned-base"); f == nil {
		t.Fatalf("expected iac-dockerfile-unpinned-base finding, got %+v", findings)
	} else if f.Severity != types.SeverityMedium {
		t.Errorf("expected Medium severity for unpinned base, got %s", f.Severity)
	}

	if f := findRule(findings, "iac-k8s-privileged-container"); f == nil {
		t.Fatalf("expected iac-k8s-privileged-container finding, got %+v", findings)
	} else if f.Severity != types.SeverityCritical {
		t.Errorf("expected Critical severity for privileged container, got %s", f.Severity)
	}

	if f := findRule(findings, "iac-tf-open-admin-db-ingress"); f == nil {
		t.Fatalf("expected iac-tf-open-admin-db-ingress finding, got %+v", findings)
	} else if f.Severity != types.SeverityCritical {
		t.Errorf("expected Critical severity for open db ingress, got %s", f.Severity)
	}
}

func TestScanRepository_AllDockerfileRules(t *testing.T) {
	dir := t.TempDir()

	badDockerfile := `FROM ubuntu
ADD https://example.com/install.sh /tmp/install.sh
ENV DB_PASSWORD=hardcoded-super-secret
ARG JWT_SECRET=inline-secret-val
EXPOSE 22
USER 0
`
	if err := os.WriteFile(filepath.Join(dir, "app.dockerfile"), []byte(badDockerfile), 0o600); err != nil {
		t.Fatal(err)
	}

	goodDockerfile := `FROM golang:1.23-alpine@sha256:abcdef0123456789 AS builder
ARG API_TOKEN
ENV LOG_LEVEL=info
FROM scratch
COPY --from=builder /app /app
USER 10001:10001
EXPOSE 8080
`
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile.prod"), []byte(goodDockerfile), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanRepository(context.Background(), dir, runner.ModeLocal, noopExec)
	if err != nil {
		t.Fatalf("ScanRepository returned error: %v", err)
	}

	expected := map[string]types.Severity{
		"iac-dockerfile-unpinned-base": types.SeverityMedium,
		"iac-dockerfile-root-user":     types.SeverityHigh,
		"iac-dockerfile-remote-add":    types.SeverityHigh,
		"iac-dockerfile-secret-env":    types.SeverityHigh,
		"iac-dockerfile-ssh-exposed":   types.SeverityMedium,
	}
	for id, wantSev := range expected {
		f := findRule(findings, id)
		if f == nil {
			t.Errorf("missing expected finding %s", id)
			continue
		}
		if f.Severity != wantSev {
			t.Errorf("finding %s: got severity %s, want %s", id, f.Severity, wantSev)
		}
		if f.FilePath != "app.dockerfile" {
			t.Errorf("finding %s: expected file app.dockerfile, got %s", id, f.FilePath)
		}
	}

	for _, f := range findings {
		if f.FilePath == "Dockerfile.prod" {
			t.Errorf("expected hardened Dockerfile.prod to have 0 findings, got %+v", f)
		}
	}
}

func TestScanRepository_AllK8sAndTerraformRules(t *testing.T) {
	dir := t.TempDir()

	badK8s := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: example/web:1.0.0
`
	goodK8s := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: web
          image: example/web:1.0.0
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
`
	if err := os.WriteFile(filepath.Join(dir, "bad-deploy.yaml"), []byte(badK8s), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "good-deploy.yaml"), []byte(goodK8s), 0o600); err != nil {
		t.Fatal(err)
	}

	badTF := `resource "aws_db_instance" "main" {
  storage_encrypted = false
}

resource "aws_s3_bucket" "assets" {
  acl = "public-read"
}

resource "aws_security_group" "egress_only" {
  egress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "infra.tf"), []byte(badTF), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanRepository(context.Background(), dir, runner.ModeLocal, noopExec)
	if err != nil {
		t.Fatalf("ScanRepository returned error: %v", err)
	}

	expected := map[string]types.Severity{
		"iac-k8s-host-namespace":     types.SeverityHigh,
		"iac-k8s-missing-nonroot":    types.SeverityMedium,
		"iac-k8s-writable-rootfs":    types.SeverityMedium,
		"iac-k8s-missing-limits":     types.SeverityMedium,
		"iac-tf-unencrypted-storage": types.SeverityHigh,
		"iac-tf-public-storage":      types.SeverityHigh,
	}
	for id, wantSev := range expected {
		f := findRule(findings, id)
		if f == nil {
			t.Errorf("missing expected finding %s", id)
			continue
		}
		if f.Severity != wantSev {
			t.Errorf("finding %s: got severity %s, want %s", id, f.Severity, wantSev)
		}
	}

	if f := findRule(findings, "iac-tf-open-admin-db-ingress"); f != nil {
		t.Errorf("egress rule should not trigger iac-tf-open-admin-db-ingress, got %+v", f)
	}
	for _, f := range findings {
		if f.FilePath == "good-deploy.yaml" {
			t.Errorf("hardened K8s deployment should have 0 findings, got %+v", f)
		}
	}
}

func TestScanRepository_TrivyDeduplicationAndSymlinkContainment(t *testing.T) {
	dir := t.TempDir()
	outsideDir := t.TempDir()

	// Create an outside Dockerfile and symlink to it inside dir.
	outsideDF := filepath.Join(outsideDir, "Dockerfile")
	if err := os.WriteFile(outsideDF, []byte("FROM node:latest\nEXPOSE 22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDF, filepath.Join(dir, "Dockerfile.escaped")); err != nil {
		t.Skip("symlinks not supported in environment")
	}

	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine:3.20\nCMD [\"sh\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	trivyJSON := `{
		"Results": [
			{
				"Target": "Dockerfile",
				"Misconfigurations": [
					{
						"ID": "DS002",
						"Title": "Specify at least 1 USER command in Dockerfile",
						"Description": "Running containers with 'root' user can lead to a container escape situation.",
						"Severity": "HIGH",
						"CauseMetadata": {"StartLine": 1}
					},
					{
						"ID": "DS026",
						"Title": "No HEALTHCHECK defined",
						"Description": "Add HEALTHCHECK instruction.",
						"Severity": "LOW",
						"CauseMetadata": {"StartLine": 2}
					}
				]
			}
		]
	}`

	mockExec := func(_ context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		return runner.ToolExecutionResult{ExitCode: 0, Stdout: trivyJSON, OK: true}, nil
	}

	findings, err := ScanRepository(context.Background(), dir, runner.ModeLocal, mockExec)
	if err != nil {
		t.Fatalf("ScanRepository returned error: %v", err)
	}

	for _, f := range findings {
		if f.FilePath == "Dockerfile.escaped" {
			t.Fatalf("symlink escaping targetDir should have been ignored, got %+v", f)
		}
	}

	rootUserCount := 0
	hasDS026 := false
	for _, f := range findings {
		if f.ID == "iac-dockerfile-root-user" || f.Title == "Specify at least 1 USER command in Dockerfile" {
			rootUserCount++
		}
		if f.Title == "No HEALTHCHECK defined" {
			hasDS026 = true
		}
	}
	if rootUserCount != 1 {
		t.Errorf("expected deduplicated root-user finding count = 1, got %d (%+v)", rootUserCount, findings)
	}
	if !hasDS026 {
		t.Errorf("expected unique Trivy finding DS026 to be preserved, got %+v", findings)
	}
}

func TestMergeAndDeduplicateFindings_PreservesDistinctTrivyRulesOnSameLine(t *testing.T) {
	staticFindings := []types.SecurityFinding{
		{
			ID:       "iac-dockerfile-root-user",
			Category: types.CategoryIaC,
			Tool:     "iac-static",
			Severity: types.SeverityHigh,
			Title:    "Dockerfile runs container as root",
			FilePath: "Dockerfile",
			Line:     1,
		},
	}

	trivyFindings := []types.SecurityFinding{
		{
			ID:       "trivy-iac-DS002-1",
			Category: types.CategoryIaC,
			Tool:     "trivy",
			Severity: types.SeverityHigh,
			Title:    "Specify at least 1 USER command in Dockerfile",
			FilePath: "Dockerfile",
			Line:     1,
		},
		{
			ID:       "trivy-iac-DS026-2",
			Category: types.CategoryIaC,
			Tool:     "trivy",
			Severity: types.SeverityLow,
			Title:    "No HEALTHCHECK defined",
			FilePath: "Dockerfile",
			Line:     1,
		},
		{
			ID:       "trivy-iac-DS029-3",
			Category: types.CategoryIaC,
			Tool:     "trivy",
			Severity: types.SeverityMedium,
			Title:    "apt-get missing --no-install-recommends",
			FilePath: "Dockerfile",
			Line:     1,
		},
		{
			// Exact duplicate of DS029 on same file+line should be dropped.
			ID:       "trivy-iac-DS029-3",
			Category: types.CategoryIaC,
			Tool:     "trivy",
			Severity: types.SeverityMedium,
			Title:    "apt-get missing --no-install-recommends",
			FilePath: "Dockerfile",
			Line:     1,
		},
	}

	merged := mergeAndDeduplicateFindings(staticFindings, trivyFindings, "")

	if len(merged) != 3 {
		t.Fatalf("expected 3 findings (1 static + 2 distinct Trivy rules on line 1), got %d: %+v", len(merged), merged)
	}
	if findRule(merged, "iac-dockerfile-root-user") == nil {
		t.Errorf("missing static finding iac-dockerfile-root-user")
	}
	if findRule(merged, "trivy-iac-DS002-1") != nil {
		t.Errorf("expected Trivy DS002 matching static iac-dockerfile-root-user to be deduplicated")
	}
	if findRule(merged, "trivy-iac-DS026-2") == nil {
		t.Errorf("expected distinct Trivy finding DS026 on line 1 to be preserved")
	}
	if findRule(merged, "trivy-iac-DS029-3") == nil {
		t.Errorf("expected distinct Trivy finding DS029 on line 1 to be preserved")
	}
}
