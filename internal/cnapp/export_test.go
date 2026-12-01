package cnapp_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/cnapp"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestGenerateAndAuditRuntimePolicies_EmitsNetworkPolicyKyvernoAndFalco(t *testing.T) {
	dir := t.TempDir()

	// Write a K8s NetworkPolicy with wildcard 0.0.0.0/0 egress to verify auditing.
	k8sDir := filepath.Join(dir, "k8s")
	if err := os.MkdirAll(k8sDir, 0o755); err != nil {
		t.Fatalf("mkdir k8s: %v", err)
	}
	wildcardNP := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: overly-permissive
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
`
	if err := os.WriteFile(filepath.Join(k8sDir, "network-policy.yaml"), []byte(wildcardNP), 0o644); err != nil {
		t.Fatalf("write network-policy.yaml: %v", err)
	}

	manifest := types.BoilerplateManifest{
		Name:     "Orders API",
		Language: types.LangGo,
	}
	allowed := []string{"10.20.0.5/32", "api.stripe.com"}

	bundle, findings, err := cnapp.GenerateAndAuditRuntimePolicies(dir, manifest, allowed)
	if err != nil {
		t.Fatalf("GenerateAndAuditRuntimePolicies failed: %v", err)
	}

	yamlText := string(bundle)
	for _, want := range []string{
		"kind: NetworkPolicy",
		"port: 53",
		"10.20.0.5/32",
		"api.stripe.com",
		"kind: ClusterPolicy",
		"@sha256",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		`"ALL"`,
		"rule:",
		"bash",
		"socat",
	} {
		if !strings.Contains(yamlText, want) {
			t.Errorf("expected generated YAML bundle to contain %q\n--- YAML ---\n%s", want, yamlText)
		}
	}

	// Determinism check: running again produces byte-identical output.
	bundle2, _, err := cnapp.GenerateAndAuditRuntimePolicies(dir, manifest, []string{"api.stripe.com", "10.20.0.5/32"})
	if err != nil {
		t.Fatalf("second GenerateAndAuditRuntimePolicies failed: %v", err)
	}
	if string(bundle) != string(bundle2) {
		t.Errorf("expected deterministic YAML output regardless of input slice order")
	}

	// Audit finding check.
	var foundWildcard bool
	for _, f := range findings {
		if f.ID == "cnapp-wildcard-egress-policy" && f.Category == types.CategoryCNAPP && f.Severity == types.SeverityMedium {
			foundWildcard = true
		}
	}
	if !foundWildcard {
		t.Fatalf("expected cnapp-wildcard-egress-policy Medium finding, got %+v", findings)
	}
}

func TestGenerateAndAuditRuntimePolicies_IgnoresEscapingSymlink(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "escape.yaml")
	wildcardNP := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: escaped
spec:
  podSelector: {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
`
	if err := os.WriteFile(outsideFile, []byte(wildcardNP), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	target := t.TempDir()
	if err := os.Symlink(outsideFile, filepath.Join(target, "link.yaml")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	_, findings, err := cnapp.GenerateAndAuditRuntimePolicies(target, types.BoilerplateManifest{Name: "svc"}, nil)
	if err != nil {
		t.Fatalf("GenerateAndAuditRuntimePolicies failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for symlink escaping targetDir, got %+v", findings)
	}
}
