package provenance_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/provenance"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestSLSAProvenanceAndEd25519DSSERoundTripAndTamperRejection(t *testing.T) {
	privHex, pubHex, err := provenance.GenerateEd25519KeypairHex()
	if err != nil {
		t.Fatalf("GenerateEd25519KeypairHex failed: %v", err)
	}
	if len(privHex) != 128 || len(pubHex) != 64 {
		t.Fatalf("unexpected hex key lengths: priv=%d pub=%d", len(privHex), len(pubHex))
	}

	repoDir := t.TempDir()
	const wantCommit = "0123456789abcdef0123456789abcdef01234567"
	if err := os.MkdirAll(filepath.Join(repoDir, ".git", "refs", "heads"), 0o755); err != nil {
		t.Fatalf("mkdir .git failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatalf("write HEAD failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "refs", "heads", "main"), []byte(wantCommit+"\n"), 0o644); err != nil {
		t.Fatalf("write ref failed: %v", err)
	}

	scorecardBytes := []byte(`{"targetName":"demo","findings":[]}`)
	sbomBytes := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5"}`)
	subjects := map[string][]byte{
		"scorecard.json": scorecardBytes,
		"sbom.cdx.json":  sbomBytes,
	}

	stmtBytes, digests, err := provenance.BuildSLSAStatement(
		subjects,
		repoDir,
		"https://conformance-audit.local/builder/v1",
		"ghcr.io/example/demo:v1.0.0",
	)
	if err != nil {
		t.Fatalf("BuildSLSAStatement failed: %v", err)
	}

	wantScorecardSum := sha256.Sum256(scorecardBytes)
	wantSBOMSum := sha256.Sum256(sbomBytes)
	if digests["scorecard.json"] != hex.EncodeToString(wantScorecardSum[:]) {
		t.Fatalf("scorecard digest mismatch: got %q", digests["scorecard.json"])
	}
	if digests["sbom.cdx.json"] != hex.EncodeToString(wantSBOMSum[:]) {
		t.Fatalf("sbom digest mismatch: got %q", digests["sbom.cdx.json"])
	}

	var stmt map[string]any
	if err := json.Unmarshal(stmtBytes, &stmt); err != nil {
		t.Fatalf("unmarshal statement failed: %v", err)
	}
	if stmt["_type"] != "https://in-toto.io/Statement/v1" {
		t.Fatalf("unexpected _type: %v", stmt["_type"])
	}
	if stmt["predicateType"] != "https://slsa.dev/provenance/v1" {
		t.Fatalf("unexpected predicateType: %v", stmt["predicateType"])
	}
	if !strings.Contains(string(stmtBytes), wantCommit) {
		t.Fatalf("expected git HEAD commit %s in statement: %s", wantCommit, string(stmtBytes))
	}

	// Sign and verify with hex keys.
	envBytes, err := provenance.SignDSSE("application/vnd.in-toto+json", stmtBytes, []byte(privHex))
	if err != nil {
		t.Fatalf("SignDSSE failed: %v", err)
	}
	verifiedPayload, err := provenance.VerifyDSSE(envBytes, []byte(pubHex))
	if err != nil {
		t.Fatalf("VerifyDSSE failed: %v", err)
	}
	if !bytes.Equal(verifiedPayload, stmtBytes) {
		t.Fatalf("verified payload mismatch")
	}

	// Sign and verify with PEM keys.
	privRaw, _ := hex.DecodeString(privHex)
	pubRaw, _ := hex.DecodeString(pubHex)
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(privRaw))
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey failed: %v", err)
	}
	pkixBytes, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pubRaw))
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey failed: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixBytes})

	pemEnv, err := provenance.SignDSSE("application/vnd.in-toto+json", stmtBytes, privPEM)
	if err != nil {
		t.Fatalf("SignDSSE with PEM failed: %v", err)
	}
	if _, err := provenance.VerifyDSSE(pemEnv, pubPEM); err != nil {
		t.Fatalf("VerifyDSSE with PEM failed: %v", err)
	}

	// Mutating 1 byte of payload must fail VerifyDSSE.
	var envDoc struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid,omitempty"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(envBytes, &envDoc); err != nil {
		t.Fatalf("unmarshal envelope failed: %v", err)
	}

	tamperedPayload, err := base64.StdEncoding.DecodeString(envDoc.Payload)
	if err != nil {
		t.Fatalf("decode payload failed: %v", err)
	}
	tamperedPayload[0] ^= 0x01
	tamperedPayloadEnv := envDoc
	tamperedPayloadEnv.Payload = base64.StdEncoding.EncodeToString(tamperedPayload)
	tamperedPayloadJSON, _ := json.Marshal(tamperedPayloadEnv)
	if _, err := provenance.VerifyDSSE(tamperedPayloadJSON, []byte(pubHex)); err == nil {
		t.Fatalf("expected VerifyDSSE to fail when payload is mutated by 1 byte")
	}

	// Mutating 1 byte of signature must fail VerifyDSSE.
	sigBytes, err := base64.StdEncoding.DecodeString(envDoc.Signatures[0].Sig)
	if err != nil {
		t.Fatalf("decode signature failed: %v", err)
	}
	sigBytes[0] ^= 0x01
	tamperedSigEnv := envDoc
	tamperedSigEnv.Signatures = append([]struct {
		KeyID string `json:"keyid,omitempty"`
		Sig   string `json:"sig"`
	}(nil), envDoc.Signatures...)
	tamperedSigEnv.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sigBytes)
	tamperedSigJSON, _ := json.Marshal(tamperedSigEnv)
	if _, err := provenance.VerifyDSSE(tamperedSigJSON, []byte(pubHex)); err == nil {
		t.Fatalf("expected VerifyDSSE to fail when signature is mutated by 1 byte")
	}
}

func TestVerifyContainerCosign(t *testing.T) {
	if got := runner.PinnedToolImage(runner.ToolCosign); !strings.HasPrefix(got, "gcr.io/projectsigstore/cosign:v2.4.1@sha256:") {
		t.Fatalf("unexpected cosign pinned image: got %q", got)
	}

	okExec := func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		return runner.ToolExecutionResult{ExitCode: 0, Stdout: `[{"critical":{"identity":{"docker-reference":"ghcr.io/example/app"}}}]`}, nil
	}
	findings, verified, err := provenance.VerifyContainerCosign(context.Background(), "ghcr.io/example/app:v1.0.0", "", runner.ModeLocal, okExec)
	if err != nil || !verified || len(findings) != 0 {
		t.Fatalf("expected cosign verify pass, got verified=%v findings=%+v err=%v", verified, findings, err)
	}

	failExec := func(ctx context.Context, cmd runner.ResolvedCommand) (runner.ToolExecutionResult, error) {
		return runner.ToolExecutionResult{ExitCode: 1, Stderr: "Error: no matching signatures"}, nil
	}
	findings, verified, err = provenance.VerifyContainerCosign(context.Background(), "ghcr.io/example/app:v1.0.0", "", runner.ModeLocal, failExec)
	if err != nil || verified || len(findings) != 1 {
		t.Fatalf("expected cosign verify failure finding, got verified=%v findings=%+v err=%v", verified, findings, err)
	}
	if findings[0].Category != types.CategoryProvenance {
		t.Fatalf("expected provenance category, got %s", findings[0].Category)
	}
}

func TestBuildSLSAStatement_SymlinkEscapingGitHeadIgnored(t *testing.T) {
	outsideDir := t.TempDir()
	outsideCommit := "fedcba9876543210fedcba9876543210fedcba98"
	outsideFile := filepath.Join(outsideDir, "HEAD")
	if err := os.WriteFile(outsideFile, []byte(outsideCommit+"\n"), 0o644); err != nil {
		t.Fatalf("write outside HEAD failed: %v", err)
	}

	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git failed: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(repoDir, ".git", "HEAD")); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	stmtBytes, _, err := provenance.BuildSLSAStatement(
		map[string][]byte{"scorecard.json": []byte(`{}`)},
		repoDir,
		"",
		"",
	)
	if err != nil {
		t.Fatalf("BuildSLSAStatement failed: %v", err)
	}
	if strings.Contains(string(stmtBytes), outsideCommit) {
		t.Fatalf("expected escaping symlink .git/HEAD to be ignored, got: %s", string(stmtBytes))
	}
}
