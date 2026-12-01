package provenance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const (
	InTotoStatementType         = "https://in-toto.io/Statement/v1"
	SLSAProvenancePredicateType = "https://slsa.dev/provenance/v1"
	DefaultPayloadType          = "application/vnd.in-toto+json"
	DefaultBuilderID            = "https://conformance-audit.local/builder/v1"
	DefaultBuildType            = "https://conformance-audit.local/build-types/audit/v1"

	maxProvenanceReadBytes = 2 * 1024 * 1024
)

var reGitHexSHA = regexp.MustCompile(`^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$`)

type inTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type slsaResourceDescriptor struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest,omitempty"`
}

type slsaBuildDefinition struct {
	BuildType            string                   `json:"buildType"`
	ExternalParameters   map[string]any           `json:"externalParameters"`
	ResolvedDependencies []slsaResourceDescriptor `json:"resolvedDependencies,omitempty"`
}

type slsaBuilder struct {
	ID string `json:"id"`
}

type slsaBuildMetadata struct {
	StartedOn  string `json:"startedOn"`
	FinishedOn string `json:"finishedOn"`
}

type slsaRunDetails struct {
	Builder  slsaBuilder       `json:"builder"`
	Metadata slsaBuildMetadata `json:"metadata"`
}

type slsaPredicate struct {
	BuildDefinition slsaBuildDefinition `json:"buildDefinition"`
	RunDetails      slsaRunDetails      `json:"runDetails"`
}

type inTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []inTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     slsaPredicate   `json:"predicate"`
}

type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// BuildSLSAStatement builds an in-toto v1 Statement with a SLSA v1.0 provenance
// predicate over SHA-256 digests of the provided subjects (e.g. scorecard.json,
// sbom.cdx.json, results.sarif) and git HEAD commit SHA read safely from .git/HEAD.
func BuildSLSAStatement(subjects map[string][]byte, targetDir, builderID, imageRef string) ([]byte, map[string]string, error) {
	if len(subjects) == 0 {
		return nil, nil, errors.New("subjects must not be empty")
	}
	if strings.TrimSpace(builderID) == "" {
		builderID = DefaultBuilderID
	}

	names := make([]string, 0, len(subjects))
	for name := range subjects {
		names = append(names, name)
	}
	sort.Strings(names)

	digests := make(map[string]string, len(names))
	inTotoSubjects := make([]inTotoSubject, 0, len(names))
	for _, name := range names {
		sum := sha256.Sum256(subjects[name])
		hexDigest := hex.EncodeToString(sum[:])
		digests[name] = hexDigest
		inTotoSubjects = append(inTotoSubjects, inTotoSubject{
			Name:   name,
			Digest: map[string]string{"sha256": hexDigest},
		})
	}

	gitCommit := readGitHeadCommit(targetDir)

	extParams := map[string]any{}
	if strings.TrimSpace(targetDir) != "" {
		extParams["target"] = filepath.Base(filepath.Clean(targetDir))
	}
	if strings.TrimSpace(imageRef) != "" {
		extParams["imageRef"] = strings.TrimSpace(imageRef)
	}
	if gitCommit != "" {
		extParams["gitCommit"] = gitCommit
	}

	var resolvedDeps []slsaResourceDescriptor
	if gitCommit != "" {
		resolvedDeps = append(resolvedDeps, slsaResourceDescriptor{
			URI:    "git+local",
			Digest: map[string]string{"gitCommit": gitCommit},
		})
	}
	if strings.TrimSpace(imageRef) != "" {
		resolvedDeps = append(resolvedDeps, slsaResourceDescriptor{
			URI: "oci://" + strings.TrimSpace(imageRef),
		})
	}

	now := time.Now().UTC().Format(time.RFC3339)
	stmt := inTotoStatement{
		Type:          InTotoStatementType,
		Subject:       inTotoSubjects,
		PredicateType: SLSAProvenancePredicateType,
		Predicate: slsaPredicate{
			BuildDefinition: slsaBuildDefinition{
				BuildType:            DefaultBuildType,
				ExternalParameters:   extParams,
				ResolvedDependencies: resolvedDeps,
			},
			RunDetails: slsaRunDetails{
				Builder: slsaBuilder{ID: builderID},
				Metadata: slsaBuildMetadata{
					StartedOn:  now,
					FinishedOn: now,
				},
			},
		},
	}

	raw, err := json.Marshal(stmt)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal SLSA statement: %w", err)
	}
	return raw, digests, nil
}

// GenerateEd25519KeypairHex generates a new Ed25519 keypair and returns the
// hex-encoded private key (128 hex chars) and public key (64 hex chars).
func GenerateEd25519KeypairHex() (privHex, pubHex string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	return hex.EncodeToString(priv), hex.EncodeToString(pub), nil
}

// dssePAE computes the DSSE Pre-Authentication Encoding:
// "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
func dssePAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

func parseEd25519PrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty private key")
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, _ := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("invalid PEM private key")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PEM private key is %T, expected ed25519.PrivateKey", parsed)
		}
		return priv, nil
	}
	decoded, err := hex.DecodeString(string(trimmed))
	if err != nil {
		return nil, fmt.Errorf("decode hex private key: %w", err)
	}
	switch len(decoded) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	default:
		return nil, fmt.Errorf("invalid ed25519 private key length %d bytes", len(decoded))
	}
}

func parseEd25519PublicKey(raw []byte) (ed25519.PublicKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty public key")
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, _ := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("invalid PEM public key")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("PEM public key is %T, expected ed25519.PublicKey", parsed)
		}
		return pub, nil
	}
	decoded, err := hex.DecodeString(string(trimmed))
	if err != nil {
		return nil, fmt.Errorf("decode hex public key: %w", err)
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length %d bytes", len(decoded))
	}
	return ed25519.PublicKey(decoded), nil
}

// SignDSSE signs payload using Ed25519 over the DSSE v1 PAE and returns a
// JSON-encoded DSSE envelope. privKeyHexOrPEM accepts either hex or PEM PKCS#8.
func SignDSSE(payloadType string, payload []byte, privKeyHexOrPEM []byte) ([]byte, error) {
	if strings.TrimSpace(payloadType) == "" {
		return nil, errors.New("payloadType must not be empty")
	}
	if len(payload) == 0 {
		return nil, errors.New("payload must not be empty")
	}
	privKey, err := parseEd25519PrivateKey(privKeyHexOrPEM)
	if err != nil {
		return nil, err
	}

	pae := dssePAE(payloadType, payload)
	sig := ed25519.Sign(privKey, pae)

	pubBytes, _ := privKey.Public().(ed25519.PublicKey)
	keySum := sha256.Sum256(pubBytes)

	env := DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{
			{
				KeyID: hex.EncodeToString(keySum[:]),
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
	return json.MarshalIndent(env, "", "  ")
}

// VerifyDSSE verifies a JSON-encoded DSSE envelope against pubKeyHexOrPEM
// (hex or PEM PKIX) and returns the verified payload bytes on success.
func VerifyDSSE(envelopeJSON []byte, pubKeyHexOrPEM []byte) ([]byte, error) {
	pubKey, err := parseEd25519PublicKey(pubKeyHexOrPEM)
	if err != nil {
		return nil, err
	}
	var env DSSEEnvelope
	if err := json.Unmarshal(envelopeJSON, &env); err != nil {
		return nil, fmt.Errorf("unmarshal DSSE envelope: %w", err)
	}
	if strings.TrimSpace(env.PayloadType) == "" {
		return nil, errors.New("DSSE envelope missing payloadType")
	}
	if len(env.Signatures) == 0 {
		return nil, errors.New("DSSE envelope has no signatures")
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode DSSE payload: %w", err)
	}
	pae := dssePAE(env.PayloadType, payload)
	for _, s := range env.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		if ed25519.Verify(pubKey, pae, sigBytes) {
			return payload, nil
		}
	}
	return nil, errors.New("DSSE signature verification failed")
}

// VerifyContainerCosign verifies a container image signature via Sigstore cosign
// when imageRef is provided and cosign is available (or execFn is injected).
func VerifyContainerCosign(ctx context.Context, imageRef string, keyRef string, mode runner.ExecutionMode, execFn runner.CommandExecutor) ([]types.SecurityFinding, bool, error) {
	imageRef = strings.TrimSpace(imageRef)
	if imageRef == "" {
		return nil, false, nil
	}
	if execFn == nil && !runner.IsToolAvailable(mode, runner.ToolCosign) {
		return nil, false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	args := []string{"verify"}
	if strings.TrimSpace(keyRef) != "" {
		args = append(args, "--key", strings.TrimSpace(keyRef))
	}
	args = append(args, imageRef)

	res, err := runner.RunTool(ctx, runner.ToolInvocationOptions{
		Tool:             runner.ToolCosign,
		Args:             args,
		Mode:             mode,
		AllowedExitCodes: []int{0, 1},
	}, execFn)
	if err != nil {
		return nil, false, err
	}
	if res.ExitCode == 0 {
		return nil, true, nil
	}
	detail := strings.TrimSpace(res.Stderr)
	if detail == "" {
		detail = strings.TrimSpace(res.Stdout)
	}
	if detail == "" {
		detail = "cosign verify returned non-zero exit code"
	}
	return []types.SecurityFinding{
		{
			ID:          "provenance-cosign-verify-failed",
			Category:    types.CategoryProvenance,
			Tool:        "cosign",
			Severity:    types.SeverityHigh,
			Title:       fmt.Sprintf("Container image signature verification failed for %s", imageRef),
			Description: detail,
			FilePath:    imageRef,
			CWE:         "CWE-345",
		},
	}, false, nil
}

func readFileContained(rootDir, relPath string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("rootDir must not be empty")
	}
	rootReal, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return nil, err
	}
	rootReal = filepath.Clean(rootReal)
	candidate := filepath.Join(rootReal, relPath)
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, err
	}
	resolved = filepath.Clean(resolved)
	if resolved != rootReal && !strings.HasPrefix(resolved, rootReal+string(os.PathSeparator)) {
		return nil, fmt.Errorf("path %q escapes root directory", relPath)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("path %q is a directory", relPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte cap", relPath, maxBytes)
	}
	return data, nil
}

func readGitHeadCommit(targetDir string) string {
	if strings.TrimSpace(targetDir) == "" {
		return ""
	}
	headBytes, err := readFileContained(targetDir, filepath.Join(".git", "HEAD"), maxProvenanceReadBytes)
	if err != nil {
		return ""
	}
	headStr := strings.TrimSpace(string(headBytes))
	if reGitHexSHA.MatchString(headStr) {
		return strings.ToLower(headStr)
	}
	if !strings.HasPrefix(headStr, "ref:") {
		return ""
	}
	refPath := strings.TrimSpace(strings.TrimPrefix(headStr, "ref:"))
	if refPath == "" || strings.HasPrefix(refPath, "/") || strings.Contains(refPath, "..") || !strings.HasPrefix(refPath, "refs/") {
		return ""
	}
	refRel := filepath.Join(".git", filepath.FromSlash(refPath))
	if refBytes, err := readFileContained(targetDir, refRel, maxProvenanceReadBytes); err == nil {
		commit := strings.TrimSpace(string(refBytes))
		if reGitHexSHA.MatchString(commit) {
			return strings.ToLower(commit)
		}
	}
	// Fallback to .git/packed-refs
	if packedBytes, err := readFileContained(targetDir, filepath.Join(".git", "packed-refs"), maxProvenanceReadBytes); err == nil {
		for _, line := range strings.Split(string(packedBytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "^") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && fields[1] == refPath && reGitHexSHA.MatchString(fields[0]) {
				return strings.ToLower(fields[0])
			}
		}
	}
	return ""
}
