package sast

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const maxSecretScanFileBytes = 2 << 20 // 2 MiB

type secretPatternRule struct {
	id         string
	title      string
	re         *regexp.Regexp
	isGCPKey   bool
	isRawPEM   bool
	isAWSKeyID bool
}

var awsDocExampleKeyID = "AKIA" + "IOSFODNN7EXAMPLE"

var offlineSecretRules = []secretPatternRule{
	{
		id:    "openai-project-key",
		title: "Hardcoded OpenAI API Key",
		re:    regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:    "anthropic-api-key",
		title: "Hardcoded Anthropic API Key",
		re:    regexp.MustCompile(`\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:         "aws-access-key-id",
		title:      "Hardcoded AWS Access Key ID",
		re:         regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		isAWSKeyID: true,
	},
	{
		id:    "github-classic-pat",
		title: "Hardcoded GitHub Personal Access Token",
		re:    regexp.MustCompile(`\bghp_[A-Za-z0-9]{36}\b`),
	},
	{
		id:    "github-fine-grained-pat",
		title: "Hardcoded GitHub Fine-Grained Personal Access Token",
		re:    regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
	},
	{
		id:    "stripe-live-key",
		title: "Hardcoded Stripe Live Secret Key",
		re:    regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`),
	},
	{
		id:    "slack-token",
		title: "Hardcoded Slack Token",
		re:    regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	},
	{
		id:       "gcp-service-account-key",
		title:    "Hardcoded GCP Service Account Private Key",
		re:       regexp.MustCompile(`"private_key"\s*:\s*"-----BEGIN (?:RSA )?PRIVATE KEY-----`),
		isGCPKey: true,
	},
	{
		id:       "pem-private-key",
		title:    "Hardcoded PEM Private Key",
		re:       regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		isRawPEM: true,
	},
}

var skipOfflineSecretDirs = map[string]bool{
	".git":                true,
	"node_modules":        true,
	"vendor":              true,
	"dist":                true,
	"build":               true,
	".next":               true,
	"coverage":            true,
	".conformance-runner": true,
	".worktrees":          true,
	".tsd-emit":           true,
	"__pycache__":         true,
	".venv":               true,
	"venv":                true,
	"testdata":            true,
	"fixtures":            true,
	"__fixtures__":        true,
	"semgrep-fixtures":    true,
	"test-fixtures":       true,
}

func isPathWithinRoot(rootReal, candidate string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(rootReal, resolved)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return resolved, true
}

func readContainedFileCapped(rootReal, path string, maxBytes int64) ([]byte, bool, error) {
	resolved, ok := isPathWithinRoot(rootReal, path)
	if !ok {
		return nil, false, nil
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, nil
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// parseGitleaksAllowlistPaths extracts compiled path regexes from [allowlist] / [[allowlists]]
// sections in a .gitleaks.toml file.
func parseGitleaksAllowlistPaths(raw []byte) []*regexp.Regexp {
	var patterns []*regexp.Regexp
	text := string(raw)
	lines := strings.Split(text, "\n")

	inAllowlist := false
	inPathsArray := false
	var arrayBuf strings.Builder

	flushArray := func() {
		if arrayBuf.Len() == 0 {
			return
		}
		for _, expr := range extractTOMLStringLiterals(arrayBuf.String()) {
			if re, err := regexp.Compile(expr); err == nil {
				patterns = append(patterns, re)
			}
		}
		arrayBuf.Reset()
	}

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !inPathsArray && strings.HasPrefix(line, "[") {
			header := strings.TrimSpace(line)
			if idx := strings.Index(header, "#"); idx >= 0 {
				header = strings.TrimSpace(header[:idx])
			}
			inAllowlist = header == "[allowlist]" || header == "[[allowlists]]" ||
				strings.HasSuffix(header, ".allowlist]") || strings.HasSuffix(header, ".allowlists]]")
			continue
		}
		if !inAllowlist {
			continue
		}
		if !inPathsArray {
			if strings.HasPrefix(line, "paths") {
				eqIdx := strings.Index(line, "=")
				if eqIdx < 0 {
					continue
				}
				rhs := strings.TrimSpace(line[eqIdx+1:])
				openIdx := strings.Index(rhs, "[")
				if openIdx < 0 {
					continue
				}
				rest := rhs[openIdx+1:]
				if closeIdx := findTOMLArrayClose(rest); closeIdx >= 0 {
					arrayBuf.WriteString(rest[:closeIdx])
					flushArray()
				} else {
					arrayBuf.WriteString(rest)
					arrayBuf.WriteByte('\n')
					inPathsArray = true
				}
			}
			continue
		}

		if closeIdx := findTOMLArrayClose(line); closeIdx >= 0 {
			arrayBuf.WriteString(line[:closeIdx])
			flushArray()
			inPathsArray = false
		} else {
			arrayBuf.WriteString(line)
			arrayBuf.WriteByte('\n')
		}
	}
	flushArray()
	return patterns
}

func findTOMLArrayClose(s string) int {
	i := 0
	n := len(s)
	for i < n {
		switch {
		case strings.HasPrefix(s[i:], `'''`):
			end := strings.Index(s[i+3:], `'''`)
			if end < 0 {
				return -1
			}
			i += 3 + end + 3
		case strings.HasPrefix(s[i:], `"""`):
			end := strings.Index(s[i+3:], `"""`)
			if end < 0 {
				return -1
			}
			i += 3 + end + 3
		case s[i] == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return -1
			}
			i += 1 + end + 1
		case s[i] == '"':
			i++
			for i < n {
				if s[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				i++
			}
		case s[i] == '#':
			return -1
		case s[i] == ']':
			return i
		default:
			i++
		}
	}
	return -1
}

func extractTOMLStringLiterals(s string) []string {
	var out []string
	i := 0
	n := len(s)
	for i < n {
		switch {
		case strings.HasPrefix(s[i:], `'''`):
			start := i + 3
			end := strings.Index(s[start:], `'''`)
			if end < 0 {
				return out
			}
			out = append(out, s[start:start+end])
			i = start + end + 3
		case strings.HasPrefix(s[i:], `"""`):
			start := i + 3
			end := strings.Index(s[start:], `"""`)
			if end < 0 {
				return out
			}
			out = append(out, unescapeTOMLBasicString(s[start:start+end]))
			i = start + end + 3
		case s[i] == '\'':
			start := i + 1
			end := strings.IndexByte(s[start:], '\'')
			if end < 0 {
				return out
			}
			out = append(out, s[start:start+end])
			i = start + end + 1
		case s[i] == '"':
			i++
			var sb strings.Builder
			for i < n {
				if s[i] == '\\' && i+1 < n {
					next := s[i+1]
					switch next {
					case '\\', '"':
						sb.WriteByte(next)
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					default:
						sb.WriteByte('\\')
						sb.WriteByte(next)
					}
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				sb.WriteByte(s[i])
				i++
			}
			out = append(out, sb.String())
		case s[i] == '#':
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				return out
			}
			i += nl + 1
		default:
			i++
		}
	}
	return out
}

func unescapeTOMLBasicString(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			switch next {
			case '\\', '"':
				sb.WriteByte(next)
			case 'n':
				sb.WriteByte('\n')
			case 't':
				sb.WriteByte('\t')
			case 'r':
				sb.WriteByte('\r')
			default:
				sb.WriteByte('\\')
				sb.WriteByte(next)
			}
			i++
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func isBinaryContent(data []byte) bool {
	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	return bytes.IndexByte(sample, 0) >= 0
}

// ScanOfflineSecrets performs a pure-Go offline scan for hardcoded provider/AI API keys
// and private keys, honoring .gitleaks.toml path allowlists, symlink containment, and a 2 MiB file cap.
func ScanOfflineSecrets(targetDir string) ([]types.SecurityFinding, error) {
	if strings.TrimSpace(targetDir) == "" {
		return nil, nil
	}
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, err
	}
	rootReal, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return nil, err
	}

	var allowlist []*regexp.Regexp
	gitleaksPath := filepath.Join(absTarget, ".gitleaks.toml")
	if rawConfig, ok, readErr := readContainedFileCapped(rootReal, gitleaksPath, maxSecretScanFileBytes); readErr == nil && ok {
		allowlist = parseGitleaksAllowlistPaths(rawConfig)
	}

	isAllowlisted := func(relPath string) bool {
		slashPath := filepath.ToSlash(relPath)
		for _, re := range allowlist {
			if re.MatchString(slashPath) {
				return true
			}
		}
		return false
	}

	var findings []types.SecurityFinding
	idx := 0

	walkErr := filepath.WalkDir(absTarget, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != absTarget && skipOfflineSecretDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		if name == ".gitleaks.toml" {
			return nil
		}

		relPath := NormalizeRelativePath(path, absTarget)
		if isAllowlisted(relPath) {
			return nil
		}

		data, ok, readErr := readContainedFileCapped(rootReal, path, maxSecretScanFileBytes)
		if readErr != nil || !ok || len(data) == 0 || isBinaryContent(data) {
			return nil
		}

		scanner := bufio.NewScanner(bytes.NewReader(data))
		buf := make([]byte, 0, 64*1024)
		scanner.Buffer(buf, maxSecretScanFileBytes)
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			gcpMatchedOnLine := false
			for _, rule := range offlineSecretRules {
				if rule.isRawPEM && gcpMatchedOnLine {
					continue
				}
				matches := rule.re.FindAllString(line, -1)
				if len(matches) == 0 {
					continue
				}
				if rule.isAWSKeyID {
					nonExample := false
					for _, m := range matches {
						if m != awsDocExampleKeyID {
							nonExample = true
							break
						}
					}
					if !nonExample {
						continue
					}
				}
				if rule.isGCPKey {
					gcpMatchedOnLine = true
				}
				idx++
				findings = append(findings, types.SecurityFinding{
					ID:          fmt.Sprintf("offline-secret-%s-%d", rule.id, idx),
					Category:    types.CategorySecret,
					Tool:        "offline-secret-scanner",
					Severity:    types.SeverityCritical,
					Title:       rule.title,
					Description: fmt.Sprintf("%s detected in %s:%d.", rule.title, relPath, lineNum),
					FilePath:    relPath,
					Line:        lineNum,
					CWE:         "CWE-798",
				})
			}
		}
		return nil
	})
	if walkErr != nil {
		return findings, walkErr
	}
	return findings, nil
}
