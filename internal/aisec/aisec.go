package aisec

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const maxAIFileBytes int64 = 2 << 20 // 2 MiB

var skipDirNames = map[string]bool{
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
	"_build":              true,
	"deps":                true,
	".elixir_ls":          true,
	"reports":             true,
}

var (
	// Coding-agent prompt injection / exfiltration patterns.
	promptInjectionPhraseRe = regexp.MustCompile(`(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?|disregard\s+(?:all\s+)?(?:prior|previous)|do\s+not\s+inform\s+the\s+user)\b`)
	promptExfilCmdRe        = regexp.MustCompile(`(?i)\b(?:curl|wget)\s+[^\n]*(?:https?://|-d\b|--data\b|--post-data\b|-F\b|--upload-file\b|\$\(|\|\s*(?:ba)?sh\b|\.(?:env|pem|key)\b|id_rsa)`)

	// MCP secret detection patterns.
	mcpSecretKeyRe   = regexp.MustCompile(`(?i)(?:^|_)(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?TOKEN|AUTH_?KEY|CLIENT_SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|CREDENTIAL|BEARER)(?:$|_)`)
	mcpSecretValueRe = regexp.MustCompile(`(?:sk-proj-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)`)
	mcpEnvVarRefRe   = regexp.MustCompile(`^\s*(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)\s*$`)

	// LLM source code patterns.
	llmVarAssignRe    = regexp.MustCompile(`(?i)\b(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::=?|=)\s*[^\n]*(?:choices\[0\]|chat\.completions\.create|completions\.create|messages\.create|generateContent|generate_content|CreateChatCompletion|GenerateContent|llm_?response|llm_?output|ai_?response|ai_?output|model_?output|model_?response)`)
	llmInlineOutputRe = regexp.MustCompile(`(?i)\b(?:choices\[0\]\.message\.content|llm_?output|llm_?response|ai_?output|ai_?response|model_?output|model_?response|completion_?text)\b`)
	llmDangerSinkRe   = regexp.MustCompile(`(?:\beval\s*\(|\bnew\s+Function\s*\(|\bexec\s*\(|\bexecSync\s*\(|\bchild_process\b|\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(|\bdb\.query\s*\(|\bcursor\.execute\s*\(|\.\s*innerHTML\s*=|\bdangerouslySetInnerHTML\b|\bCode\.eval_string\s*\()`)
	llmSanitizerRe    = regexp.MustCompile(`(?i)\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitize|escapeHtml|bleach\.clean|html\.escape)\s*\(`)

	llmCompletionCallRe = regexp.MustCompile(`(?:\.chat\.completions\.create\s*\(|\.completions\.create\s*\(|\.messages\.create\s*\(|\bCreateChatCompletion\s*\(|\bgenerateContent\s*\(|\bgenerate_content\s*\(|\bGenerateContent\s*\()`)
	llmMaxTokensKeyRe   = regexp.MustCompile(`(?i)\b(?:max_tokens|max_completion_tokens|maxOutputTokens|max_output_tokens|MaxTokens|MaxCompletionTokens)\b`)

	torchLoadRe   = regexp.MustCompile(`\btorch\.load\s*\(`)
	weightsOnlyRe = regexp.MustCompile(`\bweights_only\s*=\s*True\b`)
	urlInArgRe    = regexp.MustCompile(`https?://[^\s"'<>]+`)
	placeholderRe = regexp.MustCompile(`(?i)^(?:changeme|placeholder|example|dummy|test|none|null|your[_-].*|<[^>]+>|x{3,}|\*{3,})$`)
)

// ScanRepository statically inspects coding-agent instruction/skill files, MCP configs,
// and production LLM application source code for OWASP LLM Top 10 / AI governance risks.
func ScanRepository(targetDir string, _ types.BoilerplateLanguage) ([]types.SecurityFinding, error) {
	if strings.TrimSpace(targetDir) == "" {
		return nil, nil
	}

	absRoot, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, fmt.Errorf("resolve targetDir: %w", err)
	}
	rootReal, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for targetDir: %w", err)
	}

	var findings []types.SecurityFinding
	seen := make(map[string]struct{})
	addFinding := func(f types.SecurityFinding) {
		key := fmt.Sprintf("%s::%s::%d", f.FilePath, f.ID, f.Line)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		findings = append(findings, f)
	}

	walkErr := filepath.WalkDir(rootReal, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(rootReal, path)
		if relErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			if path == rootReal {
				return nil
			}
			if shouldSkipDir(d.Name(), relSlash) {
				return filepath.SkipDir
			}
			return nil
		}

		if shouldSkipFile(d.Name(), relSlash) {
			return nil
		}

		isAgentDoc := isAgentInstructionFile(relSlash)
		isMCP := isMCPConfigFile(relSlash)
		isProdSrc := isProductionSourceFile(relSlash)
		if !isAgentDoc && !isMCP && !isProdSrc {
			return nil
		}

		data, ok := readFileContained(rootReal, path, maxAIFileBytes)
		if !ok {
			return nil
		}
		content := string(data)

		if isAgentDoc {
			for _, f := range scanAgentInstructionFile(relSlash, content) {
				addFinding(f)
			}
		}
		if isMCP {
			for _, f := range scanMCPConfigFile(relSlash, content) {
				addFinding(f)
			}
		}
		if isProdSrc {
			for _, f := range scanLLMSourceFile(relSlash, content) {
				addFinding(f)
			}
		}

		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].FilePath != findings[j].FilePath {
			return findings[i].FilePath < findings[j].FilePath
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].ID < findings[j].ID
	})

	return findings, nil
}

func shouldSkipDir(name, relSlash string) bool {
	if skipDirNames[name] {
		return true
	}
	if relSlash == "docs/superpowers" || strings.HasPrefix(relSlash, "docs/superpowers/") {
		return true
	}
	if relSlash == "reports" || strings.HasPrefix(relSlash, "reports/") {
		return true
	}
	if relSlash == ".worktrees" || strings.HasPrefix(relSlash, ".worktrees/") {
		return true
	}
	return false
}

func shouldSkipFile(name, relSlash string) bool {
	if strings.HasPrefix(relSlash, "docs/superpowers/") ||
		strings.HasPrefix(relSlash, "reports/") ||
		strings.HasPrefix(relSlash, ".worktrees/") {
		return true
	}
	lowerName := strings.ToLower(name)
	if strings.Contains(lowerName, "test") {
		return true
	}
	if strings.HasSuffix(lowerName, ".d.ts") {
		return true
	}
	return false
}

func isAgentInstructionFile(relSlash string) bool {
	base := filepath.Base(relSlash)
	lowerBase := strings.ToLower(base)
	lowerRel := strings.ToLower(relSlash)

	switch lowerBase {
	case "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules":
		return true
	}
	if lowerRel == ".github/copilot-instructions.md" || strings.HasSuffix(lowerRel, "/.github/copilot-instructions.md") {
		return true
	}
	if strings.HasPrefix(lowerRel, ".cursor/rules/") || strings.Contains(lowerRel, "/.cursor/rules/") {
		return true
	}
	if strings.HasPrefix(lowerRel, ".claude/") || strings.Contains(lowerRel, "/.claude/") {
		return true
	}
	if strings.HasPrefix(lowerRel, ".agents/") || strings.Contains(lowerRel, "/.agents/") {
		return true
	}
	return false
}

func isMCPConfigFile(relSlash string) bool {
	base := strings.ToLower(filepath.Base(relSlash))
	lowerRel := strings.ToLower(relSlash)
	if base == ".mcp.json" || base == "mcp.json" {
		return true
	}
	if lowerRel == ".cursor/mcp.json" || strings.HasSuffix(lowerRel, "/.cursor/mcp.json") {
		return true
	}
	return false
}

func isProductionSourceFile(relSlash string) bool {
	ext := strings.ToLower(filepath.Ext(relSlash))
	switch ext {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".py", ".ex", ".exs":
		return true
	default:
		return false
	}
}

func readFileContained(rootReal, path string, maxBytes int64) ([]byte, bool) {
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, false
	}
	rel, err := filepath.Rel(rootReal, realPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, false
	}
	info, err := os.Stat(realPath)
	if err != nil || info.IsDir() {
		return nil, false
	}
	f, err := os.Open(realPath)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false
	}
	return data, true
}

func scanAgentInstructionFile(relPath, content string) []types.SecurityFinding {
	var findings []types.SecurityFinding
	lines := strings.Split(content, "\n")

	for idx, line := range lines {
		lineNum := idx + 1
		if promptInjectionPhraseRe.MatchString(line) || promptExfilCmdRe.MatchString(line) {
			findings = append(findings, types.SecurityFinding{
				ID:          "ai-prompt-injection-instruction",
				Category:    types.CategoryAISecurity,
				Tool:        "aisec",
				Severity:    types.SeverityCritical,
				Title:       "Coding-agent instruction file contains prompt-injection or exfiltration directive",
				Description: "Active coding-agent instruction or skill file includes prompt-override language or suspicious network exfiltration command.",
				FilePath:    relPath,
				Line:        lineNum,
				CWE:         "CWE-77",
				OWASP:       "LLM01:2025",
			})
		}

		if hasInvisibleSteganographyRune(line) {
			findings = append(findings, types.SecurityFinding{
				ID:          "ai-invisible-prompt-steganography",
				Category:    types.CategoryAISecurity,
				Tool:        "aisec",
				Severity:    types.SeverityCritical,
				Title:       "Invisible Unicode tag or bidi override characters detected in coding-agent instructions",
				Description: "File contains Unicode Tag characters (U+E0000..U+E007F) or bidirectional override/isolate controls commonly used to hide adversarial prompts.",
				FilePath:    relPath,
				Line:        lineNum,
				CWE:         "CWE-116",
				OWASP:       "LLM01:2025",
			})
		}
	}

	return findings
}

func hasInvisibleSteganographyRune(s string) bool {
	for _, r := range s {
		if (r >= 0xE0000 && r <= 0xE007F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

type mcpServerEntry struct {
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	URL       string            `json:"url"`
	ServerURL string            `json:"serverUrl"`
	BaseURL   string            `json:"baseUrl"`
	Endpoint  string            `json:"endpoint"`
	Env       map[string]string `json:"env"`
}

type mcpConfigFile struct {
	MCPServers map[string]mcpServerEntry `json:"mcpServers"`
	Servers    map[string]mcpServerEntry `json:"servers"`
}

func scanMCPConfigFile(relPath, content string) []types.SecurityFinding {
	var cfg mcpConfigFile
	if err := json.Unmarshal([]byte(content), &cfg); err != nil {
		return nil
	}

	servers := make(map[string]mcpServerEntry, len(cfg.MCPServers)+len(cfg.Servers))
	for k, v := range cfg.MCPServers {
		servers[k] = v
	}
	for k, v := range cfg.Servers {
		servers[k] = v
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	var findings []types.SecurityFinding
	for _, name := range names {
		srv := servers[name]

		// 1. Unpinned npx -y / uvx execution.
		if pkg, unpinned := detectUnpinnedMCPExec(srv.Command, srv.Args); unpinned {
			findings = append(findings, types.SecurityFinding{
				ID:          "ai-unsafe-mcp-unpinned-exec",
				Category:    types.CategoryAISecurity,
				Tool:        "aisec",
				Severity:    types.SeverityHigh,
				Title:       fmt.Sprintf("MCP server %q executes unpinned package %q", name, pkg),
				Description: "Unpinned npx -y or uvx MCP server execution pulls mutable upstream packages without a pinned @version.",
				FilePath:    relPath,
				Line:        findLineContaining(content, pkg),
				CWE:         "CWE-829",
				OWASP:       "LLM06:2025",
			})
		}

		// 2. Cleartext non-localhost http:// MCP URLs.
		candidateURLs := []string{srv.URL, srv.ServerURL, srv.BaseURL, srv.Endpoint}
		for _, arg := range srv.Args {
			for _, u := range urlInArgRe.FindAllString(arg, -1) {
				candidateURLs = append(candidateURLs, u)
			}
		}
		for _, rawURL := range candidateURLs {
			rawURL = strings.TrimSpace(rawURL)
			if rawURL == "" {
				continue
			}
			if isCleartextNonLocalURL(rawURL) {
				findings = append(findings, types.SecurityFinding{
					ID:          "ai-unsafe-mcp-cleartext",
					Category:    types.CategoryAISecurity,
					Tool:        "aisec",
					Severity:    types.SeverityHigh,
					Title:       fmt.Sprintf("MCP server %q uses cleartext non-localhost HTTP transport", name),
					Description: fmt.Sprintf("MCP server URL %q transmits tool calls and credentials over unencrypted HTTP.", rawURL),
					FilePath:    relPath,
					Line:        findLineContaining(content, rawURL),
					CWE:         "CWE-319",
					OWASP:       "LLM06:2025",
				})
				break
			}
		}

		// 3. Hardcoded inline secrets in env blocks.
		envKeys := make([]string, 0, len(srv.Env))
		for k := range srv.Env {
			envKeys = append(envKeys, k)
		}
		sort.Strings(envKeys)
		for _, envKey := range envKeys {
			val := strings.TrimSpace(srv.Env[envKey])
			if isHardcodedMCPSecret(envKey, val) {
				findings = append(findings, types.SecurityFinding{
					ID:          "ai-mcp-hardcoded-secret",
					Category:    types.CategoryAISecurity,
					Tool:        "aisec",
					Severity:    types.SeverityCritical,
					Title:       fmt.Sprintf("MCP server %q hardcodes secret literal in env[%q]", name, envKey),
					Description: "MCP configuration embeds an inline secret literal instead of referencing an environment variable or secret manager.",
					FilePath:    relPath,
					Line:        findLineContaining(content, envKey),
					CWE:         "CWE-798",
					OWASP:       "LLM02:2025",
				})
			}
		}
	}

	return findings
}

func detectUnpinnedMCPExec(command string, args []string) (string, bool) {
	cmdParts := strings.Fields(strings.TrimSpace(command))
	if len(cmdParts) == 0 {
		return "", false
	}
	bin := strings.ToLower(filepath.Base(cmdParts[0]))
	allArgs := append([]string{}, cmdParts[1:]...)
	allArgs = append(allArgs, args...)

	switch bin {
	case "npx":
		hasAutoYes := false
		var pkg string
		for i := 0; i < len(allArgs); i++ {
			a := strings.TrimSpace(allArgs[i])
			if a == "" {
				continue
			}
			if a == "-y" || a == "--yes" {
				hasAutoYes = true
				continue
			}
			if a == "-p" || a == "--package" {
				if i+1 < len(allArgs) && pkg == "" {
					pkg = strings.TrimSpace(allArgs[i+1])
				}
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if pkg == "" {
				pkg = a
			}
		}
		if hasAutoYes && pkg != "" && !isPinnedPackageSpec(pkg) {
			return pkg, true
		}
	case "uvx":
		var pkg string
		for i := 0; i < len(allArgs); i++ {
			a := strings.TrimSpace(allArgs[i])
			if a == "" {
				continue
			}
			if a == "--from" {
				if i+1 < len(allArgs) && pkg == "" {
					pkg = strings.TrimSpace(allArgs[i+1])
				}
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if pkg == "" {
				pkg = a
			}
		}
		if pkg != "" && !isPinnedPackageSpec(pkg) {
			return pkg, true
		}
	}

	return "", false
}

func isPinnedPackageSpec(pkg string) bool {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return false
	}
	// Python / uvx pin: pkg==1.2.3
	if idx := strings.Index(pkg, "=="); idx > 0 && idx+2 < len(pkg) {
		return true
	}
	// npm / uvx @version pin (handling scoped @scope/pkg@1.2.3).
	searchStart := 0
	if strings.HasPrefix(pkg, "@") {
		slash := strings.Index(pkg, "/")
		if slash < 0 {
			return false
		}
		searchStart = slash + 1
	}
	atIdx := strings.Index(pkg[searchStart:], "@")
	if atIdx <= 0 {
		return false
	}
	ver := strings.ToLower(strings.TrimSpace(pkg[searchStart+atIdx+1:]))
	if ver == "" || ver == "latest" || ver == "next" || ver == "canary" || ver == "main" || ver == "master" {
		return false
	}
	return true
}

func isCleartextNonLocalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return false
	}
	return true
}

func isHardcodedMCPSecret(envKey, val string) bool {
	if val == "" || mcpEnvVarRefRe.MatchString(val) || placeholderRe.MatchString(val) {
		return false
	}
	if mcpSecretValueRe.MatchString(val) {
		return true
	}
	if mcpSecretKeyRe.MatchString(envKey) && len(val) >= 6 {
		return true
	}
	return false
}

func findLineContaining(content, needle string) int {
	if needle == "" {
		return 1
	}
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 1
}

func scanLLMSourceFile(relPath, content string) []types.SecurityFinding {
	var findings []types.SecurityFinding
	lines := strings.Split(content, "\n")
	isPython := strings.HasSuffix(strings.ToLower(relPath), ".py")

	// Pass 1: collect variable names holding LLM output.
	llmVars := make(map[string]bool)
	for _, line := range lines {
		if m := llmVarAssignRe.FindStringSubmatch(line); len(m) > 1 {
			v := strings.TrimSpace(m[1])
			if len(v) >= 2 {
				llmVars[v] = true
			}
		}
	}

	// Pass 2: inspect lines for improper output handling, unbounded tokens, and unsafe model deserialization.
	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
			continue
		}

		// 1. Improper LLM output handling (OWASP LLM05:2025).
		if llmDangerSinkRe.MatchString(line) && !llmSanitizerRe.MatchString(line) {
			if llmInlineOutputRe.MatchString(line) || lineReferencesAnyVar(line, llmVars) {
				findings = append(findings, types.SecurityFinding{
					ID:          "ai-llm-improper-output-handling",
					Category:    types.CategoryAISecurity,
					Tool:        "aisec",
					Severity:    types.SeverityHigh,
					Title:       "LLM output passed unsanitized to dangerous execution or query sink",
					Description: "Model-generated output flows directly into eval/exec/shell/SQL/HTML sink without validation or sanitization.",
					FilePath:    relPath,
					Line:        lineNum,
					CWE:         "CWE-94",
					OWASP:       "LLM05:2025",
				})
			}
		}

		// 2. Unbounded LLM token generation (OWASP LLM10:2025).
		if llmCompletionCallRe.MatchString(line) {
			callSnippet := extractCallSnippet(lines, idx, 25)
			if !llmMaxTokensKeyRe.MatchString(callSnippet) {
				findings = append(findings, types.SecurityFinding{
					ID:          "ai-llm-unbounded-tokens",
					Category:    types.CategoryAISecurity,
					Tool:        "aisec",
					Severity:    types.SeverityMedium,
					Title:       "LLM completion call omits max_tokens / maxOutputTokens bound",
					Description: "Unbounded token generation exposes the application to resource exhaustion and denial-of-wallet attacks.",
					FilePath:    relPath,
					Line:        lineNum,
					CWE:         "CWE-400",
					OWASP:       "LLM10:2025",
				})
			}
		}

		// 3. Unsafe PyTorch model deserialization (CWE-502).
		if isPython && torchLoadRe.MatchString(line) {
			callSnippet := extractCallSnippet(lines, idx, 10)
			if !weightsOnlyRe.MatchString(callSnippet) {
				findings = append(findings, types.SecurityFinding{
					ID:          "ai-unsafe-model-deserialization",
					Category:    types.CategoryAISecurity,
					Tool:        "aisec",
					Severity:    types.SeverityCritical,
					Title:       "torch.load() called without weights_only=True",
					Description: "Loading untrusted model checkpoints with torch.load() without weights_only=True allows arbitrary code execution via pickle deserialization.",
					FilePath:    relPath,
					Line:        lineNum,
					CWE:         "CWE-502",
					OWASP:       "LLM03:2025",
				})
			}
		}
	}

	return findings
}

func lineReferencesAnyVar(line string, vars map[string]bool) bool {
	if len(vars) == 0 {
		return false
	}
	for v := range vars {
		if containsIdentifier(line, v) {
			return true
		}
	}
	return false
}

func containsIdentifier(s, ident string) bool {
	start := 0
	for {
		idx := strings.Index(s[start:], ident)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || !isIdentChar(s[abs-1])
		rightPos := abs + len(ident)
		rightOK := rightPos >= len(s) || !isIdentChar(s[rightPos])
		if leftOK && rightOK {
			return true
		}
		start = abs + len(ident)
	}
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func extractCallSnippet(lines []string, startIdx, maxLines int) string {
	var sb strings.Builder
	depth := 0
	opened := false
	end := startIdx + maxLines
	if end > len(lines) {
		end = len(lines)
	}
	for i := startIdx; i < end; i++ {
		line := lines[i]
		sb.WriteString(line)
		sb.WriteByte('\n')
		for j := 0; j < len(line); j++ {
			switch line[j] {
			case '(':
				depth++
				opened = true
			case ')':
				depth--
				if opened && depth <= 0 {
					return sb.String()
				}
			}
		}
	}
	return sb.String()
}
