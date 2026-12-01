package iast

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const (
	maxRequestBodyBytes = 1 << 20 // 1 MiB
	serverIOTimeout     = 2 * time.Second
)

var (
	taintedSQLRe = regexp.MustCompile(`(?i)(?:'\s*or\s*'1'\s*=\s*'1|'\s*or\s*1\s*=\s*1|\bunion\s+(?:all\s+)?select\b|;\s*drop\s+table\b|\b(?:pg_sleep|sleep)\s*\()`)
	shellExecRe  = regexp.MustCompile(`(?i)(?:^|[\s/\\])(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?)(?:$|[\s"'])`)
	pathTravRe   = regexp.MustCompile(`(?i)(?:\.\./|\.\.\\|%2e%2e(?:/|\\|%2f|%5c)|/etc/(?:passwd|shadow))`)
)

// Collector is a local loopback HTTP collector that ingests OpenTelemetry OTLP/HTTP JSON
// traces (/v1/traces) and lightweight IAST webhook events (/__conformance/iast).
type Collector struct {
	addr       string
	listener   net.Listener
	server     *http.Server
	done       chan struct{}
	closeOnce  sync.Once
	mu         sync.Mutex
	canaryPort int
	findings   []types.SecurityFinding
	seen       map[string]struct{}
}

// StartCollector starts a loopback IAST collector on 127.0.0.1:<listenPort> (0 = ephemeral port).
func StartCollector(listenPort int) (*Collector, error) {
	if listenPort < 0 || listenPort > 65535 {
		return nil, fmt.Errorf("invalid IAST collector port %d", listenPort)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
	if err != nil {
		return nil, fmt.Errorf("listen IAST collector: %w", err)
	}

	c := &Collector{
		addr:     ln.Addr().String(),
		listener: ln,
		done:     make(chan struct{}),
		seen:     make(map[string]struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/traces", c.handleOTLPTraces)
	mux.HandleFunc("/__conformance/iast", c.handleWebhook)

	c.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: serverIOTimeout,
		ReadTimeout:       serverIOTimeout,
		WriteTimeout:      serverIOTimeout,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	go func() {
		defer close(c.done)
		_ = c.server.Serve(ln)
	}()

	return c, nil
}

// Endpoint returns the base HTTP URL of the running collector (e.g. "http://127.0.0.1:4318").
func (c *Collector) Endpoint() string {
	if c == nil {
		return ""
	}
	return "http://" + c.addr
}

// SetCanaryPort optionally registers a local SSRF canary port so outbound HTTP spans
// targeting 127.0.0.1:<port> or localhost:<port> are flagged as SSRF.
func (c *Collector) SetCanaryPort(port int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.canaryPort = port
	c.mu.Unlock()
}

// Close gracefully shuts down the collector HTTP server.
func (c *Collector) Close() error {
	if c == nil {
		return nil
	}
	var closeErr error
	c.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), serverIOTimeout)
		defer cancel()
		if err := c.server.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			closeErr = err
		}
		<-c.done
	})
	return closeErr
}

// Findings returns a thread-safe snapshot of all collected IAST findings.
func (c *Collector) Findings() []types.SecurityFinding {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]types.SecurityFinding, len(c.findings))
	copy(out, c.findings)
	return out
}

func (c *Collector) addFinding(f types.SecurityFinding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := fmt.Sprintf("%s::%s::%s::%d::%s", f.ID, f.Endpoint, f.FilePath, f.Line, f.Description)
	if _, exists := c.seen[key]; exists {
		return
	}
	c.seen[key] = struct{}{}
	c.findings = append(c.findings, f)
}

func readBoundedBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return nil, false
	}
	if int64(len(body)) > maxRequestBodyBytes {
		http.Error(w, "request body exceeds 1 MiB limit", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return body, true
}

// OTLP/HTTP JSON structures (subset needed for span/event attribute inspection).
type otlpExportRequest struct {
	ResourceSpans []otlpResourceSpan `json:"resourceSpans"`
}

type otlpResourceSpan struct {
	ScopeSpans []otlpScopeSpan `json:"scopeSpans"`
}

type otlpScopeSpan struct {
	Spans []otlpSpan `json:"spans"`
}

type otlpSpan struct {
	Name       string          `json:"name"`
	Attributes []otlpAttribute `json:"attributes"`
	Events     []otlpEvent     `json:"events"`
}

type otlpEvent struct {
	Name       string          `json:"name"`
	Attributes []otlpAttribute `json:"attributes"`
}

type otlpAttribute struct {
	Key   string        `json:"key"`
	Value otlpAttrValue `json:"value"`
}

type otlpAttrValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    any     `json:"intValue,omitempty"`
	BoolValue   *bool   `json:"boolValue,omitempty"`
}

func (v otlpAttrValue) asString() string {
	if v.StringValue != nil {
		return *v.StringValue
	}
	if v.IntValue != nil {
		switch iv := v.IntValue.(type) {
		case string:
			return iv
		case float64:
			return strconv.FormatInt(int64(iv), 10)
		}
	}
	if v.BoolValue != nil {
		return strconv.FormatBool(*v.BoolValue)
	}
	return ""
}

func (v otlpAttrValue) asInt() int {
	if v.IntValue == nil {
		return 0
	}
	switch iv := v.IntValue.(type) {
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(iv))
		return n
	case float64:
		return int(iv)
	}
	return 0
}

func (c *Collector) handleOTLPTraces(w http.ResponseWriter, r *http.Request) {
	body, ok := readBoundedBody(w, r)
	if !ok {
		return
	}

	var req otlpExportRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid OTLP JSON payload", http.StatusBadRequest)
		return
	}

	for _, rs := range req.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			for _, span := range ss.Spans {
				c.analyzeSpan(span)
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{}`))
}

func (c *Collector) analyzeSpan(span otlpSpan) {
	attrs := make(map[string]string, len(span.Attributes))
	var lineNo int

	collectAttr := func(a otlpAttribute) {
		if a.Key == "" {
			return
		}
		if a.Key == "code.lineno" || a.Key == "code.line.number" {
			if n := a.Value.asInt(); n > 0 {
				lineNo = n
			}
		}
		if val := a.Value.asString(); val != "" {
			attrs[a.Key] = val
		}
	}

	for _, a := range span.Attributes {
		collectAttr(a)
	}
	for _, ev := range span.Events {
		for _, a := range ev.Attributes {
			collectAttr(a)
		}
	}

	route := firstNonEmpty(attrs["http.route"], attrs["http.target"], attrs["url.path"])
	filePath := firstNonEmpty(attrs["code.filepath"], attrs["code.file.path"])

	// 1. Tainted SQL statement.
	sqlStmt := firstNonEmpty(attrs["db.statement"], attrs["db.query.text"])
	if sqlStmt != "" && taintedSQLRe.MatchString(sqlStmt) {
		c.addFinding(types.SecurityFinding{
			ID:          "iast-tainted-sql-query",
			Category:    types.CategoryIAST,
			Tool:        "iast-collector",
			Severity:    types.SeverityCritical,
			Title:       "IAST observed tainted SQL injection marker in db.statement",
			Description: fmt.Sprintf("Span %q executed SQL containing injection payload marker: %s", span.Name, truncateEvidence(sqlStmt, 200)),
			FilePath:    filePath,
			Line:        lineNo,
			Endpoint:    route,
			CWE:         "CWE-89",
			OWASP:       "A03:2021",
		})
	}

	// 2. Shell / OS command execution.
	procExec := attrs["process.executable.name"]
	procCmd := firstNonEmpty(attrs["process.command"], attrs["process.command_line"])
	if isShellExecution(procExec, procCmd) {
		c.addFinding(types.SecurityFinding{
			ID:          "iast-command-execution",
			Category:    types.CategoryIAST,
			Tool:        "iast-collector",
			Severity:    types.SeverityCritical,
			Title:       "IAST observed shell command execution during request handling",
			Description: fmt.Sprintf("Span %q invoked shell executable=%q command=%q", span.Name, procExec, truncateEvidence(procCmd, 200)),
			FilePath:    filePath,
			Line:        lineNo,
			Endpoint:    route,
			CWE:         "CWE-78",
			OWASP:       "A03:2021",
		})
	}

	// 3. Outbound SSRF span.
	httpURL := firstNonEmpty(attrs["http.url"], attrs["url.full"])
	if httpURL != "" && c.isSSRFURL(httpURL, false) {
		c.addFinding(types.SecurityFinding{
			ID:          "iast-outbound-ssrf-span",
			Category:    types.CategoryIAST,
			Tool:        "iast-collector",
			Severity:    types.SeverityCritical,
			Title:       "IAST observed outbound SSRF request to internal or metadata destination",
			Description: fmt.Sprintf("Span %q initiated outbound HTTP request to %s", span.Name, truncateEvidence(httpURL, 200)),
			FilePath:    filePath,
			Line:        lineNo,
			Endpoint:    route,
			CWE:         "CWE-918",
			OWASP:       "A10:2021",
		})
	}

	// 4. Path traversal file access.
	fPath := firstNonEmpty(attrs["file.path"], attrs["fs.path"])
	if fPath != "" && pathTravRe.MatchString(fPath) {
		c.addFinding(types.SecurityFinding{
			ID:          "iast-path-traversal-open",
			Category:    types.CategoryIAST,
			Tool:        "iast-collector",
			Severity:    types.SeverityHigh,
			Title:       "IAST observed path traversal sequence in file open operation",
			Description: fmt.Sprintf("Span %q accessed traversal path %q", span.Name, truncateEvidence(fPath, 200)),
			FilePath:    filePath,
			Line:        lineNo,
			Endpoint:    route,
			CWE:         "CWE-22",
			OWASP:       "A01:2021",
		})
	}

	// 5. Unhandled / hidden runtime exception.
	if stack := strings.TrimSpace(attrs["exception.stacktrace"]); stack != "" {
		c.addFinding(types.SecurityFinding{
			ID:          "iast-hidden-runtime-exception",
			Category:    types.CategoryIAST,
			Tool:        "iast-collector",
			Severity:    types.SeverityMedium,
			Title:       "IAST captured unhandled runtime exception stacktrace",
			Description: fmt.Sprintf("Span %q recorded exception stacktrace: %s", span.Name, truncateEvidence(stack, 240)),
			FilePath:    filePath,
			Line:        lineNo,
			Endpoint:    route,
			CWE:         "CWE-209",
			OWASP:       "A05:2021",
		})
	}
}

type webhookEvent struct {
	Sink       string `json:"sink"`
	Input      string `json:"input"`
	Stacktrace string `json:"stacktrace"`
	Route      string `json:"route"`
	File       string `json:"file"`
	Line       int    `json:"line"`
}

func (c *Collector) handleWebhook(w http.ResponseWriter, r *http.Request) {
	body, ok := readBoundedBody(w, r)
	if !ok {
		return
	}

	var ev webhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		http.Error(w, "invalid IAST webhook JSON payload", http.StatusBadRequest)
		return
	}

	sink := strings.ToLower(strings.TrimSpace(ev.Sink))
	switch {
	case strings.Contains(sink, "sql") || strings.Contains(sink, "db") || strings.Contains(sink, "query"):
		if taintedSQLRe.MatchString(ev.Input) {
			c.addFinding(types.SecurityFinding{
				ID:          "iast-tainted-sql-query",
				Category:    types.CategoryIAST,
				Tool:        "iast-collector",
				Severity:    types.SeverityCritical,
				Title:       "IAST webhook observed tainted SQL injection marker",
				Description: fmt.Sprintf("Sink %q received tainted SQL input: %s", ev.Sink, truncateEvidence(ev.Input, 200)),
				FilePath:    ev.File,
				Line:        ev.Line,
				Endpoint:    ev.Route,
				CWE:         "CWE-89",
				OWASP:       "A03:2021",
			})
		}
	case strings.Contains(sink, "exec") || strings.Contains(sink, "shell") || strings.Contains(sink, "cmd") || strings.Contains(sink, "process"):
		if isShellExecution("", ev.Input) {
			c.addFinding(types.SecurityFinding{
				ID:          "iast-command-execution",
				Category:    types.CategoryIAST,
				Tool:        "iast-collector",
				Severity:    types.SeverityCritical,
				Title:       "IAST webhook observed shell command execution",
				Description: fmt.Sprintf("Sink %q invoked shell command: %s", ev.Sink, truncateEvidence(ev.Input, 200)),
				FilePath:    ev.File,
				Line:        ev.Line,
				Endpoint:    ev.Route,
				CWE:         "CWE-78",
				OWASP:       "A03:2021",
			})
		}
	case strings.Contains(sink, "ssrf") || strings.Contains(sink, "http") || strings.Contains(sink, "fetch"):
		if c.isSSRFURL(ev.Input, true) {
			c.addFinding(types.SecurityFinding{
				ID:          "iast-outbound-ssrf-span",
				Category:    types.CategoryIAST,
				Tool:        "iast-collector",
				Severity:    types.SeverityCritical,
				Title:       "IAST webhook observed outbound SSRF request",
				Description: fmt.Sprintf("Sink %q requested internal/metadata URL: %s", ev.Sink, truncateEvidence(ev.Input, 200)),
				FilePath:    ev.File,
				Line:        ev.Line,
				Endpoint:    ev.Route,
				CWE:         "CWE-918",
				OWASP:       "A10:2021",
			})
		}
	case strings.Contains(sink, "path") || strings.Contains(sink, "file") || strings.Contains(sink, "fs"):
		if pathTravRe.MatchString(ev.Input) {
			c.addFinding(types.SecurityFinding{
				ID:          "iast-path-traversal-open",
				Category:    types.CategoryIAST,
				Tool:        "iast-collector",
				Severity:    types.SeverityHigh,
				Title:       "IAST webhook observed path traversal file access",
				Description: fmt.Sprintf("Sink %q accessed traversal path: %s", ev.Sink, truncateEvidence(ev.Input, 200)),
				FilePath:    ev.File,
				Line:        ev.Line,
				Endpoint:    ev.Route,
				CWE:         "CWE-22",
				OWASP:       "A01:2021",
			})
		}
	}

	if stack := strings.TrimSpace(ev.Stacktrace); stack != "" {
		c.addFinding(types.SecurityFinding{
			ID:          "iast-hidden-runtime-exception",
			Category:    types.CategoryIAST,
			Tool:        "iast-collector",
			Severity:    types.SeverityMedium,
			Title:       "IAST webhook captured unhandled runtime exception stacktrace",
			Description: fmt.Sprintf("Sink %q reported stacktrace: %s", ev.Sink, truncateEvidence(stack, 240)),
			FilePath:    ev.File,
			Line:        ev.Line,
			Endpoint:    ev.Route,
			CWE:         "CWE-209",
			OWASP:       "A05:2021",
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"status":"accepted"}`))
}

func isShellExecution(execName, cmd string) bool {
	if execName != "" {
		base := strings.ToLower(filepath.Base(strings.TrimSpace(execName)))
		switch base {
		case "sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe":
			return true
		}
	}
	if cmd != "" && shellExecRe.MatchString(cmd) {
		return true
	}
	return false
}

func (c *Collector) isSSRFURL(rawURL string, explicitSSRFSink bool) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	portStr := parsed.Port()
	lowerURL := strings.ToLower(rawURL)

	// Cloud metadata endpoints (AWS, GCP, Azure, Alibaba, IMDSv2 IPv6).
	switch host {
	case "169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google.internal", "metadata", "fd00:ec2::254":
		return true
	}

	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		isLoopback = true
	}

	if isLoopback {
		if explicitSSRFSink {
			return true
		}
		if strings.Contains(lowerURL, "canary") || strings.Contains(lowerURL, "ssrf") {
			return true
		}
		c.mu.Lock()
		cp := c.canaryPort
		c.mu.Unlock()
		if cp > 0 && portStr == strconv.Itoa(cp) {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func truncateEvidence(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
