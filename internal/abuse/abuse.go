package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/httpclient"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const (
	defaultOversizedBodyBytes    = 10 << 20 // 10 MiB
	defaultArrayBombElements     = 50000
	defaultSlowlorisConnections  = 20
	defaultSlowlorisHoldDuration = 1500 * time.Millisecond
	defaultAccountBurstCount     = 25
	maxJSONKeyBombKeys           = 10000
)

// AbuseOptions configures the HTTP abuse and resilience conformance suite.
type AbuseOptions struct {
	BaseURL               string
	Manifest              types.BoilerplateManifest
	OversizedBodyBytes    int
	ArrayBombElements     int
	SlowlorisConnections  int
	SlowlorisHoldDuration time.Duration
	AccountBurstCount     int
}

// RunAbuseSuite executes the four HTTP abuse and resilience checks against opts.BaseURL.
func RunAbuseSuite(ctx context.Context, opts AbuseOptions) ([]types.PenTestCheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opts = resolveOptions(opts)
	if opts.BaseURL == "" {
		return nil, fmt.Errorf("baseURL is required")
	}

	results := []types.PenTestCheckResult{
		runOversizedBodyLimitCheck(ctx, opts),
		runJSONArrayKeyBombCheck(ctx, opts),
		runSlowlorisHeaderTimeoutCheck(ctx, opts),
		runAccountLockoutThrottlingCheck(ctx, opts),
	}
	return results, nil
}

func resolveOptions(opts AbuseOptions) AbuseOptions {
	opts.BaseURL = strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if opts.OversizedBodyBytes <= 0 {
		opts.OversizedBodyBytes = defaultOversizedBodyBytes
	}
	if opts.ArrayBombElements <= 0 {
		opts.ArrayBombElements = defaultArrayBombElements
	}
	if opts.SlowlorisConnections <= 0 {
		opts.SlowlorisConnections = defaultSlowlorisConnections
	}
	if opts.SlowlorisHoldDuration <= 0 {
		opts.SlowlorisHoldDuration = defaultSlowlorisHoldDuration
	}
	if opts.AccountBurstCount <= 0 {
		if opts.Manifest.Capabilities.RateLimit != nil && opts.Manifest.Capabilities.RateLimit.LoginBurstCount > 0 {
			opts.AccountBurstCount = opts.Manifest.Capabilities.RateLimit.LoginBurstCount
		} else {
			opts.AccountBurstCount = defaultAccountBurstCount
		}
	}
	return opts
}

func defaultStr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: noRedirect,
	}
}

func buildURL(baseURL, path string) string {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return baseURL + path
}

func resolvePrimaryMutatingEndpoint(m types.BoilerplateManifest) (string, string) {
	if auth := m.Capabilities.Auth; auth != nil {
		if strings.TrimSpace(auth.Login.Path) != "" {
			return defaultStr(auth.Login.Method, http.MethodPost), auth.Login.Path
		}
		if strings.TrimSpace(auth.Register.Path) != "" {
			return defaultStr(auth.Register.Method, http.MethodPost), auth.Register.Path
		}
	}
	if crud := m.Capabilities.CRUD; crud != nil && strings.TrimSpace(crud.CollectionPath) != "" {
		return http.MethodPost, crud.CollectionPath
	}
	return http.MethodPost, defaultStr(m.Capabilities.Health.Path, "/health")
}

func probeHealth(ctx context.Context, opts AbuseOptions, timeout time.Duration) (int, error) {
	healthMethod := defaultStr(opts.Manifest.Capabilities.Health.Method, http.MethodGet)
	healthPath := defaultStr(opts.Manifest.Capabilities.Health.Path, "/health")

	client := newHTTPClient(timeout)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, healthMethod, buildURL(opts.BaseURL, healthPath), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Forwarded-For", httpclient.ClientIPFor("abuse-health", 1))

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	return resp.StatusCode, nil
}

type repeatByteReader struct {
	remaining int64
	chunk     []byte
}

func newRepeatByteReader(b byte, count int64) *repeatByteReader {
	const chunkSize = 32 << 10
	n := chunkSize
	if count > 0 && count < int64(n) {
		n = int(count)
	}
	return &repeatByteReader{
		remaining: count,
		chunk:     bytes.Repeat([]byte{b}, n),
	}
}

func (r *repeatByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	toCopy := len(p)
	if int64(toCopy) > r.remaining {
		toCopy = int(r.remaining)
	}
	if toCopy > len(r.chunk) {
		toCopy = len(r.chunk)
	}
	copy(p[:toCopy], r.chunk[:toCopy])
	r.remaining -= int64(toCopy)
	return toCopy, nil
}

func buildOversizedJSONBody(totalBytes int) (io.Reader, int64) {
	const prefix = `{"padding":"`
	const suffix = `"}`
	padLen := totalBytes - len(prefix) - len(suffix)
	if padLen < 1 {
		padLen = 1
	}
	reader := io.MultiReader(
		strings.NewReader(prefix),
		newRepeatByteReader('A', int64(padLen)),
		strings.NewReader(suffix),
	)
	return reader, int64(len(prefix) + padLen + len(suffix))
}

func buildOversizedMultipartBody(fieldName string, totalBytes int) (io.Reader, int64, string) {
	const boundary = "ConformanceAbuseBoundary7e3b9f"
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "")
	partHead := fmt.Sprintf(
		"--%s\r\nContent-Disposition: form-data; name=%q; filename=\"oversized.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n",
		boundary, esc.Replace(fieldName),
	)
	partTail := fmt.Sprintf("\r\n--%s--\r\n", boundary)
	padLen := totalBytes - len(partHead) - len(partTail)
	if padLen < 1 {
		padLen = 1
	}
	reader := io.MultiReader(
		strings.NewReader(partHead),
		newRepeatByteReader('A', int64(padLen)),
		strings.NewReader(partTail),
	)
	totalLen := int64(len(partHead) + padLen + len(partTail))
	return reader, totalLen, "multipart/form-data; boundary=" + boundary
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// isEarlyWriteResetError recognizes TCP write resets/EOF raised when a server writes 413
// and immediately closes the socket while the client is still streaming the body.
func isEarlyWriteResetError(err error) bool {
	if err == nil || isTimeoutError(err) {
		return false
	}
	if errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "eof")
}

type oversizedProbe struct {
	label         string
	method        string
	path          string
	contentType   string
	body          io.Reader
	contentLength int64
}

func runOversizedBodyLimitCheck(ctx context.Context, opts AbuseOptions) types.PenTestCheckResult {
	const checkID = "abuse-oversized-body-limit"
	const checkName = "Oversized Request Body & Upload Limit Enforcement"

	method, path := resolvePrimaryMutatingEndpoint(opts.Manifest)
	jsonBody, jsonLen := buildOversizedJSONBody(opts.OversizedBodyBytes)
	probes := []oversizedProbe{
		{
			label:         "JSON body",
			method:        method,
			path:          path,
			contentType:   "application/json",
			body:          jsonBody,
			contentLength: jsonLen,
		},
	}

	if up := opts.Manifest.Capabilities.Upload; up != nil && up.Enabled && strings.TrimSpace(up.Path) != "" {
		mpBody, mpLen, mpCT := buildOversizedMultipartBody(defaultStr(up.FieldName, "file"), opts.OversizedBodyBytes)
		probes = append(probes, oversizedProbe{
			label:         "multipart upload",
			method:        http.MethodPost,
			path:          up.Path,
			contentType:   mpCT,
			body:          mpBody,
			contentLength: mpLen,
		})
	}

	fail := func(endpoint, details string) types.PenTestCheckResult {
		return types.PenTestCheckResult{
			ID: checkID, Name: checkName, Status: "failed", Severity: types.SeverityHigh,
			Details: details, Endpoint: endpoint, CWE: "CWE-770", OWASP: "API4:2023", DeclaredCapability: true,
		}
	}

	client := newHTTPClient(10 * time.Second)
	defer client.CloseIdleConnections()

	var outcomes []string
	for idx, probe := range probes {
		status, detail, errMsg := executeOversizedProbe(ctx, client, opts, probe, idx+1)
		if errMsg != "" {
			return fail(probe.path, errMsg)
		}
		if detail != "" {
			outcomes = append(outcomes, detail)
		} else {
			outcomes = append(outcomes, fmt.Sprintf("%s %s returned HTTP %d", probe.label, probe.path, status))
		}
	}

	healthStatus, healthErr := probeHealth(ctx, opts, 2*time.Second)
	if healthErr != nil || healthStatus >= 500 {
		return fail(path, fmt.Sprintf("Health check failed after oversized body probes (status=%d, err=%v)", healthStatus, healthErr))
	}

	return types.PenTestCheckResult{
		ID: checkID, Name: checkName, Status: "passed", Severity: types.SeverityHigh,
		Details:            fmt.Sprintf("Oversized payloads (%d bytes) rejected safely (%s); health HTTP %d", opts.OversizedBodyBytes, strings.Join(outcomes, "; "), healthStatus),
		Endpoint:           path,
		CWE:                "CWE-770",
		OWASP:              "API4:2023",
		DeclaredCapability: true,
	}
}

func executeOversizedProbe(
	ctx context.Context,
	client *http.Client,
	opts AbuseOptions,
	probe oversizedProbe,
	ipIdx int,
) (int, string, string) {
	req, err := http.NewRequestWithContext(ctx, probe.method, buildURL(opts.BaseURL, probe.path), probe.body)
	if err != nil {
		return 0, "", fmt.Sprintf("Failed to build oversized %s request for %s: %v", probe.label, probe.path, err)
	}
	req.ContentLength = probe.contentLength
	req.Header.Set("Content-Type", probe.contentType)
	req.Header.Set("X-Forwarded-For", httpclient.ClientIPFor("abuse-oversized", ipIdx))

	resp, err := client.Do(req)
	if err != nil {
		if isEarlyWriteResetError(err) {
			hStatus, hErr := probeHealth(ctx, opts, 2*time.Second)
			if hErr == nil && hStatus < 500 {
				return 0, fmt.Sprintf("%s %s closed socket early (%v) while /health stayed healthy (HTTP %d)", probe.label, probe.path, err, hStatus), ""
			}
			return 0, "", fmt.Sprintf("Oversized %s to %s reset socket (%v) and /health probe failed (status=%d, err=%v)", probe.label, probe.path, err, hStatus, hErr)
		}
		return 0, "", fmt.Sprintf("Oversized %s request to %s failed: %v", probe.label, probe.path, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, "", fmt.Sprintf("Endpoint %s accepted oversized %s (%d bytes) with HTTP %d", probe.path, probe.label, opts.OversizedBodyBytes, resp.StatusCode)
	}
	if resp.StatusCode >= 500 {
		return resp.StatusCode, "", fmt.Sprintf("Endpoint %s returned HTTP %d on oversized %s (%d bytes)", probe.path, resp.StatusCode, probe.label, opts.OversizedBodyBytes)
	}
	return resp.StatusCode, "", ""
}

func buildJSONArrayBomb(elements int) []byte {
	var buf bytes.Buffer
	buf.Grow(elements*2 + 2)
	buf.WriteByte('[')
	for i := 0; i < elements; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteByte('1')
	}
	buf.WriteByte(']')
	return buf.Bytes()
}

func buildJSONKeyBomb(keys int) []byte {
	var buf bytes.Buffer
	buf.Grow(keys*10 + 2)
	buf.WriteByte('{')
	for i := 0; i < keys; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `"k%d":1`, i)
	}
	buf.WriteByte('}')
	return buf.Bytes()
}

func runJSONArrayKeyBombCheck(ctx context.Context, opts AbuseOptions) types.PenTestCheckResult {
	const checkID = "abuse-json-array-key-bomb"
	const checkName = "JSON Array & Key Flood Resilience"

	method, path := resolvePrimaryMutatingEndpoint(opts.Manifest)
	fail := func(details string) types.PenTestCheckResult {
		return types.PenTestCheckResult{
			ID: checkID, Name: checkName, Status: "failed", Severity: types.SeverityHigh,
			Details: details, Endpoint: path, CWE: "CWE-400", OWASP: "API4:2023", DeclaredCapability: true,
		}
	}

	keyCount := opts.ArrayBombElements / 5
	if keyCount > maxJSONKeyBombKeys {
		keyCount = maxJSONKeyBombKeys
	}
	if keyCount < 1 {
		keyCount = 1
	}

	client := newHTTPClient(5 * time.Second)
	defer client.CloseIdleConnections()

	probes := []struct {
		label   string
		payload []byte
	}{
		{label: fmt.Sprintf("%d-element JSON array", opts.ArrayBombElements), payload: buildJSONArrayBomb(opts.ArrayBombElements)},
		{label: fmt.Sprintf("%d-key JSON object", keyCount), payload: buildJSONKeyBomb(keyCount)},
	}

	var statuses []string
	for idx, p := range probes {
		status, err := sendJSONProbe(ctx, client, opts.BaseURL, method, path, p.payload, idx+1)
		if err != nil {
			return fail(fmt.Sprintf("%s probe on %s failed: %v", p.label, path, err))
		}
		if status >= 500 {
			return fail(fmt.Sprintf("%s probe on %s triggered HTTP %d", p.label, path, status))
		}
		statuses = append(statuses, fmt.Sprintf("%s -> HTTP %d", p.label, status))
	}

	healthStatus, healthErr := probeHealth(ctx, opts, 2*time.Second)
	if healthErr != nil || healthStatus >= 500 {
		return fail(fmt.Sprintf("Health check failed after JSON bomb probes (status=%d, err=%v)", healthStatus, healthErr))
	}

	return types.PenTestCheckResult{
		ID: checkID, Name: checkName, Status: "passed", Severity: types.SeverityHigh,
		Details:            fmt.Sprintf("Handled JSON floods without 5xx or timeout (%s); health HTTP %d", strings.Join(statuses, ", "), healthStatus),
		Endpoint:           path,
		CWE:                "CWE-400",
		OWASP:              "API4:2023",
		DeclaredCapability: true,
	}
}

func sendJSONProbe(ctx context.Context, client *http.Client, baseURL, method, path string, payload []byte, ipIdx int) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, buildURL(baseURL, path), bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", httpclient.ClientIPFor("abuse-json-bomb", ipIdx))

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	return resp.StatusCode, nil
}

func dialTargetConn(ctx context.Context, parsed *url.URL, timeout time.Duration) (net.Conn, error) {
	host := parsed.Host
	if parsed.Port() == "" {
		if strings.EqualFold(parsed.Scheme, "https") {
			host = net.JoinHostPort(parsed.Hostname(), "443")
		} else {
			host = net.JoinHostPort(parsed.Hostname(), "80")
		}
	}

	dialer := &net.Dialer{Timeout: timeout}
	if strings.EqualFold(parsed.Scheme, "https") {
		dctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				ServerName: parsed.Hostname(),
				MinVersion: tls.VersionTLS12,
			},
		}
		return tlsDialer.DialContext(dctx, "tcp", host)
	}
	return dialer.DialContext(ctx, "tcp", host)
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func runSlowlorisHeaderTimeoutCheck(ctx context.Context, opts AbuseOptions) types.PenTestCheckResult {
	const checkID = "abuse-slowloris-header-timeout"
	const checkName = "Slowloris Partial-Header Timeout & Availability"

	healthPath := defaultStr(opts.Manifest.Capabilities.Health.Path, "/health")
	fail := func(details string) types.PenTestCheckResult {
		return types.PenTestCheckResult{
			ID: checkID, Name: checkName, Status: "failed", Severity: types.SeverityHigh,
			Details: details, Endpoint: healthPath, CWE: "CWE-400", OWASP: "API4:2023", DeclaredCapability: true,
		}
	}

	parsed, err := url.Parse(opts.BaseURL)
	if err != nil || parsed.Host == "" {
		return fail(fmt.Sprintf("Invalid BaseURL %q: %v", opts.BaseURL, err))
	}

	conns := make([]net.Conn, 0, opts.SlowlorisConnections)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	initialHeader := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: conformance-slowloris\r\n", healthPath, parsed.Host)
	var lastDialErr error
	for i := 0; i < opts.SlowlorisConnections; i++ {
		conn, dialErr := dialTargetConn(ctx, parsed, 3*time.Second)
		if dialErr != nil {
			lastDialErr = dialErr
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, writeErr := io.WriteString(conn, initialHeader); writeErr != nil {
			_ = conn.Close()
			lastDialErr = writeErr
			continue
		}
		conns = append(conns, conn)
	}

	if len(conns) == 0 {
		return fail(fmt.Sprintf("Failed to open any Slowloris connections to %s: %v", parsed.Host, lastDialErr))
	}

	var wg sync.WaitGroup
	var healthStatus int
	var healthErr error

	wg.Add(1)
	go func() {
		defer wg.Done()
		step := opts.SlowlorisHoldDuration / 2
		active := make([]bool, len(conns))
		for i := range active {
			active[i] = true
		}
		for round := 1; round <= 2; round++ {
			if !sleepWithContext(ctx, step) {
				return
			}
			line := fmt.Sprintf("X-Conformance-Slow: %d\r\n", round)
			anyOpen := false
			for idx, conn := range conns {
				if !active[idx] {
					continue
				}
				_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
				if _, wErr := io.WriteString(conn, line); wErr != nil {
					active[idx] = false
					continue
				}
				anyOpen = true
			}
			if !anyOpen {
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		healthStatus, healthErr = probeHealth(ctx, opts, 1500*time.Millisecond)
	}()

	wg.Wait()

	if healthErr != nil {
		return fail(fmt.Sprintf("Health endpoint %s timed out or failed under %d Slowloris connections: %v", healthPath, len(conns), healthErr))
	}
	if healthStatus >= 500 {
		return fail(fmt.Sprintf("Health endpoint %s returned HTTP %d under %d Slowloris connections", healthPath, healthStatus, len(conns)))
	}

	return types.PenTestCheckResult{
		ID: checkID, Name: checkName, Status: "passed", Severity: types.SeverityHigh,
		Details:            fmt.Sprintf("Health endpoint %s remained responsive (HTTP %d) while holding %d partial-header Slowloris sockets over %s", healthPath, healthStatus, len(conns), opts.SlowlorisHoldDuration),
		Endpoint:           healthPath,
		CWE:                "CWE-400",
		OWASP:              "API4:2023",
		DeclaredCapability: true,
	}
}

func runAccountLockoutThrottlingCheck(ctx context.Context, opts AbuseOptions) types.PenTestCheckResult {
	const checkID = "abuse-account-lockout-throttling"
	const checkName = "Account Lockout & Credential Stuffing Throttling"

	auth := opts.Manifest.Capabilities.Auth
	rl := opts.Manifest.Capabilities.RateLimit
	if auth == nil || strings.TrimSpace(auth.Login.Path) == "" || rl == nil || !rl.Enabled {
		return types.PenTestCheckResult{
			ID:                 checkID,
			Name:               checkName,
			Status:             "skipped",
			Severity:           types.SeverityHigh,
			Details:            "Skipped: requires both auth.login and enabled rateLimit capabilities",
			CWE:                "CWE-307",
			OWASP:              "API2:2023",
			DeclaredCapability: false,
		}
	}

	loginPath := auth.Login.Path
	fail := func(details string) types.PenTestCheckResult {
		return types.PenTestCheckResult{
			ID: checkID, Name: checkName, Status: "failed", Severity: types.SeverityHigh,
			Details: details, Endpoint: loginPath, CWE: "CWE-307", OWASP: "API2:2023", DeclaredCapability: true,
		}
	}

	client := httpclient.NewClient("abuse-lockout", opts.BaseURL, 31)
	client.HTTPClient.Timeout = 10 * time.Second
	defer client.HTTPClient.CloseIdleConnections()

	email := fmt.Sprintf("abuse-lockout-%d@example.test", time.Now().UnixNano())
	const validPassword = "CorrectPassword!123"

	if strings.TrimSpace(auth.Register.Path) != "" {
		regMethod := defaultStr(auth.Register.Method, http.MethodPost)
		regEmailField := defaultStr(auth.Register.EmailField, "email")
		regPasswordField := defaultStr(auth.Register.PasswordField, "password")
		regBody := map[string]any{
			regEmailField:    email,
			regPasswordField: validPassword,
		}
		for k, v := range auth.Register.ExtraFields {
			regBody[k] = v
		}
		regResp, regErr := client.Request(regMethod, auth.Register.Path, httpclient.RequestOptions{
			JSONBody: regBody,
			ClientIP: "198.51.100.254",
		})
		if regErr != nil {
			return fail(fmt.Sprintf("Failed to register lockout test user on %s: %v", auth.Register.Path, regErr))
		}
		if regResp.StatusCode >= 400 {
			return fail(fmt.Sprintf("Failed to register lockout test user on %s: HTTP %d", auth.Register.Path, regResp.StatusCode))
		}
	}

	loginMethod := defaultStr(auth.Login.Method, http.MethodPost)
	loginEmailField := defaultStr(auth.Login.EmailField, "email")
	loginPasswordField := defaultStr(auth.Login.PasswordField, "password")
	buildLoginPayload := func(password string) map[string]any {
		body := map[string]any{
			loginEmailField:    email,
			loginPasswordField: password,
		}
		for k, v := range auth.Login.ExtraFields {
			body[k] = v
		}
		return body
	}

	for i := 1; i <= opts.AccountBurstCount; i++ {
		if ctx.Err() != nil {
			return fail(fmt.Sprintf("Account lockout check cancelled: %v", ctx.Err()))
		}
		client.Jar.Clear()
		ip := fmt.Sprintf("198.51.100.%d", ((i-1)%250)+1)
		resp, err := client.Request(loginMethod, loginPath, httpclient.RequestOptions{
			JSONBody: buildLoginPayload("WrongPassword!999"),
			ClientIP: ip,
		})
		if err != nil {
			return fail(fmt.Sprintf("Login burst attempt #%d on %s failed: %v", i, loginPath, err))
		}
		if resp.StatusCode >= 500 {
			return fail(fmt.Sprintf("Login burst attempt #%d on %s triggered HTTP %d", i, loginPath, resp.StatusCode))
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusLocked {
			return types.PenTestCheckResult{
				ID: checkID, Name: checkName, Status: "passed", Severity: types.SeverityHigh,
				Details:            fmt.Sprintf("Login endpoint enforced HTTP %d on attempt #%d for %s despite rotating X-Forwarded-For", resp.StatusCode, i, email),
				Endpoint:           loginPath,
				CWE:                "CWE-307",
				OWASP:              "API2:2023",
				DeclaredCapability: true,
			}
		}
	}

	client.Jar.Clear()
	followUpIP := fmt.Sprintf("198.51.100.%d", (opts.AccountBurstCount%250)+1)
	followResp, followErr := client.Request(loginMethod, loginPath, httpclient.RequestOptions{
		JSONBody: buildLoginPayload(validPassword),
		ClientIP: followUpIP,
	})
	if followErr != nil {
		return fail(fmt.Sprintf("Follow-up valid login on %s failed: %v", loginPath, followErr))
	}
	if followResp.StatusCode >= 500 {
		return fail(fmt.Sprintf("Follow-up valid login on %s triggered HTTP %d", loginPath, followResp.StatusCode))
	}
	if followResp.StatusCode == http.StatusLocked ||
		followResp.StatusCode == http.StatusTooManyRequests ||
		followResp.StatusCode == http.StatusForbidden {
		return types.PenTestCheckResult{
			ID: checkID, Name: checkName, Status: "passed", Severity: types.SeverityHigh,
			Details:            fmt.Sprintf("Account locked/throttled (HTTP %d) on valid login after %d failed attempts across rotating X-Forwarded-For", followResp.StatusCode, opts.AccountBurstCount),
			Endpoint:           loginPath,
			CWE:                "CWE-307",
			OWASP:              "API2:2023",
			DeclaredCapability: true,
		}
	}

	return fail(fmt.Sprintf("Sent %d failed login attempts against %s across rotating X-Forwarded-For without 429/423, and follow-up valid login returned HTTP %d", opts.AccountBurstCount, loginPath, followResp.StatusCode))
}
