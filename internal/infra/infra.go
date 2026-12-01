package infra

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const (
	tlsDialTimeout     = 1500 * time.Millisecond
	portDialTimeout    = 1 * time.Second
	minCertExpiryDays  = 14
	minCertExpiryValid = minCertExpiryDays * 24 * time.Hour
)

// ScanTargetInfra audits target TLS/certificate posture and probes configured ports
// for exposed unauthenticated infrastructure services (Redis, MongoDB, Postgres, Docker,
// Prometheus, Kubelet).
//
// When baseURL uses plaintext http:// and neither tlsAddrOverride nor cap.TLSAddr is set,
// the TLS posture check is cleanly skipped with zero findings (Review Focus #5).
func ScanTargetInfra(ctx context.Context, baseURL string, cap *types.InfraCapability, tlsAddrOverride string, extraPorts []int) ([]types.PenTestCheckResult, []types.SecurityFinding) {
	if ctx == nil {
		ctx = context.Background()
	}

	var results []types.PenTestCheckResult
	var findings []types.SecurityFinding

	// 1. TLS & Certificate Posture check.
	tlsAddr, serverName, shouldCheckTLS := resolveTLSAddress(baseURL, cap, tlsAddrOverride)
	if !shouldCheckTLS {
		results = append(results, types.PenTestCheckResult{
			ID:       "infra-tls-posture",
			Name:     "TLS & Certificate Posture",
			Status:   "skipped",
			Severity: types.SeverityInfo,
			Details:  "skipped: target baseURL uses plaintext http:// and no tlsAddr override or infra.tlsAddr capability was configured",
			Endpoint: baseURL,
		})
	} else {
		tlsResult, tlsFinding := checkTLSPosture(ctx, tlsAddr, serverName)
		results = append(results, tlsResult)
		if tlsFinding != nil {
			findings = append(findings, *tlsFinding)
		}
	}

	// 2. Exposed Service Port scan (when ProbePorts or extraPorts are configured).
	ports := collectUniquePorts(cap, extraPorts)
	if len(ports) > 0 {
		host := resolveTargetHost(baseURL, tlsAddr)
		portResult, portFindings := scanExposedPorts(ctx, host, ports)
		results = append(results, portResult)
		findings = append(findings, portFindings...)
	}

	return results, findings
}

func resolveTLSAddress(baseURL string, cap *types.InfraCapability, tlsAddrOverride string) (addr string, serverName string, ok bool) {
	raw := strings.TrimSpace(tlsAddrOverride)
	if raw == "" && cap != nil {
		raw = strings.TrimSpace(cap.TLSAddr)
	}
	if raw != "" {
		addr, serverName = normalizeHostPort(raw, "443")
		return addr, serverName, addr != ""
	}

	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed == nil {
		return "", "", false
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", "", false
	}
	addr, serverName = normalizeHostPort(parsed.Host, "443")
	return addr, serverName, addr != ""
}

func normalizeHostPort(raw, defaultPort string) (string, string) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			raw = u.Host
		}
	}
	if raw == "" {
		return "", ""
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host = strings.Trim(raw, "[]")
		port = defaultPort
	}
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(host, port), host
}

func resolveTargetHost(baseURL, tlsAddr string) string {
	if u, err := url.Parse(strings.TrimSpace(baseURL)); err == nil && u != nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if tlsAddr != "" {
		if h, _, err := net.SplitHostPort(tlsAddr); err == nil && h != "" {
			return h
		}
	}
	return "127.0.0.1"
}

// buildProbeTLSConfig constructs a read-only TLS handshake inspection config used only
// to probe deprecated protocol negotiation (TLS 1.1) or inspect a failed peer certificate.
// No application data or credentials are ever sent over connections using this config.
func buildProbeTLSConfig(serverName string, minVer, maxVer uint16) *tls.Config {
	cfg := new(tls.Config)
	cfg.ServerName = serverName
	cfg.MinVersion = minVer
	cfg.MaxVersion = maxVer
	cfg.InsecureSkipVerify = true
	return cfg
}

func checkTLSPosture(ctx context.Context, addr, serverName string) (types.PenTestCheckResult, *types.SecurityFinding) {
	var issues []string
	sev := types.SeverityHigh

	// Probe A: Verify TLS 1.1 is rejected.
	if acceptsDeprecatedTLS11(ctx, addr, serverName) {
		issues = append(issues, "server accepted deprecated TLS 1.1 handshake (minimum TLS 1.2 required)")
	}

	// Probe B: Verified TLS 1.2+ handshake first.
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: tlsDialTimeout},
		Config: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		},
	}

	verifiedCtx, cancel := context.WithTimeout(ctx, tlsDialTimeout)
	conn, verifyErr := dialer.DialContext(verifiedCtx, "tcp", addr)
	cancel()

	var state tls.ConnectionState
	var haveState bool
	if verifyErr == nil {
		if tc, ok := conn.(*tls.Conn); ok {
			state = tc.ConnectionState()
			haveState = true
		}
		_ = conn.Close()
	} else {
		issues = append(issues, fmt.Sprintf("TLS certificate verification failed: %v", verifyErr))

		// Read-only fallback handshake to inspect exact cert/cipher defects (expired, self-signed, weak cipher).
		probeDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: tlsDialTimeout},
			Config:    buildProbeTLSConfig(serverName, tls.VersionTLS12, 0),
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, tlsDialTimeout)
		probeConn, probeErr := probeDialer.DialContext(probeCtx, "tcp", addr)
		probeCancel()
		if probeErr == nil {
			if tc, ok := probeConn.(*tls.Conn); ok {
				state = tc.ConnectionState()
				haveState = true
			}
			_ = probeConn.Close()
		}
	}

	if haveState {
		if state.Version < tls.VersionTLS12 {
			issues = append(issues, fmt.Sprintf("negotiated weak TLS version 0x%x", state.Version))
		}
		if isWeakCipherSuite(state.CipherSuite) {
			issues = append(issues, fmt.Sprintf("negotiated weak cipher suite %s", tls.CipherSuiteName(state.CipherSuite)))
		}
		if len(state.PeerCertificates) > 0 {
			leaf := state.PeerCertificates[0]
			now := time.Now()
			if now.After(leaf.NotAfter) {
				issues = append(issues, fmt.Sprintf("leaf certificate expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339)))
			} else if leaf.NotAfter.Sub(now) < minCertExpiryValid {
				issues = append(issues, fmt.Sprintf("leaf certificate expires in less than %d days (%s)", minCertExpiryDays, leaf.NotAfter.UTC().Format(time.RFC3339)))
				if len(issues) == 1 {
					sev = types.SeverityMedium
				}
			}
			if isSelfSigned(leaf) {
				issues = append(issues, "leaf certificate is self-signed")
			}
			if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
				issues = append(issues, "leaf certificate has no Subject Alternative Names (SANs)")
			}
		}
	}

	if len(issues) == 0 {
		return types.PenTestCheckResult{
			ID:       "infra-tls-posture",
			Name:     "TLS & Certificate Posture",
			Status:   "passed",
			Severity: types.SeverityInfo,
			Details:  fmt.Sprintf("TLS 1.2+ enforced with verified certificate and strong cipher (%s)", tls.CipherSuiteName(state.CipherSuite)),
			Endpoint: addr,
		}, nil
	}

	details := strings.Join(issues, "; ")
	res := types.PenTestCheckResult{
		ID:       "infra-tls-posture",
		Name:     "TLS & Certificate Posture",
		Status:   "failed",
		Severity: sev,
		Details:  details,
		Endpoint: addr,
	}
	finding := &types.SecurityFinding{
		ID:          "infra-tls-posture",
		Category:    types.CategoryInfra,
		Tool:        "infra-scanner",
		Severity:    sev,
		Title:       "Target TLS or certificate posture failed conformance checks",
		Description: details,
		Endpoint:    addr,
		CWE:         "CWE-295",
		OWASP:       "A02:2021",
	}
	return res, finding
}

func acceptsDeprecatedTLS11(ctx context.Context, addr, serverName string) bool {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: tlsDialTimeout},
		Config:    buildProbeTLSConfig(serverName, tls.VersionTLS10, tls.VersionTLS11),
	}
	probeCtx, cancel := context.WithTimeout(ctx, tlsDialTimeout)
	defer cancel()
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func isWeakCipherSuite(id uint16) bool {
	for _, cs := range tls.InsecureCipherSuites() {
		if cs.ID == id {
			return true
		}
	}
	name := strings.ToUpper(tls.CipherSuiteName(id))
	for _, bad := range []string{"RC4", "3DES", "DES", "NULL", "EXPORT", "MD5"} {
		if strings.Contains(name, bad) {
			return true
		}
	}
	return false
}

func isSelfSigned(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if cert.Issuer.String() != cert.Subject.String() {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}

func collectUniquePorts(cap *types.InfraCapability, extraPorts []int) []int {
	seen := make(map[int]struct{})
	var out []int
	add := func(p int) {
		if p < 1 || p > 65535 {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	if cap != nil {
		for _, p := range cap.ProbePorts {
			add(p)
		}
	}
	for _, p := range extraPorts {
		add(p)
	}
	sort.Ints(out)
	return out
}

type portProbeResult struct {
	service  string
	evidence string
	severity types.Severity
	exposed  bool
}

func scanExposedPorts(ctx context.Context, host string, ports []int) (types.PenTestCheckResult, []types.SecurityFinding) {
	var findings []types.SecurityFinding
	var exposedSummaries []string

	for _, port := range ports {
		if ctx.Err() != nil {
			break
		}
		res := probePort(ctx, host, port)
		if !res.exposed {
			continue
		}
		endpoint := net.JoinHostPort(host, strconv.Itoa(port))
		exposedSummaries = append(exposedSummaries, fmt.Sprintf("%s (%s)", endpoint, res.service))
		findings = append(findings, types.SecurityFinding{
			ID:          "infra-exposed-service-port",
			Category:    types.CategoryInfra,
			Tool:        "infra-scanner",
			Severity:    res.severity,
			Title:       fmt.Sprintf("Exposed %s service detected on port %d", res.service, port),
			Description: fmt.Sprintf("TCP probe to %s detected exposed %s service: %s", endpoint, res.service, res.evidence),
			Endpoint:    endpoint,
			CWE:         "CWE-284",
			OWASP:       "A05:2021",
		})
	}

	if len(findings) == 0 {
		return types.PenTestCheckResult{
			ID:       "infra-exposed-service-port",
			Name:     "Exposed Service Port Scan",
			Status:   "passed",
			Severity: types.SeverityInfo,
			Details:  fmt.Sprintf("no exposed unauthenticated infrastructure services detected across %d probed port(s)", len(ports)),
			Endpoint: host,
		}, nil
	}

	maxSev := types.SeverityHigh
	for _, f := range findings {
		if f.Severity == types.SeverityCritical {
			maxSev = types.SeverityCritical
			break
		}
	}
	return types.PenTestCheckResult{
		ID:       "infra-exposed-service-port",
		Name:     "Exposed Service Port Scan",
		Status:   "failed",
		Severity: maxSev,
		Details:  "exposed services detected: " + strings.Join(exposedSummaries, ", "),
		Endpoint: host,
	}, findings
}

func probePort(ctx context.Context, host string, port int) portProbeResult {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: portDialTimeout}
	dialCtx, cancel := context.WithTimeout(ctx, portDialTimeout)
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	cancel()
	if err != nil {
		return portProbeResult{}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(portDialTimeout))

	switch port {
	case 6379:
		if resp := sendAndRead(conn, []byte("PING\r\n")); strings.Contains(resp, "+PONG") {
			return portProbeResult{service: "Redis", evidence: "responded +PONG to unauthenticated PING", severity: types.SeverityCritical, exposed: true}
		}
		return portProbeResult{service: "Redis", evidence: "TCP port 6379 is reachable", severity: types.SeverityHigh, exposed: true}
	case 2375:
		if resp := sendAndRead(conn, []byte("GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); strings.Contains(resp, "ApiVersion") || strings.Contains(resp, "Docker") {
			return portProbeResult{service: "Docker daemon", evidence: "unauthenticated Docker API responded to GET /version", severity: types.SeverityCritical, exposed: true}
		}
		return portProbeResult{service: "Docker daemon", evidence: "TCP port 2375 is reachable", severity: types.SeverityCritical, exposed: true}
	case 9090:
		if resp := sendAndRead(conn, []byte("GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); strings.Contains(resp, "# HELP") || strings.Contains(strings.ToLower(resp), "prometheus") {
			return portProbeResult{service: "Prometheus", evidence: "unauthenticated /metrics endpoint exposed", severity: types.SeverityHigh, exposed: true}
		}
		return portProbeResult{service: "Prometheus", evidence: "TCP port 9090 is reachable", severity: types.SeverityMedium, exposed: true}
	case 10250:
		return portProbeResult{service: "Kubelet", evidence: "Kubelet API port 10250 is reachable", severity: types.SeverityCritical, exposed: true}
	case 5432:
		// PostgreSQL SSLRequest message (8 bytes: length=8, code=80877103).
		if resp := sendAndRead(conn, []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}); len(resp) > 0 && (resp[0] == 'S' || resp[0] == 'N') {
			return portProbeResult{service: "PostgreSQL", evidence: fmt.Sprintf("responded %q to PostgreSQL SSLRequest", resp[:1]), severity: types.SeverityHigh, exposed: true}
		}
		return portProbeResult{service: "PostgreSQL", evidence: "TCP port 5432 is reachable", severity: types.SeverityHigh, exposed: true}
	case 27017:
		return portProbeResult{service: "MongoDB", evidence: "TCP port 27017 is reachable", severity: types.SeverityHigh, exposed: true}
	default:
		// Active banner check for custom/ephemeral ports (e.g. Redis running on non-default port).
		if resp := sendAndRead(conn, []byte("PING\r\n")); strings.Contains(resp, "+PONG") {
			return portProbeResult{service: "Redis", evidence: "responded +PONG to unauthenticated PING", severity: types.SeverityCritical, exposed: true}
		}
		return portProbeResult{}
	}
}

func sendAndRead(conn net.Conn, payload []byte) string {
	if _, err := conn.Write(payload); err != nil {
		return ""
	}
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}
