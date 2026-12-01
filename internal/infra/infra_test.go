package infra_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/infra"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestScanTargetInfra_SkipsPlainHTTPAndFailsExpiredSelfSignedTLS(t *testing.T) {
	ctx := context.Background()

	// Case 1 (Review Focus #5): plain http:// with no tlsAddrOverride and no cap.TLSAddr -> skipped, zero findings.
	results, findings := infra.ScanTargetInfra(ctx, "http://127.0.0.1:8080", nil, "", nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for plain http:// without tlsAddr, got %+v", findings)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 check result, got %d (%+v)", len(results), results)
	}
	if results[0].ID != "infra-tls-posture" || results[0].Status != "skipped" {
		t.Fatalf("expected infra-tls-posture with status skipped, got %+v", results[0])
	}

	// Case 2: HTTPS / TLS server with expired self-signed certificate -> failed + infra-tls-posture finding.
	cert := generateSelfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	tlsAddr := ln.Addr().String()
	results2, findings2 := infra.ScanTargetInfra(ctx, "https://"+tlsAddr, nil, "", nil)
	if len(results2) == 0 || results2[0].ID != "infra-tls-posture" || results2[0].Status != "failed" {
		t.Fatalf("expected failed infra-tls-posture check, got %+v", results2)
	}
	var foundTLS bool
	for _, f := range findings2 {
		if f.ID == "infra-tls-posture" && f.Category == types.CategoryInfra {
			foundTLS = true
			break
		}
	}
	if !foundTLS {
		t.Fatalf("expected infra-tls-posture CategoryInfra finding, got %+v", findings2)
	}
}

func TestScanTargetInfra_DetectsExposedMockRedisPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				reader := bufio.NewReader(c)
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "PING") {
					_, _ = c.Write([]byte("+PONG\r\n"))
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ctx := context.Background()
	results, findings := infra.ScanTargetInfra(ctx, "http://127.0.0.1:8080", nil, "", []int{tcpAddr.Port})

	// TLS should still be skipped, while exposed Redis port should fail.
	var tlsSkipped, portFailed bool
	for _, r := range results {
		if r.ID == "infra-tls-posture" && r.Status == "skipped" {
			tlsSkipped = true
		}
		if r.ID == "infra-exposed-service-port" && r.Status == "failed" {
			portFailed = true
		}
	}
	if !tlsSkipped {
		t.Errorf("expected infra-tls-posture to be skipped, got %+v", results)
	}
	if !portFailed {
		t.Errorf("expected infra-exposed-service-port to fail, got %+v", results)
	}

	var foundRedis bool
	for _, f := range findings {
		if f.ID == "infra-exposed-service-port" && f.Category == types.CategoryInfra && strings.Contains(strings.ToLower(f.Title+" "+f.Description), "redis") {
			foundRedis = true
		}
	}
	if !foundRedis {
		t.Fatalf("expected infra-exposed-service-port Redis finding, got %+v", findings)
	}
}

func TestScanTargetInfra_DetectsTLS11AcceptanceViaCapOverride(t *testing.T) {
	cert := generateSelfSignedCert(t, time.Now().Add(-1*time.Hour), time.Now().Add(30*24*time.Hour))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	cap := &types.InfraCapability{Enabled: true, TLSAddr: ln.Addr().String()}
	results, findings := infra.ScanTargetInfra(context.Background(), "http://127.0.0.1:8080", cap, "", nil)
	if len(results) != 1 || results[0].Status != "failed" {
		t.Fatalf("expected failed TLS check when cap.TLSAddr is set, got %+v", results)
	}
	if !strings.Contains(results[0].Details, "TLS 1.1") {
		t.Errorf("expected TLS 1.1 rejection failure in details, got %q", results[0].Details)
	}
	if len(findings) != 1 || findings[0].ID != "infra-tls-posture" {
		t.Fatalf("expected 1 infra-tls-posture finding, got %+v", findings)
	}
}

func generateSelfSignedCert(t *testing.T, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "127.0.0.1",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}
