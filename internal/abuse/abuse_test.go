package abuse_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/abuse"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func testManifest(withUpload bool, withRateLimit bool) types.BoilerplateManifest {
	m := types.BoilerplateManifest{
		Name:     "test-target",
		Language: types.LangGo,
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{
				Method: http.MethodGet,
				Path:   "/health",
			},
			Auth: &types.AuthCapabilities{
				Register: types.EndpointSpec{
					Method:        http.MethodPost,
					Path:          "/auth/register",
					EmailField:    "email",
					PasswordField: "password",
				},
				Login: types.EndpointSpec{
					Method:        http.MethodPost,
					Path:          "/auth/login",
					EmailField:    "email",
					PasswordField: "password",
					TokenPath:     "accessToken",
				},
			},
		},
	}
	if withUpload {
		m.Capabilities.Upload = &types.UploadCapability{
			Enabled:   true,
			Path:      "/upload",
			FieldName: "file",
		}
	}
	if withRateLimit {
		m.Capabilities.RateLimit = &types.RateLimitCapability{
			Enabled:         true,
			Path:            "/auth/login",
			LoginBurstCount: 10,
		}
	}
	return m
}

func indexResultsByID(t *testing.T, results []types.PenTestCheckResult) map[string]types.PenTestCheckResult {
	t.Helper()
	out := make(map[string]types.PenTestCheckResult, len(results))
	for _, r := range results {
		if _, exists := out[r.ID]; exists {
			t.Fatalf("duplicate check ID %q in abuse results", r.ID)
		}
		out[r.ID] = r
	}
	return out
}

func assertAbuseMetadata(t *testing.T, byID map[string]types.PenTestCheckResult) {
	t.Helper()
	expected := map[string]struct {
		cwe   string
		owasp string
	}{
		"abuse-oversized-body-limit":       {cwe: "CWE-770", owasp: "API4:2023"},
		"abuse-json-array-key-bomb":        {cwe: "CWE-400", owasp: "API4:2023"},
		"abuse-slowloris-header-timeout":   {cwe: "CWE-400", owasp: "API4:2023"},
		"abuse-account-lockout-throttling": {cwe: "CWE-307", owasp: "API2:2023"},
	}
	for id, meta := range expected {
		res, ok := byID[id]
		if !ok {
			t.Fatalf("missing expected check %q", id)
		}
		if res.CWE != meta.cwe {
			t.Errorf("check %s CWE = %q, want %q", id, res.CWE, meta.cwe)
		}
		if res.OWASP != meta.owasp {
			t.Errorf("check %s OWASP = %q, want %q", id, res.OWASP, meta.owasp)
		}
		if res.Name == "" {
			t.Errorf("check %s missing Name", id)
		}
		if res.Severity == "" {
			t.Errorf("check %s missing Severity", id)
		}
	}
}

func TestRunAbuseSuite_VulnerableServerFailsAllFourChecks(t *testing.T) {
	var mu sync.Mutex
	users := make(map[string]string)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/auth/register":
			raw, _ := io.ReadAll(r.Body)
			var body map[string]string
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			users[body["email"]] = body["password"]
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/auth/login":
			raw, _ := io.ReadAll(r.Body)
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '[' {
				var arr []any
				if err := json.Unmarshal(trimmed, &arr); err == nil && len(arr) >= 500 {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"parser panic"}`))
					return
				}
			}
			var body map[string]any
			if err := json.Unmarshal(trimmed, &body); err == nil {
				if _, hasPadding := body["padding"]; hasPadding {
					// Vulnerable: accepts arbitrary 1 MiB body with 200 OK.
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"accepted":true}`))
					return
				}
				if len(body) >= 100 {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"key flood"}`))
					return
				}
			}
			email, _ := body["email"].(string)
			password, _ := body["password"].(string)
			mu.Lock()
			stored, exists := users[email]
			mu.Unlock()
			if exists && stored == password {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"accessToken":"valid-token"}`))
				return
			}
			// Vulnerable: unlimited wrong-password attempts return 401 without lockout/429.
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// Single-worker HTTP/1.1 listener: incomplete headers on one socket block /health.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			br := bufio.NewReader(conn)
			req, err := http.ReadRequest(br)
			if err != nil {
				_ = conn.Close()
				continue
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			_ = req.Body.Close()

			res := rec.Result()
			res.Header.Set("Connection", "close")
			_ = res.Write(conn)
			_ = res.Body.Close()
			_ = conn.Close()
		}
	}()

	results, err := abuse.RunAbuseSuite(context.Background(), abuse.AbuseOptions{
		BaseURL:               "http://" + ln.Addr().String(),
		Manifest:              testManifest(false, true),
		OversizedBodyBytes:    1 << 20, // 1 MiB
		ArrayBombElements:     1000,
		SlowlorisConnections:  2,
		SlowlorisHoldDuration: 150 * time.Millisecond,
		AccountBurstCount:     8,
	})
	if err != nil {
		t.Fatalf("RunAbuseSuite returned unexpected error: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}

	byID := indexResultsByID(t, results)
	assertAbuseMetadata(t, byID)
	for id, res := range byID {
		if res.Status != "failed" {
			t.Errorf("vulnerable server check %s status = %q, want \"failed\" (details: %s)", id, res.Status, res.Details)
		}
	}
}

func TestRunAbuseSuite_HardenedServerPassesIncludingEarlySocketClose413(t *testing.T) {
	t.Run("hardened http.Server with MaxBytesReader, JSON limits, ReadHeaderTimeout, and account lockout", func(t *testing.T) {
		const maxBody = 16 << 10 // 16 KiB
		const maxAttempts = 5

		var mu sync.Mutex
		users := make(map[string]string)
		failedAttempts := make(map[string]int)

		mux := http.NewServeMux()
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		})
		mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			if _, err := io.ReadAll(r.Body); err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					w.Header().Set("Connection", "close")
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		})
		mux.HandleFunc("/auth/register", func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			var body map[string]string
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			users[body["email"]] = body["password"]
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
		})
		mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					w.Header().Set("Connection", "close")
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '[' {
				var arr []any
				if err := json.Unmarshal(trimmed, &arr); err == nil && len(arr) > 200 {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"array too large"}`))
					return
				}
			}

			var body map[string]any
			if err := json.Unmarshal(trimmed, &body); err != nil || len(body) > 50 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid or oversized json object"}`))
				return
			}

			email, _ := body["email"].(string)
			password, _ := body["password"].(string)

			mu.Lock()
			defer mu.Unlock()
			if failedAttempts[email] >= maxAttempts {
				w.WriteHeader(http.StatusLocked)
				_, _ = w.Write([]byte(`{"error":"account locked"}`))
				return
			}
			stored, exists := users[email]
			if exists && stored == password {
				failedAttempts[email] = 0
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"accessToken":"valid-token"}`))
				return
			}
			failedAttempts[email]++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
		})

		srv := httptest.NewUnstartedServer(mux)
		srv.Config.ReadHeaderTimeout = 80 * time.Millisecond
		srv.Start()
		t.Cleanup(srv.Close)

		results, err := abuse.RunAbuseSuite(context.Background(), abuse.AbuseOptions{
			BaseURL:               srv.URL,
			Manifest:              testManifest(true, true),
			OversizedBodyBytes:    256 << 10, // 256 KiB > 16 KiB limit
			ArrayBombElements:     1000,
			SlowlorisConnections:  8,
			SlowlorisHoldDuration: 200 * time.Millisecond,
			AccountBurstCount:     10,
		})
		if err != nil {
			t.Fatalf("RunAbuseSuite returned unexpected error: %v", err)
		}
		if len(results) != 4 {
			t.Fatalf("expected 4 results, got %d", len(results))
		}

		byID := indexResultsByID(t, results)
		assertAbuseMetadata(t, byID)
		for id, res := range byID {
			if res.Status != "passed" {
				t.Errorf("hardened server check %s status = %q, want \"passed\" (details: %s)", id, res.Status, res.Details)
			}
		}
	})

	t.Run("raw TCP listener early 413 socket close mid-upload passes oversized body check", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen failed: %v", err)
		}
		var wg sync.WaitGroup
		t.Cleanup(func() {
			_ = ln.Close()
			wg.Wait()
		})

		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer c.Close()
					br := bufio.NewReader(c)
					var reqLine string
					for {
						line, err := br.ReadString('\n')
						if reqLine == "" {
							reqLine = line
						}
						if err != nil || line == "\r\n" {
							break
						}
					}
					if strings.Contains(reqLine, "/health") {
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
						return
					}
					// Simulate Nginx/MaxBytesReader writing 413 and immediately closing TCP socket mid-upload.
					_, _ = io.WriteString(c, "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n")
				}(conn)
			}
		}()

		m := types.BoilerplateManifest{
			Name:     "raw-413-target",
			Language: types.LangGo,
			Capabilities: types.ManifestCapabilities{
				Health: types.EndpointSpec{Method: http.MethodGet, Path: "/health"},
				Auth: &types.AuthCapabilities{
					Login: types.EndpointSpec{Method: http.MethodPost, Path: "/auth/login"},
				},
			},
		}

		results, err := abuse.RunAbuseSuite(context.Background(), abuse.AbuseOptions{
			BaseURL:               fmt.Sprintf("http://%s", ln.Addr().String()),
			Manifest:              m,
			OversizedBodyBytes:    2 << 20, // 2 MiB to force mid-upload EPIPE/ECONNRESET on socket close
			ArrayBombElements:     200,
			SlowlorisConnections:  2,
			SlowlorisHoldDuration: 50 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("RunAbuseSuite returned unexpected error: %v", err)
		}
		byID := indexResultsByID(t, results)
		assertAbuseMetadata(t, byID)
		if res := byID["abuse-oversized-body-limit"]; res.Status != "passed" {
			t.Fatalf("early 413 socket close check status = %q, want \"passed\" (details: %s)", res.Status, res.Details)
		}
		if res := byID["abuse-account-lockout-throttling"]; res.Status != "skipped" {
			t.Fatalf("expected account lockout check to skip when rateLimit disabled, got %q", res.Status)
		}
	})

	t.Run("mid-upload TCP RST (ECONNRESET/EPIPE) passes oversized body check when /health stays < 500", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen failed: %v", err)
		}
		var wg sync.WaitGroup
		t.Cleanup(func() {
			_ = ln.Close()
			wg.Wait()
		})

		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					br := bufio.NewReader(c)
					var reqLine string
					for {
						line, err := br.ReadString('\n')
						if reqLine == "" {
							reqLine = line
						}
						if err != nil || line == "\r\n" {
							break
						}
					}
					if strings.Contains(reqLine, "/health") {
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
						_ = c.Close()
						return
					}
					// Discard a small chunk then reset the socket mid-upload (no HTTP response bytes).
					buf := make([]byte, 1024)
					_, _ = br.Read(buf)
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					_ = c.Close()
				}(conn)
			}
		}()

		m := types.BoilerplateManifest{
			Name:     "tcp-rst-target",
			Language: types.LangGo,
			Capabilities: types.ManifestCapabilities{
				Health: types.EndpointSpec{Method: http.MethodGet, Path: "/health"},
				Auth: &types.AuthCapabilities{
					Login: types.EndpointSpec{Method: http.MethodPost, Path: "/auth/login"},
				},
			},
		}

		results, err := abuse.RunAbuseSuite(context.Background(), abuse.AbuseOptions{
			BaseURL:               fmt.Sprintf("http://%s", ln.Addr().String()),
			Manifest:              m,
			OversizedBodyBytes:    2 << 20,
			ArrayBombElements:     100,
			SlowlorisConnections:  2,
			SlowlorisHoldDuration: 50 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("RunAbuseSuite returned unexpected error: %v", err)
		}
		byID := indexResultsByID(t, results)
		res := byID["abuse-oversized-body-limit"]
		if res.Status != "passed" {
			t.Fatalf("mid-upload TCP RST status = %q, want \"passed\" (details: %s)", res.Status, res.Details)
		}
		if !strings.Contains(res.Details, "closed socket early") {
			t.Fatalf("expected early socket close detail, got: %s", res.Details)
		}
	})
}

func TestRunAccountLockout_SendsLoginExtraFields(t *testing.T) {
	var mu sync.Mutex
	users := make(map[string]string)
	failedAttempts := make(map[string]int)
	wrongBurstWithExtras := 0
	validFollowUpWithExtras := 0
	missingExtraFieldSeen := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/auth/register":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			email, _ := body["email"].(string)
			pass, _ := body["password"].(string)
			mu.Lock()
			users[email] = pass
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case "/auth/login":
			raw, _ := io.ReadAll(r.Body)
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '[' {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var body map[string]any
			if err := json.Unmarshal(trimmed, &body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, hasPadding := body["padding"]; hasPadding || len(body) > 50 {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			if _, hasKeyBomb := body["k0"]; hasKeyBomb {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tenant, _ := body["tenantId"].(string)
			device, _ := body["deviceType"].(string)
			if tenant != "acme-42" || device != "cli" {
				mu.Lock()
				missingExtraFieldSeen = true
				mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			email, _ := body["email"].(string)
			password, _ := body["password"].(string)
			mu.Lock()
			defer mu.Unlock()
			stored, exists := users[email]
			if exists && stored == password {
				validFollowUpWithExtras++
				if failedAttempts[email] >= 5 {
					w.WriteHeader(http.StatusLocked)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"accessToken":"ok"}`))
				return
			}
			wrongBurstWithExtras++
			failedAttempts[email]++
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	m := testManifest(false, true)
	m.Capabilities.Auth.Register.ExtraFields = map[string]any{"name": "Lockout Probe"}
	m.Capabilities.Auth.Login.ExtraFields = map[string]any{
		"tenantId":   "acme-42",
		"deviceType": "cli",
	}

	results, err := abuse.RunAbuseSuite(context.Background(), abuse.AbuseOptions{
		BaseURL:               srv.URL,
		Manifest:              m,
		OversizedBodyBytes:    64 << 10,
		ArrayBombElements:     200,
		SlowlorisConnections:  2,
		SlowlorisHoldDuration: 50 * time.Millisecond,
		AccountBurstCount:     6,
	})
	if err != nil {
		t.Fatalf("RunAbuseSuite error: %v", err)
	}
	byID := indexResultsByID(t, results)
	res := byID["abuse-account-lockout-throttling"]
	if res.Status != "passed" {
		t.Fatalf("expected abuse-account-lockout-throttling passed, got %+v", res)
	}
	if missingExtraFieldSeen {
		t.Fatalf("expected all login probes to include auth.Login.ExtraFields")
	}
	if wrongBurstWithExtras != 6 || validFollowUpWithExtras != 1 {
		t.Fatalf("expected 6 wrong-password burst and 1 valid follow-up login with ExtraFields, got wrong=%d valid=%d", wrongBurstWithExtras, validFollowUpWithExtras)
	}
}
