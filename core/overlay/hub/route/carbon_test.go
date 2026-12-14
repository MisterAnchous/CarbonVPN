// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/http"
)

func newHardenedRequest(method, target, host, secret, body string) *http.Request {
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		panic(err)
	}
	req.Host = host
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	return req
}

type fakeResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func newFakeResponseWriter() *fakeResponseWriter {
	return &fakeResponseWriter{header: make(http.Header), code: http.StatusOK}
}

func (f *fakeResponseWriter) Header() http.Header         { return f.header }
func (f *fakeResponseWriter) Write(b []byte) (int, error) { return f.body.Write(b) }
func (f *fakeResponseWriter) WriteHeader(statusCode int)  { f.code = statusCode }

func TestCarbonHardenedRouter_BlocksDangerousEndpointsAndHostOriginBypass(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	const listen = "127.0.0.1:28756"
	C.SetConfig(filepath.Join(t.TempDir(), "config.yaml"))

	h := router(true, secret, "/dns-query", Cors{AllowOrigins: []string{"*"}, AllowPrivateNetwork: true}, listen)

	// 1. Valid authenticated loopback request succeeds and emits no CORS headers.
	w := newFakeResponseWriter()
	h.ServeHTTP(w, newHardenedRequest(http.MethodGet, "http://"+listen+"/version", listen, secret, ""))
	if w.code != http.StatusOK {
		t.Fatalf("expected 200 on /version, got %d: %s", w.code, w.body.String())
	}
	if w.header.Get("Access-Control-Allow-Origin") != "" || w.header.Get("Access-Control-Allow-Private-Network") != "" {
		t.Fatalf("unexpected CORS headers: %v", w.header)
	}

	// 2. Empty secret router fails closed with 401.
	emptyRouter := router(false, "", "", Cors{}, listen)
	w = newFakeResponseWriter()
	emptyRouter.ServeHTTP(w, newHardenedRequest(http.MethodGet, "http://"+listen+"/version", listen, "", ""))
	if w.code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when router secret is empty, got %d", w.code)
	}

	// 3. Query-string websocket token authentication is rejected.
	w = newFakeResponseWriter()
	req := newHardenedRequest(http.MethodGet, "http://"+listen+"/logs?token="+secret, listen, "", "")
	req.Header.Set("Upgrade", "websocket")
	h.ServeHTTP(w, req)
	if w.code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for query-string token auth, got %d", w.code)
	}

	// 4. Cross-origin / DNS-rebinding Host and Origin headers (including portless loopback on non-80 port) are rejected with 403.
	for _, badHost := range []string{"", "evil.example:28756", "127.0.0.1.evil.example:28756", "127.0.0.1:9999", "127.0.0.1", "localhost", "[::1]"} {
		w = newFakeResponseWriter()
		h.ServeHTTP(w, newHardenedRequest(http.MethodGet, "http://"+listen+"/version", badHost, secret, ""))
		if w.code != http.StatusForbidden {
			t.Fatalf("expected 403 for Host=%q, got %d", badHost, w.code)
		}
	}
	// Portless loopback Host is still permitted when the listener explicitly runs on default port 80.
	if !isAllowedLoopbackHost("127.0.0.1", "80") || !isAllowedLoopbackHost("localhost", "80") {
		t.Fatalf("expected portless loopback Host to match port 80")
	}

	w = newFakeResponseWriter()
	req = newHardenedRequest(http.MethodGet, "http://"+listen+"/version", listen, secret, "")
	req.Header.Set("Origin", "https://evil.example")
	h.ServeHTTP(w, req)
	if w.code != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin header, got %d", w.code)
	}

	w = newFakeResponseWriter()
	h.ServeHTTP(w, newHardenedRequest(http.MethodOptions, "http://"+listen+"/configs", listen, secret, ""))
	if w.code != http.StatusForbidden {
		t.Fatalf("expected 403 for OPTIONS preflight, got %d", w.code)
	}

	// 5. Dangerous endpoints removed/disabled.
	blocked := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/upgrade?force=true", ""},
		{http.MethodPost, "/upgrade/ui", ""},
		{http.MethodPost, "/upgrade/geo", ""},
		{http.MethodPost, "/restart", ""},
		{http.MethodPut, "/storage/key", `{"a":1}`},
		{http.MethodGet, "/storage/key", ""},
		{http.MethodPatch, "/configs", `{"mode":"direct"}`},
		{http.MethodPost, "/configs/geo", ""},
		{http.MethodPut, "/providers/proxies/p", ""},
		{http.MethodPut, "/providers/rules/r", ""},
		{http.MethodGet, "/debug/pprof/", ""},
		{http.MethodGet, "/dns-query", ""},
	}
	for _, tc := range blocked {
		w = newFakeResponseWriter()
		h.ServeHTTP(w, newHardenedRequest(tc.method, "http://"+listen+tc.path, listen, secret, tc.body))
		if w.code != http.StatusNotFound && w.code != http.StatusMethodNotAllowed && w.code != http.StatusForbidden {
			t.Fatalf("expected blocked status for %s %s, got %d: %s", tc.method, tc.path, w.code, w.body.String())
		}
	}

	// 6. PUT /configs rejects inline payload and non-active paths with 403.
	w = newFakeResponseWriter()
	h.ServeHTTP(w, newHardenedRequest(http.MethodPut, "http://"+listen+"/configs", listen, secret, `{"payload":"mode: direct\n"}`))
	if w.code != http.StatusForbidden {
		t.Fatalf("expected 403 for PUT /configs inline payload, got %d: %s", w.code, w.body.String())
	}

	otherPath := filepath.Join(t.TempDir(), "evil.yaml")
	w = newFakeResponseWriter()
	h.ServeHTTP(w, newHardenedRequest(http.MethodPut, "http://"+listen+"/configs", listen, secret, `{"path":`+`"`+strings.ReplaceAll(otherPath, `\`, `\\`)+`"}`))
	if w.code != http.StatusForbidden {
		t.Fatalf("expected 403 for PUT /configs non-active path, got %d: %s", w.code, w.body.String())
	}
}
