// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/carbon"
)

func carbonControllerGuard(listenAddr string) func(http.Handler) http.Handler {
	expectedPort := ""
	if listenAddr != "" {
		if _, p, err := net.SplitHostPort(listenAddr); err == nil {
			expectedPort = p
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Origin") != "" ||
				r.Header.Get("Access-Control-Request-Method") != "" ||
				r.Header.Get("Access-Control-Request-Private-Network") != "" ||
				r.Method == http.MethodOptions {
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, newError("cross-origin requests are forbidden"))
				return
			}
			if !isAllowedLoopbackHost(r.Host, expectedPort) {
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, newError("invalid Host header"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isAllowedLoopbackHost(hostHeader string, expectedPort string) bool {
	if hostHeader == "" {
		return false
	}
	host := hostHeader
	port := ""
	if strings.HasPrefix(hostHeader, "[") {
		h, p, err := net.SplitHostPort(hostHeader)
		if err != nil {
			if strings.HasSuffix(hostHeader, "]") {
				host = hostHeader[1 : len(hostHeader)-1]
			} else {
				return false
			}
		} else {
			host = h
			port = p
		}
	} else if strings.Contains(hostHeader, ":") {
		h, p, err := net.SplitHostPort(hostHeader)
		if err != nil {
			return false
		}
		host = h
		port = p
	}
	if expectedPort != "" {
		effectivePort := port
		if effectivePort == "" {
			effectivePort = "80"
		}
		if effectivePort != expectedPort {
			return false
		}
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func isSameConfigPath(candidate, active string) bool {
	c := filepath.Clean(candidate)
	a := filepath.Clean(active)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(c, a)
	}
	return c == a
}

// Guard probes the complete exit but bootstraps only its physical first hop.
// Use the dialer's destination for load-balanced groups. Bound the walk
// independently of the client-side cycle and depth checks.
func carbonMainRoute(proxies map[string]C.Proxy) (exit, first C.Proxy) {
	proxy := proxies["MAIN-VPN"]
	meta := &C.Metadata{}
	for i := 0; i < 24 && proxy != nil; i++ {
		if next := proxy.Unwrap(meta, false); next != nil {
			proxy = next
			continue
		}
		if proxy.Name() == "DIRECT" {
			return exit, first
		}
		if !carbon.IsServer(proxy.Name()) {
			return nil, nil
		}
		if exit == nil {
			exit = proxy
		}
		first = proxy
		via := proxy.ProxyInfo().DialerProxy
		if via == "" {
			return exit, first
		}
		meta = &C.Metadata{Type: C.INNER}
		if meta.SetRemoteAddress(proxy.Addr()) != nil {
			return nil, nil
		}
		proxy = proxies[via]
	}
	return nil, nil
}

// Mounted only inside the authenticated controller group.
func carbonRouter() http.Handler {
	r := chi.NewRouter()
	var health healthMonitor
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r)
		})
	})
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		render.JSON(w, r, health.poll())
	})
	var game gameCheck
	r.Post("/game", game.measure)
	// The guard may resolve only the active outbound. This is the same
	// resolver and cache that the dialer uses for the server handshake.
	r.Get("/main", func(w http.ResponseWriter, r *http.Request) {
		exit, first := carbonMainRoute(tunnel.Proxies())
		if first == nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		ips := []netip.Addr{}
		if r.URL.Query().Get("resolve") == "1" {
			host, _, err := net.SplitHostPort(first.Addr())
			if err != nil || host == "" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				ips = append(ips, ip.Unmap())
			} else {
				ips, err = resolver.LookupIPWithResolver(r.Context(), host, resolver.ProxyServerHostResolver)
				if err != nil || len(ips) == 0 {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
			}
		}
		result := render.M{"id": exit.Name(), "addresses": ips}
		if first.Name() != exit.Name() {
			result["firstHop"] = first.Name()
		}
		render.JSON(w, r, result)
	})
	r.Put("/limits", func(w http.ResponseWriter, r *http.Request) {
		var limits []carbon.SpeedLimit
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&limits) != nil || decoder.Decode(new(any)) != io.EOF || !carbon.SetSpeedLimits(limits) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		render.NoContent(w, r)
	})
	r.Get("/traffic", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
		render.JSON(w, r, carbon.Since(q.Get("session"), after))
	})
	r.Delete("/traffic", func(w http.ResponseWriter, r *http.Request) {
		carbon.ResetTraffic()
		render.NoContent(w, r)
	})
	r.Post("/dns", func(w http.ResponseWriter, r *http.Request) {
		render.JSON(w, r, render.M{"watch": carbon.StartWatch()})
	})
	r.Get("/dns", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
		rows, ok := carbon.Queries(q.Get("watch"), after)
		if !ok {
			w.WriteHeader(http.StatusGone)
			return
		}
		render.JSON(w, r, rows)
	})
	r.Delete("/dns", func(w http.ResponseWriter, r *http.Request) {
		carbon.StopWatch(r.URL.Query().Get("watch"))
		render.NoContent(w, r)
	})
	return r
}
