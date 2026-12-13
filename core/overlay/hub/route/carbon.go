// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/carbon"
)

// Mounted only inside the authenticated controller group.
func carbonRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r)
		})
	})
	// The guard may resolve only the active outbound. This is the same
	// resolver and cache that the dialer uses for the server handshake.
	r.Get("/main", func(w http.ResponseWriter, r *http.Request) {
		proxy := tunnel.Proxies()["MAIN-VPN"]
		for i := 0; i < 6 && proxy != nil; i++ {
			next := proxy.Unwrap(&C.Metadata{}, false)
			if next == nil {
				break
			}
			proxy = next
		}
		if proxy == nil || !carbon.IsServer(proxy.Name()) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		ips := []netip.Addr{}
		if r.URL.Query().Get("resolve") == "1" {
			host, _, err := net.SplitHostPort(proxy.Addr())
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
		render.JSON(w, r, render.M{"id": proxy.Name(), "addresses": ips})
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
