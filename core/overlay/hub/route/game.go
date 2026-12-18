// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/carbon"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

// One user-initiated test per region, never a background ping loop. The
// authenticated caller cannot supply a host, port, payload or sample count.
// Kinesis Video regional STUN endpoints return a small RFC 8489 Binding
// response. We retain only elapsed times. No requests to game servers.
const gameSamples = 8

type gameCheck struct {
	mu   sync.Mutex
	last time.Time
}

func (g *gameCheck) allow(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.last) < 15*time.Second {
		return false
	}
	g.last = now
	return true
}

func regionHost(region string) string {
	switch region {
	case "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "us-east-1", "us-west-2", "ap-northeast-1", "ap-southeast-1", "ap-southeast-2", "sa-east-1":
		return "stun.kinesisvideo." + region + ".amazonaws.com"
	}
	return ""
}

func gameIP(addr netip.Addr) bool {
	if !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	ip := addr.As4()
	switch ip[0] {
	case 0:
		return false
	case 100:
		return ip[1] < 64 || ip[1] > 127
	case 192:
		return ip[1] != 0 && ip[1] != 88
	case 198:
		return ip[1] != 18 && ip[1] != 19 && ip[1] != 51
	case 203:
		return ip[1] != 0 || ip[2] != 113
	default:
		return ip[0] < 224
	}
}

func (g *gameCheck) measure(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Region  string
		Servers []string
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF ||
		regionHost(request.Region) == "" || len(request.Servers) < 1 || len(request.Servers) > 4 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	proxies := tunnel.Proxies()
	selected := map[string]C.Proxy{}
	for _, name := range request.Servers {
		p := proxies[name]
		if len(name) > 512 || !carbon.IsServer(name) || p == nil || p.Name() != name ||
			selected[name] != nil || !p.SupportUDP() || p.Type() < C.Shadowsocks || p.ProxyInfo().DialerProxy != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		selected[name] = p
	}
	if !g.allow(time.Now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 11*time.Second)
	defer cancel()
	// Resolve once using the active core's resolver so all candidates are
	// compared to exactly the same endpoint, including during DNS rotation.
	addr, err := resolver.ResolveIPv4(ctx, regionHost(request.Region))
	if err != nil || !gameIP(addr) {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	var wg sync.WaitGroup
	rows := make([][gameSamples]int, len(request.Servers))
	for i, name := range request.Servers {
		i := i // the pinned upstream module targets Go 1.20 loop semantics
		proxy := selected[name]
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := netip.AddrPortFrom(addr, 443)
			meta := &C.Metadata{NetWork: C.UDP, Type: C.INNER, DstIP: addr, DstPort: 443}
			conn, err := proxy.ListenPacketContext(ctx, meta)
			if err != nil {
				return
			}
			defer conn.Close()
			rows[i] = probeRegion(ctx, conn, dst)
		}()
	}
	wg.Wait()
	render.JSON(w, r, rows)
}

func bindingReply(query, data []byte) bool {
	if len(query) != 20 || len(data) < 32 || data[0] != 1 || data[1] != 1 ||
		int(binary.BigEndian.Uint16(data[2:4])) != len(data)-20 || !bytes.Equal(query[4:20], data[4:20]) {
		return false
	}
	for rest := data[20:]; len(rest) >= 4; {
		kind := binary.BigEndian.Uint16(rest)
		size := int(binary.BigEndian.Uint16(rest[2:]))
		padded := (size + 3) &^ 3
		if padded > len(rest)-4 {
			return false
		}
		if (kind == 0x20 || kind == 1) && size == 8 && rest[5] == 1 {
			return true
		}
		rest = rest[4+padded:]
	}
	return false
}

func probeRegion(ctx context.Context, conn net.PacketConn, dst netip.AddrPort) (ms [gameSamples]int) {
	address := net.UDPAddrFromAddrPort(dst)
	query := [20]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}
	var packet [512]byte
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	for i := range ms {
		if ctx.Err() != nil {
			return
		}
		if _, err := rand.Read(query[8:]); err != nil {
			return
		}
		start := time.Now()
		if conn.SetDeadline(start.Add(850*time.Millisecond)) != nil {
			return
		}
		if _, err := conn.WriteTo(query[:], address); err != nil {
			return
		}
		for attempt := 0; attempt < 3; attempt++ {
			n, from, err := conn.ReadFrom(packet[:])
			if err != nil {
				break
			}
			remote, ok := from.(*net.UDPAddr)
			if !ok || remote.Port != int(dst.Port()) || !remote.IP.Equal(address.IP) ||
				!bindingReply(query[:], packet[:n]) {
				continue
			}
			ms[i] = int(time.Since(start).Round(time.Millisecond) / time.Millisecond)
			if ms[i] == 0 {
				ms[i] = 1
			}
			break
		}
		if i+1 < gameSamples {
			select {
			case <-ctx.Done():
				return
			case <-time.After(360*time.Millisecond - time.Since(start)):
			}
		}
	}
	return
}
