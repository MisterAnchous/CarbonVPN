// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestPacketSeparation(t *testing.T) {
	m := C.Metadata{Type: C.TUN, NetWork: C.UDP, SrcIP: netip.MustParseAddr("2001:db8::1"),
		SrcPort: 1053, DstIP: netip.MustParseAddr("2001:db8::2"), DstPort: 443}
	key := func() string { return C.NewPacketAdapter(nil, &m).Key() }
	seen := map[string]bool{}
	check := func() {
		t.Helper()
		k := key()
		if seen[k] || k != key() {
			t.Fatal("UDP flows share a key or the key is unstable")
		}
		seen[k] = true
	}
	check()
	m.DstPort++
	check()
	m.DstIP = netip.MustParseAddr("2001:db8::3")
	check()
	m.SrcPort++
	check()
	m.Type = C.SOCKS5
	check()
	m.Host, m.DstIP = "one.example", netip.Addr{}
	check()
	m.Host = "two.example"
	check()
}
