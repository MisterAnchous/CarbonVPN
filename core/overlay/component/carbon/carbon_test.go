// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"context"
	C "github.com/metacubex/mihomo/constant"
	D "github.com/miekg/dns"
	"sync"
	"testing"
)

const wire = "cvpn-abcdef0123456789abcdef0123456789-b895"

func TestTraffic(t *testing.T) {
	ResetTraffic()
	meta := &C.Metadata{Type: C.TUN, Process: "chrome.exe", Host: "www.youtube.com"}
	for _, chain := range []C.Chain{{"DIRECT", "MAIN-VPN"}, {"REJECT"}, {wire, "PROBE-SELECT-3"}, {}, {"cvpn-????????????????????????????????-abc"}} {
		if m := NewMeter(meta, chain); m != nil {
			t.Fatalf("counted %v", chain)
		}
	}
	m := NewMeter(meta, C.Chain{wire, "COUNTRY_DE", "MAIN-VPN"})
	if m == nil {
		t.Fatal("no meter")
	}
	m.addDay(20261212, 6812, 351)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 1000; n++ {
				m.addDay(20261213, 3, 200)
			}
		}()
	}
	wg.Wait()
	snap := Traffic()
	if len(snap.Rows) != 2 {
		t.Fatal(snap)
	}
	for _, r := range snap.Rows {
		if r.App != "YouTube" || r.Provider != wire[5:37] {
			t.Fatal(r)
		}
		if r.Day == 20261213 && (r.Upload != 24000 || r.Download != 1600000) {
			t.Fatal(r)
		}
	}
	if s := Since(snap.Session, snap.Cursor); len(s.Rows) != 0 {
		t.Fatal("resent unchanged totals")
	}
	m.addDay(20261213, 9, 2)
	for i := 0; i < 2; i++ {
		s := Since(snap.Session, snap.Cursor)
		if len(s.Rows) != 1 || s.Rows[0].Upload != 24009 {
			t.Fatal("lost snapshot on retry", s)
		}
	}
	if s := Since("wrong-session", snap.Cursor); len(s.Rows) != 2 {
		t.Fatal("reused old session cursor")
	}
	ResetTraffic()
	m.addDay(20261213, 1, 1)
	if s := Traffic(); s.Session == snap.Session || len(s.Rows) != 1 || s.Rows[0].Download != 1 {
		t.Fatal(s)
	}
	meta.Host = "fakeyoutube.com"
	if m := NewMeter(meta, C.Chain{wire}); m.app != "chrome.exe" {
		t.Fatal(m.app)
	}
	meta.Type = C.INNER
	if NewMeter(meta, C.Chain{wire}) != nil {
		t.Fatal("core traffic included")
	}
}

func TestWatch(t *testing.T) {
	q := D.Question{Name: "sample.invalid.", Qtype: D.TypeA}
	if _, tr := Begin(context.Background(), q); tr != nil {
		t.Fatal("inactive watch")
	}
	id := StartWatch()
	defer StopWatch(id)
	ctx, tr := Begin(context.Background(), q)
	if _, tr2 := Begin(ctx, q); tr2 != nil {
		t.Fatal("duplicate observation")
	}
	msg := &D.Msg{}
	Upstream(ctx, msg, "https://a:b@resolver.invalid/q?s=redacted")
	tr.End(msg, nil, "raw")
	rows, ok := Queries(id, 0)
	if !ok || len(rows) != 1 || rows[0].Source != "resolver.invalid" || rows[0].Domain != "sample.invalid" {
		t.Fatal(rows)
	}
	for i := 0; i < maxQueries+5; i++ {
		ctx, tr := Begin(context.Background(), q)
		Cached(ctx)
		tr.End(msg, nil, "raw")
	}
	rows, ok = Queries(id, 0)
	if !ok || len(rows) != maxQueries || rows[0].ID != 7 || !rows[0].Cached {
		t.Fatal(len(rows))
	}
	StopWatch(id)
	if _, ok = Queries(id, 0); ok {
		t.Fatal("stale watch")
	}
}
