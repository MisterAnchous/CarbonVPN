// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"context"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	D "github.com/miekg/dns"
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

func TestWatchSingleflightPreservesUpstreamSource(t *testing.T) {
	id := StartWatch()
	defer StopWatch(id)

	q := D.Question{Name: "parallel.invalid.", Qtype: D.TypeA}
	// Caller A (singleflight leader) and Caller B (deduplicated follower) have distinct Traces.
	ctxA, trA := Begin(context.Background(), q)
	ctxB, trB := Begin(context.Background(), q)
	if trA == nil || trB == nil {
		t.Fatal("expected active traces")
	}

	sharedAnswer := &D.Msg{}
	sharedAnswer.SetQuestion(q.Name, q.Qtype)
	// Upstream runs only inside leader A's singleflight callback.
	Upstream(ctxA, sharedAnswer, "https://1.1.1.1/dns-query")

	// Both callers copy sharedAnswer when singleflight returns shared=true.
	copyA := sharedAnswer.Copy()
	Copied(ctxA, sharedAnswer, copyA)
	copyB := sharedAnswer.Copy()
	Copied(ctxB, sharedAnswer, copyB)

	trA.End(copyA, nil, "raw")
	trB.End(copyB, nil, "raw")

	// Also verify follower when leader had no Trace (e.g. background continueFetch).
	ctxC, trC := Begin(context.Background(), q)
	bgAnswer := &D.Msg{}
	bgAnswer.SetQuestion(q.Name, q.Qtype)
	Upstream(context.Background(), bgAnswer, "tls://8.8.8.8:853")
	copyC := bgAnswer.Copy()
	Copied(ctxC, bgAnswer, copyC)
	trC.End(copyC, nil, "raw")

	rows, ok := Queries(id, 0)
	if !ok || len(rows) != 3 {
		t.Fatalf("expected 3 rows, got %d (%v)", len(rows), rows)
	}
	if rows[0].Source != "1.1.1.1" {
		t.Fatalf("leader lost source: %+v", rows[0])
	}
	if rows[1].Source != "1.1.1.1" {
		t.Fatalf("singleflight follower degraded to %q instead of 1.1.1.1", rows[1].Source)
	}
	if rows[2].Source != "8.8.8.8" {
		t.Fatalf("follower of untraced leader degraded to %q instead of 8.8.8.8", rows[2].Source)
	}
}

func TestTrafficCachedDayClock(t *testing.T) {
	ResetTraffic()
	meta := &C.Metadata{Type: C.TUN, Process: "chrome.exe", Host: "example.invalid"}
	m := NewMeter(meta, C.Chain{wire})
	if m == nil {
		t.Fatal("expected meter")
	}

	expectedToday := dayOf(time.Now())
	if got := currentDay(); got != expectedToday {
		t.Fatalf("currentDay() = %d, want %d", got, expectedToday)
	}
	m.Add(120, 340)

	// Simulate midnight rollover via cachedDay without calling time.Now() on the hot path.
	prev := cachedDay.Swap(20261231)
	defer cachedDay.Store(prev)
	m.Add(10, 20)

	snap := Traffic()
	if len(snap.Rows) < 1 {
		t.Fatalf("expected traffic rows, got %+v", snap)
	}
	var foundRollover bool
	for _, r := range snap.Rows {
		if r.Day == 20261231 && r.Upload == 10 && r.Download == 20 {
			foundRollover = true
		}
	}
	if !foundRollover {
		t.Fatalf("expected cachedDay rollover bucket (20261231), got %+v", snap.Rows)
	}
}

func TestWatchDeferredTraceCompletesOnPanicAndCancellation(t *testing.T) {
	id := StartWatch()
	defer StopWatch(id)

	q := D.Question{Name: "panic-trace.invalid.", Qtype: D.TypeA}
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected simulated handler panic")
			}
		}()
		_, tr := Begin(context.Background(), q)
		if tr == nil {
			t.Fatal("expected active trace")
		}
		var (
			resp *D.Msg
			err  error
		)
		defer func() { tr.End(resp, err, "raw") }()
		panic("simulated handler failure")
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, tr2 := Begin(ctx, D.Question{Name: "cancelled.invalid.", Qtype: D.TypeAAAA})
	if tr2 == nil {
		t.Fatal("expected active trace for cancelled query")
	}
	tr2.End(nil, context.Canceled, "raw")

	rows, ok := Queries(id, 0)
	if !ok || len(rows) != 2 {
		t.Fatalf("expected 2 recorded traces, got %d (%+v)", len(rows), rows)
	}
	if rows[0].Domain != "panic-trace.invalid" || rows[0].Code != "ERROR" {
		t.Fatalf("unexpected panic trace row: %+v", rows[0])
	}
	if rows[1].Domain != "cancelled.invalid" || rows[1].Code != "ERROR" || rows[1].Type != "AAAA" {
		t.Fatalf("unexpected cancelled trace row: %+v", rows[1])
	}
}
