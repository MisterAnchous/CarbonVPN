// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	D "github.com/miekg/dns"
)

const maxQueries = 2000
const maxUpstreamEntries = 1024
const watchLease = 5 * time.Second

type Query struct {
	ID      uint64   `json:"id"`
	Time    int64    `json:"time"`
	Domain  string   `json:"domain"`
	Type    string   `json:"type"`
	Source  string   `json:"source"`
	Answers []string `json:"answers"`
	Code    string   `json:"code"`
	Elapsed int64    `json:"elapsed"`
	Cached  bool     `json:"cached"`
}

type watch struct {
	id           string
	entries      [maxQueries]Query
	seq          uint64
	until        time.Time
	timer        *time.Timer
	upstreamMu   sync.RWMutex
	curUpstream  map[*D.Msg]string
	prevUpstream map[*D.Msg]string
}

func (w *watch) recordUpstream(msg *D.Msg, addr string) {
	if w == nil || msg == nil || addr == "" {
		return
	}
	w.upstreamMu.Lock()
	if w.curUpstream == nil {
		w.curUpstream = make(map[*D.Msg]string, 64)
	} else if len(w.curUpstream) >= maxUpstreamEntries {
		w.prevUpstream = w.curUpstream
		w.curUpstream = make(map[*D.Msg]string, 64)
	}
	w.curUpstream[msg] = addr
	w.upstreamMu.Unlock()
}

func (w *watch) lookupUpstream(msg *D.Msg) (string, bool) {
	if w == nil || msg == nil {
		return "", false
	}
	w.upstreamMu.RLock()
	addr, ok := w.curUpstream[msg]
	if !ok && w.prevUpstream != nil {
		addr, ok = w.prevUpstream[msg]
	}
	w.upstreamMu.RUnlock()
	return addr, ok
}

var active atomic.Pointer[watch]
var dnsLock sync.Mutex

func StartWatch() string {
	dnsLock.Lock()
	defer dnsLock.Unlock()
	if old := active.Load(); old != nil {
		old.timer.Stop()
	}
	w := &watch{id: utils.NewUUIDV4().String(), until: time.Now().Add(watchLease)}
	active.Store(w)
	w.timer = time.AfterFunc(watchLease, func() {
		dnsLock.Lock()
		defer dnsLock.Unlock()
		if active.Load() != w {
			return
		}
		if left := time.Until(w.until); left > 0 {
			w.timer.Reset(left)
			return
		}
		active.Store(nil)
	})
	return w.id
}

func StopWatch(id string) {
	dnsLock.Lock()
	defer dnsLock.Unlock()
	if w := active.Load(); w != nil && w.id == id {
		w.timer.Stop()
		active.Store(nil)
	}
}

func Queries(id string, after uint64) ([]Query, bool) {
	dnsLock.Lock()
	defer dnsLock.Unlock()
	w := active.Load()
	if w == nil || w.id != id || time.Now().After(w.until) {
		return nil, false
	}
	w.until = time.Now().Add(watchLease)
	if w.seq > maxQueries && after < w.seq-maxQueries {
		after = w.seq - maxQueries
	}
	entries := make([]Query, 0)
	for i := after; i < w.seq; i++ {
		entries = append(entries, w.entries[i%maxQueries])
	}
	return entries, true
}

type traceKey struct{}
type Trace struct {
	owner    *watch
	started  time.Time
	q        D.Question
	cached   atomic.Bool
	upstream sync.Map
}

// A ServeMsg may go through ExchangeContext. Record it only once and
// associate the upstream with the winning DNS answer, never a losing race.
func Begin(ctx context.Context, question D.Question) (context.Context, *Trace) {
	owner := active.Load()
	if owner == nil || From(ctx) != nil {
		return ctx, nil
	}
	t := &Trace{owner: owner, started: time.Now(), q: question}
	return context.WithValue(ctx, traceKey{}, t), t
}
func From(ctx context.Context) *Trace {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	return t
}
func Carry(parent, child context.Context) context.Context {
	if t := From(parent); t != nil {
		return context.WithValue(child, traceKey{}, t)
	}
	return child
}
func Cached(ctx context.Context) {
	if t := From(ctx); t != nil {
		t.cached.Store(true)
	}
}
func sanitizeUpstreamAddr(addr string) string {
	// Never expose resolver URLs, credentials, query strings or paths.
	if u, err := url.Parse(addr); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	if strings.ContainsAny(addr, "/?#@") {
		return "DNS"
	}
	return addr
}

func Upstream(ctx context.Context, msg *D.Msg, addr string) {
	if msg == nil {
		return
	}
	t := From(ctx)
	owner := active.Load()
	if t == nil && owner == nil {
		return
	}
	clean := sanitizeUpstreamAddr(addr)
	if t != nil {
		t.upstream.Store(msg, clean)
		t.owner.recordUpstream(msg, clean)
		if owner != nil && owner != t.owner {
			owner.recordUpstream(msg, clean)
		}
		return
	}
	owner.recordUpstream(msg, clean)
}
func Copied(ctx context.Context, from, to *D.Msg) {
	t := From(ctx)
	if t == nil || from == nil || to == nil {
		return
	}
	if v, ok := t.upstream.Load(from); ok {
		t.upstream.Store(to, v)
		return
	}
	if addr, ok := t.owner.lookupUpstream(from); ok {
		t.upstream.Store(to, addr)
	}
}

func (t *Trace) End(msg *D.Msg, err error, kind string) {
	if t == nil || t.owner != active.Load() {
		return
	}
	source := "DNS"
	if kind == "host" {
		source = "Hosts"
	} else if kind == "fakeip" {
		source = "Fake IP"
	} else if t.cached.Load() {
		source = "Cache"
	} else if v, ok := t.upstream.Load(msg); ok {
		source = v.(string)
	} else if addr, ok := t.owner.lookupUpstream(msg); ok {
		source = addr
	}
	q := Query{Time: t.started.UnixMilli(), Domain: strings.TrimSuffix(t.q.Name, "."), Type: D.Type(t.q.Qtype).String(),
		Cached: t.cached.Load(), Source: source, Elapsed: time.Since(t.started).Milliseconds(), Answers: []string{}, Code: "ERROR"}
	if msg != nil && err == nil {
		q.Code = D.RcodeToString[msg.Rcode]
		if q.Code == "" {
			q.Code = "UNKNOWN"
		}
		for _, rr := range msg.Answer {
			switch a := rr.(type) {
			case *D.A:
				q.Answers = append(q.Answers, a.A.String())
			case *D.AAAA:
				q.Answers = append(q.Answers, a.AAAA.String())
			case *D.CNAME:
				q.Answers = append(q.Answers, strings.TrimSuffix(a.Target, "."))
			case *D.PTR:
				q.Answers = append(q.Answers, strings.TrimSuffix(a.Ptr, "."))
			}
			if len(q.Answers) == 16 {
				break
			}
		}
	}
	dnsLock.Lock()
	defer dnsLock.Unlock()
	w := t.owner
	if w != active.Load() || time.Now().After(w.until) {
		return
	}
	w.seq++
	q.ID = w.seq
	w.entries[(q.ID-1)%maxQueries] = q
}
