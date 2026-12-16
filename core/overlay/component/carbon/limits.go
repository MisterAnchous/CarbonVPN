// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

type SpeedLimit struct {
	Process  string `json:"process"`
	Download int    `json:"download"`
	Upload   int    `json:"upload"`
}

type pacer struct {
	mbps int
	mu   sync.Mutex
	next time.Time
}

// Reserve time on one clock for all sockets of this app and direction.
// Keep a small credit for timer jitter, never bank an idle connection's time.
func (p *pacer) reserve(bytes int64) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if floor := now.Add(-2 * time.Millisecond); p.next.Before(floor) {
		p.next = floor
	}
	p.next = p.next.Add(time.Duration(bytes * 8000 / int64(p.mbps)))
	return p.next.Sub(now)
}

type appBudget struct {
	down, up pacer
	replaced chan struct{}
}

type budgets map[string]*appBudget

var currentLimits atomic.Pointer[budgets]
var updateLimits sync.Mutex

// Publish the entire list atomically. Changing one app must not reset others.
func SetSpeedLimits(limits []SpeedLimit) bool {
	if limits == nil || len(limits) > 128 {
		return false
	}
	updateLimits.Lock()
	defer updateLimits.Unlock()
	var old budgets
	if prev := currentLimits.Load(); prev != nil {
		old = *prev
	}
	next := make(budgets, len(limits))
	for _, l := range limits {
		key := strings.ToLower(l.Process)
		if len(key) <= 4 || len(key) > 1020 || !strings.HasSuffix(key, ".exe") ||
			strings.ContainsAny(key, "/\\:\x00") || next[key] != nil ||
			l.Download < 0 || l.Download > 10000 || l.Upload < 0 || l.Upload > 10000 || l.Download+l.Upload == 0 {
			return false
		}
		b := old[key]
		if b == nil || b.down.mbps != l.Download || b.up.mbps != l.Upload {
			b = &appBudget{down: pacer{mbps: l.Download}, up: pacer{mbps: l.Upload}, replaced: make(chan struct{})}
		}
		next[key] = b
	}
	currentLimits.Store(&next)
	for key, b := range old {
		if next[key] != b {
			close(b.replaced)
		}
	}
	return true
}

// Unlike subscription counters, include DIRECT and never group by website.
type AppFlow struct {
	name string
	done chan struct{}
	once sync.Once
}

func NewAppFlow(m *C.Metadata) *AppFlow {
	if m == nil || m.Type == C.INNER || strings.HasPrefix(m.InName, "carbonvpn-probe-http") {
		return nil
	}
	name := m.Process
	if name == "" {
		name = filepath.Base(m.ProcessPath)
	}
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".exe") {
		return nil
	}
	return &AppFlow{name: name, done: make(chan struct{})}
}

func (f *AppFlow) Close() {
	if f != nil {
		f.once.Do(func() { close(f.done) })
	}
}

func (f *AppFlow) Pace(upload, download int64) {
	if f == nil {
		return
	}
	table := currentLimits.Load()
	if table == nil {
		return
	}
	b := (*table)[f.name]
	if b == nil {
		return
	}
	if upload > 0 && b.up.mbps > 0 {
		f.wait(b.up.reserve(upload), b.replaced)
	}
	if download > 0 && b.down.mbps > 0 {
		f.wait(b.down.reserve(download), b.replaced)
	}
}

func (f *AppFlow) wait(delay time.Duration, replaced <-chan struct{}) {
	if delay <= 0 {
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-replaced:
	case <-f.done:
	}
}
