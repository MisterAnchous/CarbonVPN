// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"strings"
	"sync"
	"time"
	"unicode"
)

const maxSignals = 256

func GoogleGroup(name string) bool {
	return name == "GEMINI-ROUTE" || name == "ANTIGRAVITY-ROUTE"
}

func probeGroup(name string) bool {
	return name == "PROBE-SELECT" || strings.HasPrefix(name, "PROBE-SELECT-")
}

// Chains begin with the exit. A service can use MAIN-VPN or a reserve, but
// the failure belongs to its own gate. Never feed a probe back into recovery.
func HealthRoute(chain []string) string {
	group := ""
	for _, hop := range chain {
		if probeGroup(hop) {
			return ""
		}
		if GoogleGroup(hop) || group == "" && HealthGroup(hop) {
			group = hop
		}
	}
	return group
}

// A hint can trigger a probe, never a route change on its own. No flow metadata,
// addresses, payloads, errors or node names leave the core.
func HealthGroup(name string) bool {
	if name == "MAIN-VPN" || name == "SMART_GOOGLE_AI" || name == "CHROME-UDP-443" || GoogleGroup(name) {
		return true
	}
	id, ok := strings.CutPrefix(name, "TUNNEL_")
	if !ok || id == "" || len(id) > 512 {
		return false
	}
	for _, c := range id {
		if c != '.' && c != '_' && c != '-' && !unicode.IsLetter(c) && !unicode.IsDigit(c) {
			return false
		}
	}
	return true
}

var failures = struct {
	sync.Mutex
	last map[string]time.Time
}{last: make(map[string]time.Time)}

func DialFailed(group string) {
	if !HealthGroup(group) {
		return
	}
	failures.Lock()
	defer failures.Unlock()
	if len(failures.last) < maxSignals {
		failures.last[group] = time.Now()
	}
}

func TakeFailures(now time.Time) map[string]bool {
	failures.Lock()
	defer failures.Unlock()
	out := make(map[string]bool)
	for group, last := range failures.last {
		delete(failures.last, group)
		if now.Sub(last) <= 5*time.Second {
			out[group] = true
		}
	}
	return out
}
