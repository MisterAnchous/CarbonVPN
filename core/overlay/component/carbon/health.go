// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"strings"
	"sync"
	"time"
	"unicode"
)

const maxSignals = 256

// A hint can trigger a probe, never a route change on its own. No flow metadata,
// addresses, payloads, errors or node names leave the core.
func HealthGroup(name string) bool {
	if name == "MAIN-VPN" || name == "SMART_GOOGLE_AI" || name == "CHROME-UDP-443" {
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
