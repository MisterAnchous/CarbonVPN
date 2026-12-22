// SPDX-License-Identifier: GPL-3.0-only
package tunnel

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// An exit name can survive a change of endpoint, credentials or first hop.
// Retain only fingerprints and dependency names, never the serialized secrets.
type CarbonRoutes map[string]carbonDefinition

type carbonDefinition struct {
	digest [32]byte
	deps   []string
}

func NewCarbonRoutes(nodes, groups []map[string]any) CarbonRoutes {
	defs := make(CarbonRoutes, len(nodes)+len(groups))
	for _, entries := range [][]map[string]any{nodes, groups} {
		for _, raw := range entries {
			name, _ := raw["name"].(string)
			b, err := json.Marshal(raw)
			if err != nil {
				continue // unknown identities are never retained across reloads
			}
			def := carbonDefinition{digest: sha256.Sum256(b)}
			if hop, _ := raw["dialer-proxy"].(string); hop != "" {
				def.deps = append(def.deps, hop)
			}
			switch members := raw["proxies"].(type) {
			case []any:
				for _, member := range members {
					if s, ok := member.(string); ok {
						def.deps = append(def.deps, s)
					}
				}
			case []string:
				def.deps = append(def.deps, members...)
			}
			defs[name] = def
		}
	}
	return defs
}

type carbonPolicy struct{ routes CarbonRoutes }

var (
	carbonEpoch    atomic.Pointer[carbonPolicy]
	carbonUpdate   sync.Mutex
	carbonPrevious CarbonRoutes
)

// Suspend gates new external dials while upstream replaces its proxy/rule maps.
// No lock is held across a network dial. Existing flows are checked only at
// commit, never per packet. The old policy is immutable for late completions.
func SuspendCarbonRoutes() {
	carbonUpdate.Lock()
	defer carbonUpdate.Unlock()
	if old := carbonEpoch.Swap(nil); old != nil {
		carbonPrevious = old.routes
	}
}

func CommitCarbonRoutes(next CarbonRoutes) {
	carbonUpdate.Lock()
	defer carbonUpdate.Unlock()
	carbonEpoch.Store(&carbonPolicy{next})
	unchanged := make(map[string]bool)
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		info := c.Info()
		if info.Metadata.Type != C.INNER &&
			!carbonPermitted(info.Metadata, info.Chain, carbonPrevious, next, unchanged) {
			_ = c.Close()
		}
		return true
	})
	carbonPrevious = nil
}

// Check the actual member of an automatic group, not whichever member won
// the most recent latency test. A dialer dependency may itself be a group.
func carbonSame(name string, old, next CarbonRoutes, memo map[string]bool) bool {
	if name == "DIRECT" || name == "REJECT" {
		return true
	}
	if ok, found := memo[name]; found {
		return ok
	}
	prev, found := old[name]
	curr, exists := next[name]
	memo[name] = false
	if !found || !exists || prev.digest != curr.digest {
		return false
	}
	for _, dep := range curr.deps {
		if !carbonSame(dep, old, next, memo) {
			return false
		}
	}
	memo[name] = true
	return true
}

func carbonPermitted(metadata *C.Metadata, chain C.Chain, old, next CarbonRoutes, memo map[string]bool) bool {
	if len(chain) == 0 || !carbonSame(chain[0], old, next, memo) {
		return false
	}
	// Reuse the metadata already attached to this flow. Rechecking an open
	// socket must not cause a fresh DNS lookup or a process lookup by port.
	target := metadata.SpecialProxy
	if target == "" {
		p, _, err := match(metadata.Clone(), C.RuleMatchHelper{})
		if err != nil || p == nil {
			return false
		}
		target = p.Name()
	}
	if target != chain[len(chain)-1] {
		return false
	}
	for i := 1; i < len(chain); i++ {
		p := proxies[chain[i]]
		if p == nil {
			return false
		}
		if p.Type() == C.Selector {
			member := p.Unwrap(metadata, false)
			if member == nil || member.Name() != chain[i-1] {
				return false
			}
		} else if !slices.Contains(next[chain[i]].deps, chain[i-1]) {
			return false
		}
	}
	return true
}

func carbonAdmit(start *carbonPolicy, metadata *C.Metadata, chain C.Chain) bool {
	if metadata.Type == C.INNER {
		return true
	}
	if start == nil {
		return false
	}
	if start == carbonEpoch.Load() {
		return true
	}
	carbonUpdate.Lock()
	defer carbonUpdate.Unlock()
	current := carbonEpoch.Load()
	return current != nil && carbonPermitted(metadata, chain, start.routes, current.routes, make(map[string]bool))
}

func SelectCarbonRoute(proxy C.Proxy, set func(string) error, name string) error {
	carbonUpdate.Lock()
	defer carbonUpdate.Unlock()
	current := carbonEpoch.Load()
	if current == nil || proxies[proxy.Name()] != proxy {
		return errors.New("configuration changed")
	}
	member := proxy.Unwrap(nil, false)
	if err := set(name); err != nil {
		return err
	}
	group := proxy.Name()
	if (member != nil && member.Name() == name) || strings.HasPrefix(group, "PROBE-SELECT") {
		return nil
	}
	carbonEpoch.Store(&carbonPolicy{current.routes})
	// Service selectors are provisional until the client verifies the
	// actual gate. Keep healthy sessions on rollback. A policy reload or
	// change of MAIN-VPN still validates all affected service flows.
	if group == "ANTIGRAVITY-ROUTE" || group == "ANTIGRAVITY-RESERVE" ||
		group == "GEMINI-ROUTE" || group == "SMART_GOOGLE_AI" {
		return nil
	}
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		chain := c.Info().Chain
		if i := slices.Index(chain, group); i > 0 && chain[i-1] != name {
			_ = c.Close()
		}
		return true
	})
	return nil
}
