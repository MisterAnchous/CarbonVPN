// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/component/carbon"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// Sample existing atomic counters on demand, without changes to the packet path.
// Require a previously responsive conversation and continued outgoing traffic.
// A pause, a closed connection and a download-only stream produce no signal.
type healthSample struct {
	up, down int64
	pending  time.Time
	reported bool
}

func (s *healthSample) observe(now time.Time, up, down int64) bool {
	advanced := up > s.up
	if down != s.down || !advanced || down == 0 {
		s.pending = time.Time{}
		if down != s.down {
			s.reported = false
		}
	} else if s.pending.IsZero() {
		s.pending = now
	}
	s.up, s.down = up, down
	if !s.reported && !s.pending.IsZero() && now.Sub(s.pending) >= 3*time.Second {
		s.reported = true
		return true
	}
	return false
}

type healthMonitor struct {
	sync.Mutex
	previous map[uuid.UUID]healthSample
	sampled  time.Time
}

func (m *healthMonitor) poll() []string {
	m.Lock()
	defer m.Unlock()
	now := time.Now()
	signals := carbon.TakeFailures(now)
	if now.Sub(m.sampled) > 3*time.Second {
		m.previous = nil
	}
	if now.Sub(m.sampled) >= 400*time.Millisecond {
		next := make(map[uuid.UUID]healthSample, len(m.previous))
		scanned := 0
		statistic.DefaultManager.Range(func(conn statistic.Tracker) bool {
			scanned++
			info := conn.Info()
			for _, group := range info.Chain {
				if !carbon.HealthGroup(group) {
					continue
				}
				s := m.previous[info.UUID]
				if s.observe(now, info.UploadTotal.Load(), info.DownloadTotal.Load()) && len(signals) < 256 {
					signals[group] = true
				}
				next[info.UUID] = s
				break
			}
			return scanned < 4096 && len(next) < 2048
		})
		m.previous = next
		m.sampled = now
	}
	out := make([]string, 0, len(signals))
	for group := range signals {
		out = append(out, group)
	}
	return out
}
