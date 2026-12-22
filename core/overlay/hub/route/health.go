// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/component/carbon"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// Sample existing atomic counters on demand, without changes to the packet path.
// Regular conversations require continued uploads after a previous reply.
// A Google TLS client can instead be waiting for its very first reply.
type healthSample struct {
	up, down int64
	pending  time.Time
	reported bool
}

func (s *healthSample) observe(now time.Time, up, down int64, googleTCP bool) bool {
	advanced := up > s.up
	delay := 3 * time.Second
	if googleTCP && up > 0 && down == 0 {
		delay = time.Second
		if s.pending.IsZero() {
			s.pending = now
		}
	} else if down != s.down || !advanced || down == 0 {
		s.pending = time.Time{}
		if down != s.down {
			s.reported = false
		}
	} else if s.pending.IsZero() {
		s.pending = now
	}
	s.up, s.down = up, down
	if !s.reported && !s.pending.IsZero() && now.Sub(s.pending) >= delay {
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
			if group := carbon.HealthRoute(info.Chain); group != "" {
				s := m.previous[info.UUID]
				googleTCP := carbon.GoogleGroup(group) && info.Metadata != nil && info.Metadata.NetWork == C.TCP
				if s.observe(now, info.UploadTotal.Load(), info.DownloadTotal.Load(), googleTCP) && len(signals) < 256 {
					signals[group] = true
				}
				next[info.UUID] = s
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
