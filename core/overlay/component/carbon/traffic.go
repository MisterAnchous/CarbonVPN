// SPDX-License-Identifier: GPL-3.0-only
// CarbonVPN local instrumentation. The app persists only daily byte totals.
package carbon

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type TrafficKey struct {
	Day      int    `json:"day"`
	Provider string `json:"provider"`
	App      string `json:"app"`
}

type TrafficRow struct {
	TrafficKey
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
}

type Snapshot struct {
	Cursor  uint64       `json:"cursor"`
	Session string       `json:"session"`
	Rows    []TrafficRow `json:"rows"`
}

type counter struct {
	epoch    uint64
	day      int
	up, down atomic.Int64
	// Only read and written under the snapshot lock.
	seenUp, seenDown int64
	changed          uint64
}

var traffic = struct {
	sync.Mutex
	cursor  uint64
	session string
	byKey   map[TrafficKey]*counter
	epoch   atomic.Uint64
	latest  int
}{session: utils.NewUUIDV4().String(), byKey: make(map[TrafficKey]*counter)}

// One meter per tracker. Long-lived connections rebind on a local date change
// and after a history reset. Contention is confined to the first write.
type Meter struct {
	provider, app string
	current       atomic.Pointer[counter]
}

var (
	cachedDay    atomic.Int64
	dayClockOnce sync.Once
)

func dayOf(now time.Time) int {
	y, m, d := now.Date()
	return y*10000 + int(m)*100 + d
}

func startDayClock() {
	cachedDay.Store(int64(dayOf(time.Now())))
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for now := range ticker.C {
			if d := int64(dayOf(now)); cachedDay.Load() != d {
				cachedDay.Store(d)
			}
		}
	}()
}

// currentDay avoids calling time.Now() and local timezone conversion on every packet.
func currentDay() int {
	if d := cachedDay.Load(); d != 0 {
		return int(d)
	}
	dayClockOnce.Do(startDayClock)
	return int(cachedDay.Load())
}

func (m *Meter) Add(upload, download int64) {
	if m == nil || (upload <= 0 && download <= 0) {
		return
	}
	m.addDay(currentDay(), upload, download)
}

func (m *Meter) addDay(day int, upload, download int64) {
	c := m.current.Load()
	if c == nil || c.day != day || c.epoch != traffic.epoch.Load() {
		key := TrafficKey{Day: day, Provider: m.provider, App: m.app}
		traffic.Lock()
		if day > traffic.latest {
			traffic.latest = day
			// Keep more than the UI's 12 months even if the core never restarts.
			for old := range traffic.byKey {
				if old.Day < day-10000 {
					delete(traffic.byKey, old)
				}
			}
		}
		c = traffic.byKey[key]
		if c == nil {
			c = &counter{epoch: traffic.epoch.Load(), day: day}
			traffic.byKey[key] = c
		}
		m.current.Store(c)
		traffic.Unlock()
	}
	if upload > 0 {
		c.up.Add(upload)
	}
	if download > 0 {
		c.down.Add(download)
	}
}

// Traffic returns absolute values for this process. A replay after a failed
// HTTP response or database commit therefore cannot count a transfer twice.
func Traffic() Snapshot {
	return Since("", 0)
}

// Each receiver advances its own cursor only after storing all rows. Keep
// absolute values and the last revision, so missing a response is harmless.
func Since(session string, after uint64) Snapshot {
	traffic.Lock()
	defer traffic.Unlock()
	if session != traffic.session || after > traffic.cursor {
		after = 0
	}
	traffic.cursor++
	rows := make([]TrafficRow, 0)
	for k, c := range traffic.byKey {
		up, down := c.up.Load(), c.down.Load()
		if c.seenUp != up || c.seenDown != down {
			c.seenUp, c.seenDown, c.changed = up, down, traffic.cursor
		}
		if c.changed > after {
			rows = append(rows, TrafficRow{TrafficKey: k, Upload: up, Download: down})
		}
	}
	return Snapshot{Session: traffic.session, Cursor: traffic.cursor, Rows: rows}
}

func ResetTraffic() {
	traffic.Lock()
	defer traffic.Unlock()
	traffic.session = utils.NewUUIDV4().String()
	traffic.byKey = make(map[TrafficKey]*counter)
	traffic.latest = 0
	traffic.cursor = 0
	traffic.epoch.Add(1)
}

func IsServer(wire string) bool {
	if !strings.HasPrefix(wire, "cvpn-") || len(wire) < 39 || wire[37] != '-' {
		return false
	}
	_, err := hex.DecodeString(wire[5:37])
	return err == nil
}

// The first hop is the actual outbound, including in url-test and select
// groups. Only CarbonVPN's generated proxy names carry a provider identity.
func NewMeter(meta *C.Metadata, chain C.Chain) *Meter {
	if meta == nil || meta.Type == C.INNER || len(chain) == 0 ||
		strings.HasPrefix(meta.InName, "carbonvpn-probe-http") {
		return nil
	}
	for _, hop := range chain {
		if hop == "PROBE-SELECT" || strings.HasPrefix(hop, "PROBE-SELECT-") {
			return nil
		}
	}
	wire := chain.Last()
	if !IsServer(wire) {
		return nil
	}
	provider := wire[5:37]
	process := meta.Process
	if process == "" {
		process = meta.ProcessPath
	}
	process = strings.ToLower(filepath.Base(strings.ReplaceAll(process, "\\", "/")))
	switch process {
	case "carbonvpn.exe", "carbonvpn.guard.exe", "mihomo.exe":
		return nil
	case ".", "/", "\\", "":
		process = "unknown"
	}
	host := meta.SniffHost
	if host == "" {
		host = meta.Host
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, service := range services {
		for _, zone := range service.zones {
			if host == zone || strings.HasSuffix(host, "."+zone) {
				return &Meter{provider: provider, app: service.id}
			}
		}
	}
	return &Meter{provider: provider, app: process}
}

var services = []struct {
	id    string
	zones []string
}{
	{"YouTube", []string{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com"}},
	{"Telegram", []string{"telegram.org", "t.me", "telegram.me", "telesco.pe"}},
	{"Discord", []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"}},
	{"Twitch", []string{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"}},
	{"Spotify", []string{"spotify.com", "scdn.co", "spotifycdn.com"}},
	{"Netflix", []string{"netflix.com", "nflxvideo.net", "nflximg.net"}},
}
