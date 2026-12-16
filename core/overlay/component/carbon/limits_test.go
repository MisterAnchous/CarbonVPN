// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestSpeedLimits(t *testing.T) {
	defer SetSpeedLimits([]SpeedLimit{})
	first := NewAppFlow(&C.Metadata{Process: "Chrome.EXE"})
	second := NewAppFlow(&C.Metadata{ProcessPath: "chrome.exe"})
	other := NewAppFlow(&C.Metadata{Process: "game.exe"})
	limit := SpeedLimit{Process: "chrome.exe", Download: 60}
	if !SetSpeedLimits([]SpeedLimit{limit}) {
		t.Fatal("valid rule rejected")
	}
	b := (*currentLimits.Load())[first.name]
	if b == nil || (*currentLimits.Load())[second.name] != b {
		t.Fatal("separate clocks for one process")
	}
	for _, bad := range []SpeedLimit{{"Chrome.exe", 1, 1}, {"a.exe", 0, 0}, {"bad", 1, 0}, {"b.exe", -1, 0}, {"b.exe", 0, 10001}} {
		if SetSpeedLimits([]SpeedLimit{limit, bad}) {
			t.Fatal("invalid update accepted", bad)
		}
	}
	if !SetSpeedLimits([]SpeedLimit{limit, {"other.exe", 0, 1}}) || (*currentLimits.Load())[first.name] != b {
		t.Fatal("unrelated update reset budget")
	}
	other.Pace(0, 750000)
	first.Pace(750000, 0)
	if !b.down.next.IsZero() || !b.up.next.IsZero() {
		t.Fatal("unlimited traffic consumed budget")
	}
	if d := b.down.reserve(750000); d != 98*time.Millisecond {
		t.Fatal(d)
	}
	SetSpeedLimits([]SpeedLimit{})
	select {
	case <-b.replaced:
	default:
		t.Fatal("old waiters not released")
	}
	first.Close()
	first.Close()
}
