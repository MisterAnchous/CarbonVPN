// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/carbon"
)

func TestOneWayConversation(t *testing.T) {
	var sample healthSample
	start := time.Now()
	for i, step := range []struct {
		up, down int64
		want     bool
	}{
		{1, 1, false}, {1, 1, false}, {1, 1, false}, {1, 1, false}, {1, 1, false},
		{2, 1, false}, {3, 1, false}, {4, 1, false}, {5, 1, true}, {6, 1, false},
		{7, 2, false}, {8, 2, false}, {9, 2, false}, {10, 2, false}, {11, 2, true},
	} {
		if sample.observe(start.Add(time.Duration(i)*time.Second), step.up, step.down) != step.want {
			t.Fatalf("unexpected signal at sample %d", i)
		}
	}
}

func TestCoalesceFailures(t *testing.T) {
	carbon.DialFailed("DIRECT")
	carbon.DialFailed("TUNNEL_invalid/request")
	carbon.DialFailed("MAIN-VPN")
	carbon.DialFailed("MAIN-VPN")
	if got := carbon.TakeFailures(time.Now()); len(got) != 1 || !got["MAIN-VPN"] {
		t.Fatal(got)
	}
	carbon.DialFailed("TUNNEL_x")
	if len(carbon.TakeFailures(time.Now().Add(time.Minute))) != 0 {
		t.Fatal("stale hint")
	}
}
