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
		if sample.observe(start.Add(time.Duration(i)*time.Second), step.up, step.down, false) != step.want {
			t.Fatalf("unexpected signal at sample %d", i)
		}
	}
}

func TestGoogleFirstResponse(t *testing.T) {
	start := time.Now()
	var wait, regular, answered, idle healthSample
	var down int64
	for i := 0; i <= 10; i++ {
		now := start.Add(time.Duration(i) * 500 * time.Millisecond)
		if wait.observe(now, 1, 0, true) != (i == 2) ||
			regular.observe(now, 1, 0, false) ||
			answered.observe(now, 1, down, true) ||
			idle.observe(now, 0, 0, true) {
			t.Fatalf("unexpected first-response signal at sample %d", i)
		}
		down = 1
	}
}

func TestGoogleGateTakesPrecedence(t *testing.T) {
	for _, tc := range []struct {
		chain []string
		want  string
	}{
		{[]string{"node", "MAIN-VPN", "ANTIGRAVITY-ROUTE"}, "ANTIGRAVITY-ROUTE"},
		{[]string{"node", "SMART_GOOGLE_AI", "GEMINI-ROUTE"}, "GEMINI-ROUTE"},
		{[]string{"node", "ANTIGRAVITY-RESERVE", "ANTIGRAVITY-ROUTE", "PROBE-SELECT-2"}, ""},
		{[]string{"node", "MAIN-VPN", "PROBE-SELECT"}, ""},
		{[]string{"node", "TUNNEL_x", "MAIN-VPN"}, "TUNNEL_x"},
		{[]string{"DIRECT", "GEMINI-ROUTE-extra"}, ""},
	} {
		if got := carbon.HealthRoute(tc.chain); got != tc.want {
			t.Fatalf("%v: got %q, want %q", tc.chain, got, tc.want)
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
