// SPDX-License-Identifier: GPL-3.0-only
package outbound

import (
	"context"
	"errors"
	"testing"
)

// Start queues a link-up event. Leave it pending so the test cannot pass
// merely because the event reader happened to run first.
type pendingLink struct {
	wireguardDevice
	started bool
}

func (l *pendingLink) Start() error {
	l.started = true
	return nil
}

type controlledPeer struct {
	wireguardGoDevice
	up func() error
}

func (p *controlledPeer) Up() error { return p.up() }

func TestCarbonWireGuardStartup(t *testing.T) {
	failure := errors.New("bind unavailable")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"first packet", nil},
		{"failed bind", failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &WireGuard{runCtx: context.Background()}
			link := &pendingLink{}
			calls := 0
			peer := &controlledPeer{up: func() error {
				calls++
				if !link.started || w.initOk.Load() || w.device != nil || w.tunDevice != nil {
					t.Fatal("device published before the link and peer were ready")
				}
				return tc.err
			}}
			err := w.startDevice(link, peer)
			if calls != 1 || !errors.Is(err, tc.err) {
				t.Fatalf("Up calls = %d, start error = %v, want %v", calls, err, tc.err)
			}
			if tc.err != nil {
				if w.initOk.Load() || w.device != nil || w.tunDevice != nil {
					t.Fatal("failed startup published a device")
				}
			} else if !w.initOk.Load() || w.device != peer || w.tunDevice != link {
				t.Fatal("fully started device unavailable for first packet")
			}
		})
	}
}
