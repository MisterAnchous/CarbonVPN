// SPDX-License-Identifier: GPL-3.0-only
package route

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRegionBoundary(t *testing.T) {
	for _, host := range []string{"", "localhost", "127.0.0.1", "eu-central-1/extra", "direct"} {
		if regionHost(host) != "" {
			t.Fatal(host)
		}
	}
	for _, addr := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "198.18.1.1", "100.64.0.1",
		"0.0.0.0", "192.168.1.1", "224.0.0.1", "::1", "fc00::1", "192.0.2.4"} {
		if gameIP(netip.MustParseAddr(addr)) {
			t.Fatal(addr)
		}
	}
	if !gameIP(netip.MustParseAddr("1.1.1.1")) || regionHost("eu-central-1") == "" {
		t.Fatal()
	}
	var g gameCheck
	now := time.Now()
	if !g.allow(now) || g.allow(now.Add(14*time.Second)) || !g.allow(now.Add(15*time.Second)) {
		t.Fatal()
	}
}

func TestRegionLoopback(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	go func() {
		for n := 0; n < gameSamples; n++ {
			response := make([]byte, 32)
			size, caller, err := server.ReadFrom(response)
			if err != nil || size != 20 || response[1] != 1 {
				return
			}
			response[0] = 1
			binary.BigEndian.PutUint16(response[2:4], 12)
			response[21] = 0x20
			response[23] = 8
			response[25] = 1
			if n == 2 {
				response[9] ^= 1
			}
			if n == 4 {
				continue
			}
			server.WriteTo(response, caller)
		}
	}()
	scores := probeRegion(ctx, client, server.LocalAddr().(*net.UDPAddr).AddrPort())
	for i, score := range scores {
		if (score == 0) != (i == 2 || i == 4) {
			t.Fatal(scores)
		}
	}
}

func TestRegionCancellation(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v := probeRegion(ctx, conn, conn.LocalAddr().(*net.UDPAddr).AddrPort()); v != [gameSamples]int{} {
		t.Fatal(v)
	}
}
