// In-memory WireGuard peer. Only the test process reads the one-use profile via a private pipe.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"github.com/metacubex/wireguard-go/tun"
	"net"
	"os"
)

type echo struct {
	queue  chan []byte
	events chan tun.Event
}

func (e *echo) File() *os.File           { return nil }
func (e *echo) MTU() (int, error)        { return 1280, nil }
func (e *echo) Name() (string, error)    { return "memory", nil }
func (e *echo) Events() <-chan tun.Event { return e.events }
func (e *echo) BatchSize() int           { return 1 }
func (e *echo) Close() error             { close(e.queue); close(e.events); return nil }
func (e *echo) Read(b [][]byte, s []int, off int) (int, error) {
	p, ok := <-e.queue
	if !ok {
		return 0, os.ErrClosed
	}
	s[0] = copy(b[0][off:], p)
	return 1, nil
}
func (e *echo) Write(b [][]byte, off int) (int, error) {
	for _, raw := range b {
		p := append([]byte(nil), raw[off:]...)
		if len(p) < 28 || p[0] != 0x45 || p[9] != 17 || string(p[28:]) != "Stage15-WG" {
			continue
		}
		for i := 12; i < 16; i++ {
			p[i], p[i+4] = p[i+4], p[i]
		}
		for i := 20; i < 22; i++ {
			p[i], p[i+2] = p[i+2], p[i]
		}
		e.queue <- p
	}
	return len(b), nil
}

type bind struct {
	conn.Bind
	socket *net.UDPConn
}

func (b *bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		return nil, 0, err
	}
	b.socket = s
	return []conn.ReceiveFunc{func(p [][]byte, sz []int, ep []conn.Endpoint) (int, error) {
		n, a, err := s.ReadFromUDPAddrPort(p[0])
		if err != nil {
			return 0, err
		}
		sz[0] = n
		ep[0] = &conn.StdNetEndpoint{AddrPort: a}
		return 1, nil
	}}, s.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *bind) BatchSize() int { return 1 }
func (b *bind) Close() error {
	if b.socket != nil {
		return b.socket.Close()
	}
	return nil
}
func (b *bind) Send(ps [][]byte, ep conn.Endpoint) error {
	for _, p := range ps {
		if _, err := b.socket.WriteToUDPAddrPort(p, ep.(*conn.StdNetEndpoint).AddrPort); err != nil {
			return err
		}
	}
	return nil
}
func main() {
	if os.Getenv("CVPN_LOOPBACK_TEST") != "1" {
		return
	}
	server, _ := ecdh.X25519().GenerateKey(rand.Reader)
	client, _ := ecdh.X25519().GenerateKey(rand.Reader)
	b := &bind{Bind: conn.NewStdNetBind()}
	dev := device.NewDevice(&echo{make(chan []byte, 10), make(chan tun.Event)}, b, device.NewLogger(device.LogLevelSilent, ""), 1)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=10.7.0.2/32\n", server.Bytes(), client.PublicKey().Bytes())); err != nil {
		panic("config")
	}
	if dev.Up() != nil {
		panic("up")
	}
	fmt.Printf("[Interface]\nPrivateKey = %s\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\n\n", base64.StdEncoding.EncodeToString(client.Bytes()), base64.StdEncoding.EncodeToString(server.PublicKey().Bytes()), b.socket.LocalAddr())
	os.Stdin.Read(make([]byte, 1))
	dev.Close()
}
