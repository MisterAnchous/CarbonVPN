// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
)

func TestParseFragmentRange(t *testing.T) {
	lo, hi := ParseFragmentRange("10-30", 10, 30, 1, 16384)
	if lo != 10 || hi != 30 {
		t.Fatalf("got %d-%d", lo, hi)
	}
	lo, hi = ParseFragmentRange("40-15", 10, 30, 1, 16384)
	if lo != 15 || hi != 40 {
		t.Fatalf("expected swapped bounds, got %d-%d", lo, hi)
	}
	lo, hi = ParseFragmentRange("25", 10, 30, 1, 16384)
	if lo != 25 || hi != 25 {
		t.Fatalf("expected single bound, got %d-%d", lo, hi)
	}
	lo, hi = ParseFragmentRange("invalid", 10, 30, 1, 16384)
	if lo != 10 || hi != 30 {
		t.Fatalf("expected fallback, got %d-%d", lo, hi)
	}
	lo, hi = ParseFragmentRange("0-99999", 10, 30, 1, 16384)
	if lo != 1 || hi != 16384 {
		t.Fatalf("expected clamped bounds, got %d-%d", lo, hi)
	}
}

type recordSpyConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (s *recordSpyConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	s.mu.Lock()
	s.writes = append(s.writes, cp)
	s.mu.Unlock()
	return s.Conn.Write(p)
}

func TestTLSFragmentConn_SplitsClientHelloAndCompletesRealTLS13Handshake(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "anti-dpi.example.invalid"},
		DNSNames:     []string{"anti-dpi.example.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})
		if err := srv.Handshake(); err != nil {
			serverErr <- err
			return
		}
		if srv.ConnectionState().ServerName != "anti-dpi.example.invalid" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srv, buf); err != nil {
			serverErr <- err
			return
		}
		_, err = srv.Write([]byte("pong"))
		serverErr <- err
	}()

	rawClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawClient.Close()

	spy := &recordSpyConn{Conn: rawClient}
	frag := newTLSFragmentConn(spy, 10, 20, 0, 1)

	client := tls.Client(frag, &tls.Config{
		ServerName:         "anti-dpi.example.invalid",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err := client.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed through tlsFragmentConn: %v", err)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "pong" {
		t.Fatalf("unexpected reply: %q", reply)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}

	spy.mu.Lock()
	defer spy.mu.Unlock()

	handshakeRecords := 0
	for _, w := range spy.writes {
		if len(w) >= 5 && w[0] == 0x16 && w[1] == 0x03 {
			recLen := int(w[3])<<8 | int(w[4])
			if recLen <= 20 && 5+recLen == len(w) {
				handshakeRecords++
				if bytes.Contains(w, []byte("anti-dpi.example.invalid")) {
					t.Fatalf("full SNI leaked inside a single fragmented TLS record (%d bytes)", len(w))
				}
			}
		}
	}
	if handshakeRecords < 5 {
		t.Fatalf("expected ClientHello to be split into >= 5 TLS records, got %d", handshakeRecords)
	}
}

func TestTLSFragmentConn_PassesNonTLSTrafficUntouched(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	spy := &recordSpyConn{Conn: c1}
	frag := newTLSFragmentConn(spy, 10, 20, 0, 0)

	msg := []byte("GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, len(msg))
		_, _ = io.ReadFull(c2, buf)
		done <- buf
	}()

	n, err := frag.Write(msg)
	if err != nil || n != len(msg) {
		t.Fatalf("write failed: n=%d err=%v", n, err)
	}
	got := <-done
	if !bytes.Equal(got, msg) {
		t.Fatalf("non-TLS payload modified")
	}
	if len(spy.writes) != 1 {
		t.Fatalf("non-TLS payload should not be fragmented, got %d writes", len(spy.writes))
	}
}

type splitHeaderConn struct {
	net.Conn
}

func (s *splitHeaderConn) Write(p []byte) (int, error) {
	if len(p) > 5 && p[0] == 0x16 && p[1] == 0x03 {
		// Force TLS header (5 bytes) and record body into separate Write calls.
		n1, err := s.Conn.Write(p[:5])
		if err != nil {
			return n1, err
		}
		n2, err := s.Conn.Write(p[5:])
		return n1 + n2, err
	}
	return s.Conn.Write(p)
}

func TestTLSFragmentConn_SupportsZeroCopySpliceUnwrap(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	frag := newTLSFragmentConn(c1, 10, 20, 0, 0)

	// Reader is always replaceable; writer is possibly replaceable before first write,
	// and directly replaceable once fragmentation/bypass completes.
	if frag.Upstream() != c1 {
		t.Fatalf("Upstream() did not return underlying conn")
	}
	if !frag.ReaderReplaceable() {
		t.Fatalf("ReaderReplaceable() should be true")
	}
	if N.UnwrapReader(frag) != c1 {
		t.Fatalf("N.UnwrapReader did not unwrap to underlying conn")
	}
	if frag.WriterReplaceable() {
		t.Fatalf("WriterReplaceable() must be false before initial ClientHello write")
	}
	if !frag.WriterPossiblyReplaceable() {
		t.Fatalf("WriterPossiblyReplaceable() must be true before initial write")
	}
	if N.UnwrapWriter(frag) != frag {
		t.Fatalf("N.UnwrapWriter must not bypass tlsFragmentConn before initial write")
	}

	payload := bytes.Repeat([]byte("A"), 40)
	clientHello := make([]byte, 5+len(payload))
	clientHello[0] = 0x16
	clientHello[1] = 0x03
	clientHello[2] = 0x01
	clientHello[3] = byte(len(payload) >> 8)
	clientHello[4] = byte(len(payload))
	clientHello[5] = 0x01
	copy(clientHello[6:], payload[1:])

	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 256)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()

	// Writing only the 5-byte TLS header must NOT prematurely expose WriterReplaceable().
	if n, err := frag.Write(clientHello[:5]); err != nil || n != 5 {
		t.Fatalf("header write failed: n=%d err=%v", n, err)
	}
	if frag.WriterReplaceable() {
		t.Fatalf("WriterReplaceable() became true while TLS ClientHello body was still pending")
	}

	if n, err := frag.Write(clientHello[5:]); err != nil || n != len(clientHello)-5 {
		t.Fatalf("body write failed: n=%d err=%v", n, err)
	}
	if !frag.WriterReplaceable() {
		t.Fatalf("WriterReplaceable() should be true after ClientHello fragmentation completes")
	}
	if frag.WriterPossiblyReplaceable() {
		t.Fatalf("WriterPossiblyReplaceable() should be false after completion")
	}
	if N.UnwrapWriter(frag) != c1 {
		t.Fatalf("N.UnwrapWriter did not unwrap to underlying conn after ClientHello")
	}

	_ = c1.Close()
	<-drainDone
}

func TestTLSFragmentConn_FragmentsSplitHeaderWritesInRealTLS13Handshake(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "split-header.example.invalid"},
		DNSNames:     []string{"split-header.example.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})
		if err := srv.Handshake(); err != nil {
			serverErr <- err
			return
		}
		if srv.ConnectionState().ServerName != "split-header.example.invalid" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		serverErr <- nil
	}()

	rawClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawClient.Close()

	spy := &recordSpyConn{Conn: rawClient}
	frag := newTLSFragmentConn(spy, 10, 20, 0, 1)
	splitter := &splitHeaderConn{Conn: frag}

	client := tls.Client(splitter, &tls.Config{
		ServerName:         "split-header.example.invalid",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err := client.Handshake(); err != nil {
		t.Fatalf("TLS handshake with split header writes failed: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}

	spy.mu.Lock()
	defer spy.mu.Unlock()
	handshakeRecords := 0
	for _, w := range spy.writes {
		if len(w) >= 5 && w[0] == 0x16 && w[1] == 0x03 {
			recLen := int(w[3])<<8 | int(w[4])
			if recLen <= 20 && 5+recLen == len(w) {
				handshakeRecords++
				if bytes.Contains(w, []byte("split-header.example.invalid")) {
					t.Fatalf("full SNI leaked inside a single fragmented TLS record")
				}
			}
		}
	}
	if handshakeRecords < 5 {
		t.Fatalf("expected split-header ClientHello to be fragmented into >= 5 records, got %d", handshakeRecords)
	}
}

func TestTLSFragmentConn_CloseAndWriteDeadlineAbortInterFragmentDelay(t *testing.T) {
	makeClientHello := func(size int) []byte {
		buf := make([]byte, 5+size)
		buf[0] = 0x16
		buf[1] = 0x03
		buf[2] = 0x01
		buf[3] = byte(size >> 8)
		buf[4] = byte(size)
		buf[5] = 0x01
		return buf
	}

	t.Run("Close aborts delay immediately", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		go func() {
			_, _ = io.Copy(io.Discard, c2)
		}()

		frag := newTLSFragmentConn(c1, 5, 5, 400, 400)
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := frag.Write(makeClientHello(50))
			errCh <- err
		}()

		time.Sleep(25 * time.Millisecond)
		if err := frag.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatalf("expected Write to fail after Close")
			}
			if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
				t.Fatalf("Close did not abort inter-fragment delay promptly (took %v)", elapsed)
			}
		case <-time.After(time.Second):
			t.Fatal("Write hung after Close")
		}
	})

	t.Run("SetWriteDeadline aborts delay promptly", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = io.Copy(io.Discard, c2)
		}()

		frag := newTLSFragmentConn(c1, 5, 5, 400, 400)
		if err := frag.SetWriteDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline failed: %v", err)
		}

		start := time.Now()
		_, err := frag.Write(makeClientHello(50))
		elapsed := time.Since(start)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("expected deadline exceeded error, got %v", err)
			}
		}
		if elapsed > 250*time.Millisecond {
			t.Fatalf("SetWriteDeadline did not abort delay promptly (took %v)", elapsed)
		}
	})

	t.Run("Concurrent SetWriteDeadline cancels active delay without mutex deadlock", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = io.Copy(io.Discard, c2)
		}()

		frag := newTLSFragmentConn(c1, 5, 5, 450, 450)
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := frag.Write(makeClientHello(50))
			errCh <- err
		}()

		time.Sleep(30 * time.Millisecond)
		if err := frag.SetWriteDeadline(time.Now()); err != nil {
			t.Fatalf("concurrent SetWriteDeadline failed: %v", err)
		}

		select {
		case err := <-errCh:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					t.Fatalf("expected deadline error, got %v", err)
				}
			}
			if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
				t.Fatalf("concurrent SetWriteDeadline did not abort delay promptly (took %v)", elapsed)
			}
		case <-time.After(time.Second):
			t.Fatal("Write hung after concurrent SetWriteDeadline")
		}
	})
}

type orderedDeadlineConn struct {
	net.Conn
	mu           sync.Mutex
	lastDeadline time.Time
}

func (c *orderedDeadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.lastDeadline = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *orderedDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.lastDeadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func TestTLSFragmentConn_ConcurrentDeadlineUpdatesPreserveOrder(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	base := &orderedDeadlineConn{Conn: c1}
	frag := newTLSFragmentConn(base, 10, 20, 0, 0)

	const workers = 16
	const iters = 150
	var wg sync.WaitGroup
	t0 := time.Now().Add(time.Minute)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				dl := t0.Add(time.Duration(id*iters+i) * time.Millisecond)
				if i%3 == 0 {
					_ = frag.SetDeadline(dl)
				} else if i%3 == 1 {
					_ = frag.SetWriteDeadline(dl)
				} else {
					_ = frag.SetWriteDeadline(time.Time{})
				}
			}
		}(w)
	}
	wg.Wait()

	base.mu.Lock()
	underlyingDL := base.lastDeadline
	base.mu.Unlock()

	frag.stateMu.Lock()
	trackedDL := frag.writeDeadline
	frag.stateMu.Unlock()

	if !underlyingDL.Equal(trackedDL) {
		t.Fatalf("deadline inversion detected: underlying=%v tracked=%v", underlyingDL, trackedDL)
	}
}

type failAfterBytesConn struct {
	net.Conn
	failAfter int
	written   int
	err       error
}

func (f *failAfterBytesConn) Write(p []byte) (int, error) {
	rem := f.failAfter - f.written
	if rem <= 0 {
		return 0, f.err
	}
	if len(p) <= rem {
		f.written += len(p)
		return len(p), nil
	}
	f.written += rem
	return rem, f.err
}

func TestTLSFragmentConn_PartialWriteReturnsAccurateCountAndDisablesZeroCopy(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	payload := bytes.Repeat([]byte("B"), 50)
	ch := make([]byte, 5+len(payload))
	ch[0] = 0x16
	ch[1] = 0x03
	ch[2] = 0x01
	ch[3] = byte(len(payload) >> 8)
	ch[4] = byte(len(payload))
	ch[5] = 0x01
	copy(ch[6:], payload[1:])

	injected := errors.New("simulated mid-handshake reset")
	// Allow first 15-byte TLS record (5 header + 10 payload) plus 8 bytes of second record (5 header + 3 payload).
	mock := &failAfterBytesConn{Conn: c1, failAfter: 23, err: injected}
	frag := newTLSFragmentConn(mock, 10, 10, 0, 0)

	n, err := frag.Write(ch)
	if !errors.Is(err, injected) {
		t.Fatalf("expected injected error, got %v", err)
	}
	// Fragment 1 committed 5+10=15 logical bytes, fragment 2 committed 3 payload bytes -> 18 logical bytes.
	if n != 18 {
		t.Fatalf("expected accurate partial byte count 18, got %d", n)
	}
	if frag.WriterReplaceable() {
		t.Fatalf("WriterReplaceable() must stay false after partial ClientHello failure")
	}
	if frag.WriterPossiblyReplaceable() {
		t.Fatalf("WriterPossiblyReplaceable() must be false after permanent failure")
	}
	if N.UnwrapWriter(frag) != frag {
		t.Fatalf("N.UnwrapWriter must not unwrap broken tlsFragmentConn")
	}
	if n2, err2 := frag.Write([]byte("more")); n2 != 0 || !errors.Is(err2, injected) {
		t.Fatalf("subsequent Write after partial failure should return (0, firstErr), got (%d, %v)", n2, err2)
	}
}

func TestTLSFragmentConn_ZeroByteDeadlineErrorAllowsCleanRetry(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = io.Copy(io.Discard, c2)
	}()

	payload := bytes.Repeat([]byte("C"), 30)
	ch := make([]byte, 5+len(payload))
	ch[0] = 0x16
	ch[1] = 0x03
	ch[2] = 0x01
	ch[3] = byte(len(payload) >> 8)
	ch[4] = byte(len(payload))
	ch[5] = 0x01
	copy(ch[6:], payload[1:])

	frag := newTLSFragmentConn(c1, 10, 10, 0, 0)
	if n, err := frag.Write(ch[:5]); err != nil || n != 5 {
		t.Fatalf("header buffer failed: n=%d err=%v", n, err)
	}
	if err := frag.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := frag.Write(ch[5:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected (0, ErrDeadlineExceeded), got (%d, %v)", n, err)
	}
	if frag.failed.Load() {
		t.Fatalf("0-byte deadline failure should not permanently poison connection")
	}
	// Clear deadline and retry cleanly.
	if err := frag.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, err := frag.Write(ch[5:]); err != nil || n != len(ch)-5 {
		t.Fatalf("retry after clearing deadline failed: n=%d err=%v", n, err)
	}
	if !frag.WriterReplaceable() {
		t.Fatalf("expected WriterReplaceable() true after clean retry")
	}
}

type noDelaySpy struct {
	mu    sync.Mutex
	calls int
	val   bool
}

func (n *noDelaySpy) SetNoDelay(b bool) error {
	n.mu.Lock()
	n.calls++
	n.val = b
	n.mu.Unlock()
	return nil
}

type lazyTFOConn struct {
	net.Conn
	mu        sync.Mutex
	connected bool
	spy       *noDelaySpy
}

func (l *lazyTFOConn) Upstream() any {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.connected {
		return nil
	}
	return l.spy
}

func (l *lazyTFOConn) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.connected = true
	l.mu.Unlock()
	return l.Conn.Write(p)
}

func TestTLSFragmentConn_LazyTFODialerEnablesTCPNoDelayAfterFirstFragment(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = io.Copy(io.Discard, c2)
	}()

	spy := &noDelaySpy{}
	lazy := &lazyTFOConn{Conn: c1, spy: spy}
	frag := newTLSFragmentConn(lazy, 10, 10, 0, 0)

	payload := bytes.Repeat([]byte("T"), 35)
	ch := make([]byte, 5+len(payload))
	ch[0] = 0x16
	ch[1] = 0x03
	ch[2] = 0x01
	ch[3] = byte(len(payload) >> 8)
	ch[4] = byte(len(payload))
	ch[5] = 0x01
	copy(ch[6:], payload[1:])

	if n, err := frag.Write(ch); err != nil || n != len(ch) {
		t.Fatalf("Write through lazy TFO conn failed: n=%d err=%v", n, err)
	}
	spy.mu.Lock()
	calls, val := spy.calls, spy.val
	spy.mu.Unlock()
	if calls != 1 || !val {
		t.Fatalf("expected SetNoDelay(true) once after first TFO fragment, got calls=%d val=%v", calls, val)
	}
}

func TestTLSFragmentConn_LongIdleAndPeerResetShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			srvConnCh <- conn
		}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	srvConn := <-srvConnCh
	defer srvConn.Close()

	frag := newTLSFragmentConn(raw, 10, 20, 0, 0)
	if _, err := frag.Write([]byte("PLAIN-IDLE-CHECK")); err != nil {
		t.Fatalf("initial write failed: %v", err)
	}
	if !frag.WriterReplaceable() {
		t.Fatalf("non-TLS write must enable zero-copy WriterReplaceable()")
	}
	// Simulate idle pause then abrupt peer drop (network change / server reset).
	time.Sleep(30 * time.Millisecond)
	_ = srvConn.Close()

	buf := make([]byte, 16)
	_ = frag.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := frag.Read(buf); err == nil {
		t.Fatalf("expected EOF/reset error after peer close")
	}
	if err := frag.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("unexpected Close error: %v", err)
	}
}
