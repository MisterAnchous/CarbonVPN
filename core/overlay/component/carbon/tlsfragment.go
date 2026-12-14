// SPDX-License-Identifier: GPL-3.0-only
package carbon

import (
	"context"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const (
	defaultFragmentMinLen   = 10
	defaultFragmentMaxLen   = 30
	defaultFragmentMinDelay = 5
	defaultFragmentMaxDelay = 15
	maxFragmentChunkLen     = 16384
	maxFragmentDelayMs      = 500
)

// TLSFragmentOption configures TLS ClientHello record fragmentation on an outbound dialer.
type TLSFragmentOption struct {
	Enabled  bool   `proxy:"enabled,omitempty"`
	Length   string `proxy:"length,omitempty"`
	Interval string `proxy:"interval,omitempty"`
}

type tlsFragmentDialer struct {
	inner    C.Dialer
	minLen   int
	maxLen   int
	minDelay int
	maxDelay int
}

// WrapTLSFragmentDialer wraps a mihomo Dialer so the initial TLS ClientHello on each TCP
// connection is split into multiple valid TLS Handshake records with optional jitter.
func WrapTLSFragmentDialer(inner C.Dialer, opt TLSFragmentOption) C.Dialer {
	if inner == nil || !opt.Enabled {
		return inner
	}
	minLen, maxLen := ParseFragmentRange(opt.Length, defaultFragmentMinLen, defaultFragmentMaxLen, 1, maxFragmentChunkLen)
	minDelay, maxDelay := ParseFragmentRange(opt.Interval, defaultFragmentMinDelay, defaultFragmentMaxDelay, 0, maxFragmentDelayMs)
	return &tlsFragmentDialer{
		inner:    inner,
		minLen:   minLen,
		maxLen:   maxLen,
		minDelay: minDelay,
		maxDelay: maxDelay,
	}
}

func (d *tlsFragmentDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.inner.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if !isTCPNetwork(network) {
		return conn, nil
	}
	return newTLSFragmentConn(conn, d.minLen, d.maxLen, d.minDelay, d.maxDelay), nil
}

func (d *tlsFragmentDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	return d.inner.ListenPacket(ctx, network, address, rAddrPort)
}

func isTCPNetwork(network string) bool {
	return network == "tcp" || network == "tcp4" || network == "tcp6"
}

// ParseFragmentRange parses "min-max" or "value" and clamps the bounds to [hardMin, hardMax].
func ParseFragmentRange(spec string, defMin, defMax, hardMin, hardMax int) (int, int) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return defMin, defMax
	}
	var lo, hi int
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		left, err1 := strconv.Atoi(strings.TrimSpace(s[:idx]))
		right, err2 := strconv.Atoi(strings.TrimSpace(s[idx+1:]))
		if err1 != nil || err2 != nil {
			return defMin, defMax
		}
		lo, hi = left, right
	} else {
		val, err := strconv.Atoi(s)
		if err != nil {
			return defMin, defMax
		}
		lo, hi = val, val
	}
	if lo > hi {
		lo, hi = hi, lo
	}
	if lo < hardMin {
		lo = hardMin
	}
	if hi < lo {
		hi = lo
	}
	if hi > hardMax {
		hi = hardMax
	}
	if lo > hi {
		lo = hi
	}
	return lo, hi
}

type tlsFragmentConn struct {
	net.Conn
	minLen   int
	maxLen   int
	minDelay int
	maxDelay int
	done     atomic.Bool
	failed   atomic.Bool

	// deadlineMu serializes underlying SetDeadline/SetWriteDeadline calls with tracked writeDeadline
	// updates so concurrent callers can never invert socket deadline vs internal timer deadline.
	// Lock ordering is strictly deadlineMu -> stateMu.
	deadlineMu sync.Mutex

	// stateMu protects only fast non-blocking state transitions (never held across I/O or timer waits).
	stateMu         sync.Mutex
	closed          bool
	closedCh        chan struct{}
	writeDeadline   time.Time
	deadlineChanged chan struct{}
	writing         bool
	writeDone       chan struct{}
	failErr         error

	// buf is owned exclusively by the goroutine holding the active write turn while !done.
	buf []byte
}

func newTLSFragmentConn(conn net.Conn, minLen, maxLen, minDelay, maxDelay int) *tlsFragmentConn {
	return &tlsFragmentConn{
		Conn:            conn,
		minLen:          minLen,
		maxLen:          maxLen,
		minDelay:        minDelay,
		maxDelay:        maxDelay,
		closedCh:        make(chan struct{}),
		deadlineChanged: make(chan struct{}),
	}
}

// Upstream / ReaderReplaceable / WriterReplaceable / WriterPossiblyReplaceable
// allow mihomo and sing/common/bufio to unwrap back to the underlying *net.TCPConn
// for zero-copy splice once the initial ClientHello has been fragmented or bypassed.
func (c *tlsFragmentConn) Upstream() any {
	return c.Conn
}

func (c *tlsFragmentConn) ReaderReplaceable() bool {
	return true
}

func (c *tlsFragmentConn) WriterReplaceable() bool {
	return c.done.Load() && !c.failed.Load()
}

func (c *tlsFragmentConn) WriterPossiblyReplaceable() bool {
	return !c.done.Load() && !c.failed.Load()
}

func (c *tlsFragmentConn) Close() error {
	c.stateMu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.stateMu.Unlock()
	return c.Conn.Close()
}

func (c *tlsFragmentConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	err := c.Conn.SetDeadline(t)
	if err == nil {
		c.updateWriteDeadline(t)
	}
	return err
}

func (c *tlsFragmentConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	err := c.Conn.SetWriteDeadline(t)
	if err == nil {
		c.updateWriteDeadline(t)
	}
	return err
}

func (c *tlsFragmentConn) markFailed(err error) {
	c.stateMu.Lock()
	if c.failErr == nil {
		c.failErr = err
	}
	c.failed.Store(true)
	c.stateMu.Unlock()
}

func (c *tlsFragmentConn) loadFailErr() error {
	c.stateMu.Lock()
	err := c.failErr
	c.stateMu.Unlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (c *tlsFragmentConn) updateWriteDeadline(t time.Time) {
	c.stateMu.Lock()
	c.writeDeadline = t
	close(c.deadlineChanged)
	c.deadlineChanged = make(chan struct{})
	c.stateMu.Unlock()
}

func (c *tlsFragmentConn) checkWriteAbort() error {
	c.stateMu.Lock()
	closed := c.closed
	dl := c.writeDeadline
	c.stateMu.Unlock()
	if closed {
		return net.ErrClosed
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

// acquireWriteTurn obtains exclusive access to initial fragmentation without holding any mutex
// across blocking waits, honoring Close() and dynamic SetWriteDeadline() updates.
// Returns (acquired=false, err=nil) if fragmentation already completed while waiting.
func (c *tlsFragmentConn) acquireWriteTurn() (bool, error) {
	for {
		c.stateMu.Lock()
		if c.closed {
			c.stateMu.Unlock()
			return false, net.ErrClosed
		}
		if c.failed.Load() {
			err := c.failErr
			c.stateMu.Unlock()
			if err == nil {
				err = net.ErrClosed
			}
			return false, err
		}
		if c.done.Load() {
			c.stateMu.Unlock()
			return false, nil
		}
		if !c.writing {
			if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
				c.stateMu.Unlock()
				return false, os.ErrDeadlineExceeded
			}
			c.writing = true
			c.writeDone = make(chan struct{})
			c.stateMu.Unlock()
			return true, nil
		}
		waitCh := c.writeDone
		dl := c.writeDeadline
		dlCh := c.deadlineChanged
		c.stateMu.Unlock()

		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return false, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case <-waitCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-c.closedCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return false, net.ErrClosed
			case <-dlCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
				return false, os.ErrDeadlineExceeded
			}
		} else {
			select {
			case <-waitCh:
			case <-c.closedCh:
				return false, net.ErrClosed
			case <-dlCh:
			}
		}
	}
}

func (c *tlsFragmentConn) releaseWriteTurn() {
	c.stateMu.Lock()
	if c.writing {
		c.writing = false
		close(c.writeDone)
	}
	c.stateMu.Unlock()
}

func (c *tlsFragmentConn) waitDelay(delay time.Duration) error {
	if delay <= 0 {
		return c.checkWriteAbort()
	}
	target := time.Now().Add(delay)
	for {
		c.stateMu.Lock()
		closed := c.closed
		dl := c.writeDeadline
		dlCh := c.deadlineChanged
		c.stateMu.Unlock()

		if closed {
			return net.ErrClosed
		}
		now := time.Now()
		if !dl.IsZero() && !now.Before(dl) {
			return os.ErrDeadlineExceeded
		}
		waitDur := target.Sub(now)
		if waitDur <= 0 {
			return nil
		}
		deadlineLimited := false
		if !dl.IsZero() {
			if rem := dl.Sub(now); rem < waitDur {
				waitDur = rem
				deadlineLimited = true
			}
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-c.closedCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return net.ErrClosed
		case <-dlCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			continue
		case <-timer.C:
			if err := c.checkWriteAbort(); err != nil {
				return err
			}
			if !deadlineLimited || !time.Now().Before(target) {
				return nil
			}
		}
	}
}

func (c *tlsFragmentConn) Write(p []byte) (int, error) {
	if c.done.Load() {
		return c.Conn.Write(p)
	}
	if c.failed.Load() {
		return 0, c.loadFailErr()
	}
	if len(p) == 0 {
		if err := c.checkWriteAbort(); err != nil {
			return 0, err
		}
		return 0, nil
	}

	acquired, err := c.acquireWriteTurn()
	if err != nil {
		return 0, err
	}
	if !acquired {
		return c.Conn.Write(p)
	}
	defer c.releaseWriteTurn()

	if c.done.Load() {
		return c.Conn.Write(p)
	}
	if c.failed.Load() {
		return 0, c.loadFailErr()
	}

	// Fast zero-copy path when no partial header was buffered yet.
	priorLen := len(c.buf)
	data := p
	usingBuf := priorLen > 0
	if usingBuf {
		c.buf = append(c.buf, p...)
		data = c.buf
	}

	state, recLen := inspectClientHelloPrefix(data)
	switch state {
	case prefixNeedMore:
		if !usingBuf {
			c.buf = append(c.buf[:0], p...)
		}
		return len(p), nil

	case prefixNotClientHello:
		logicalWritten, err := writeFull(c.Conn, data)
		if err != nil {
			return c.handleInitialWriteError(priorLen, len(p), logicalWritten, err)
		}
		c.buf = nil
		c.done.Store(true)
		return len(p), nil

	case prefixReady:
		logicalWritten, err := c.writeFragmentedClientHello(data, recLen)
		if err != nil {
			return c.handleInitialWriteError(priorLen, len(p), logicalWritten, err)
		}
		c.buf = nil
		c.done.Store(true)
		return len(p), nil
	}

	c.buf = nil
	c.done.Store(true)
	return c.Conn.Write(data)
}

func (c *tlsFragmentConn) handleInitialWriteError(priorLen, callLen, logicalWritten int, err error) (int, error) {
	if logicalWritten <= 0 {
		// Nothing went on the wire yet. Preserve any previously accepted prefix if still open
		// so a transient deadline before transmission does not corrupt framing.
		c.stateMu.Lock()
		closed := c.closed
		c.stateMu.Unlock()
		if closed {
			c.buf = nil
			c.markFailed(err)
		} else if priorLen > 0 {
			c.buf = c.buf[:priorLen]
		} else {
			c.buf = nil
		}
		return 0, err
	}

	// Partial bytes already went on the wire: keep WriterReplaceable() false so the stream
	// is never unwrapped into zero-copy splice with corrupted framing, and report accurate progress.
	c.buf = nil
	c.markFailed(err)
	writtenFromP := logicalWritten - priorLen
	if writtenFromP < 0 {
		writtenFromP = 0
	}
	if writtenFromP > callLen {
		writtenFromP = callLen
	}
	return writtenFromP, err
}

type clientHelloPrefixState int

const (
	prefixNotClientHello clientHelloPrefixState = iota
	prefixNeedMore
	prefixReady
)

func inspectClientHelloPrefix(p []byte) (clientHelloPrefixState, int) {
	if len(p) == 0 {
		return prefixNeedMore, 0
	}
	if p[0] != 0x16 {
		return prefixNotClientHello, 0
	}
	if len(p) == 1 {
		return prefixNeedMore, 0
	}
	if p[1] != 0x03 {
		return prefixNotClientHello, 0
	}
	if len(p) == 2 {
		return prefixNeedMore, 0
	}
	if p[2] > 0x04 {
		return prefixNotClientHello, 0
	}
	if len(p) < 5 {
		return prefixNeedMore, 0
	}
	recLen := int(p[3])<<8 | int(p[4])
	if recLen <= 1 || recLen > maxFragmentChunkLen {
		return prefixNotClientHello, 0
	}
	if len(p) < 6 {
		return prefixNeedMore, 0
	}
	if p[5] != 0x01 {
		return prefixNotClientHello, 0
	}
	if len(p) < 5+recLen {
		return prefixNeedMore, 0
	}
	return prefixReady, recLen
}

func (c *tlsFragmentConn) writeFragmentedClientHello(p []byte, recLen int) (int, error) {
	// With TCP Fast Open (tfo: true), Upstream() can be nil until the first Write dials the socket.
	// Track whether SetNoDelay(true) succeeded and retry immediately after the first fragment succeeds.
	noDelayApplied := enableTCPNoDelay(c.Conn)

	verMajor, verMinor := p[1], p[2]
	payload := p[5 : 5+recLen]
	initCap := c.maxLen
	if recLen < initCap {
		initCap = recLen
	}
	headerBuf := make([]byte, 5+initCap)
	for off := 0; off < len(payload); {
		if err := c.checkWriteAbort(); err != nil {
			if off == 0 {
				return 0, err
			}
			return 5 + off, err
		}
		remaining := len(payload) - off
		chunkLen := randBetween(c.minLen, c.maxLen)
		if off == 0 && chunkLen >= len(payload) && len(payload) > 1 {
			chunkLen = len(payload) / 2
			if chunkLen < 1 {
				chunkLen = 1
			}
		}
		if chunkLen > remaining {
			chunkLen = remaining
		}
		if cap(headerBuf) < 5+chunkLen {
			headerBuf = make([]byte, 5+chunkLen)
		}
		frame := headerBuf[:5+chunkLen]
		frame[0] = 0x16
		frame[1] = verMajor
		frame[2] = verMinor
		frame[3] = byte(chunkLen >> 8)
		frame[4] = byte(chunkLen)
		copy(frame[5:], payload[off:off+chunkLen])

		nw, err := writeFull(c.Conn, frame)
		if err != nil {
			if off == 0 {
				if nw <= 0 {
					return 0, err
				}
				if nw > 5+chunkLen {
					nw = 5 + chunkLen
				}
				return nw, err
			}
			extra := nw - 5
			if extra < 0 {
				extra = 0
			}
			if extra > chunkLen {
				extra = chunkLen
			}
			return 5 + off + extra, err
		}

		if !noDelayApplied {
			noDelayApplied = enableTCPNoDelay(c.Conn)
		}

		off += chunkLen
		if off < len(payload) {
			if delayMs := randBetween(c.minDelay, c.maxDelay); delayMs > 0 {
				if err := c.waitDelay(time.Duration(delayMs) * time.Millisecond); err != nil {
					return 5 + off, err
				}
			}
		}
	}

	if 5+recLen < len(p) {
		if err := c.checkWriteAbort(); err != nil {
			return 5 + recLen, err
		}
		nw, err := writeFull(c.Conn, p[5+recLen:])
		if err != nil {
			return 5 + recLen + nw, err
		}
	}
	return len(p), nil
}

func randBetween(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + rand.Intn(hi-lo+1)
}

func writeFull(conn net.Conn, data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			if n > len(data) {
				n = len(data)
			}
			total += n
			data = data[n:]
		}
		if err != nil {
			return total, err
		}
		if n <= 0 {
			return total, net.ErrClosed
		}
	}
	return total, nil
}

type noDelaySetter interface {
	SetNoDelay(bool) error
}

type upstreamConn interface {
	Upstream() any
}

func enableTCPNoDelay(conn net.Conn) bool {
	cur := any(conn)
	for i := 0; i < 8 && cur != nil; i++ {
		if nd, ok := cur.(noDelaySetter); ok {
			if err := nd.SetNoDelay(true); err == nil {
				return true
			}
		}
		u, ok := cur.(upstreamConn)
		if !ok {
			return false
		}
		cur = u.Upstream()
	}
	return false
}
