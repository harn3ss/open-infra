//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/harn3ss/open-infra/console-api/internal/netfirewall"
)

const (
	sniffWait      = 10 * time.Second // how long a client gets to send its first bytes
	dialTimeout    = 10 * time.Second
	dropHold       = 30 * time.Second // a dropped TCP flow gets no answer for this long, then is closed
	defaultTCPIdle = 350 * time.Second
	udpIdle        = 120 * time.Second
	maxHeld        = 1024
)

func transparent(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1)
		if serr == nil {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

func addrPort(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.AddrPort()
	case *net.UDPAddr:
		return v.AddrPort()
	}
	return netip.AddrPort{}
}

func newFlow(proto string, client, dst netip.AddrPort) netfirewall.Flow {
	return netfirewall.Flow{Proto: proto, Src: client.Addr().Unmap(), SrcPort: client.Port(), Dst: dst.Addr().Unmap(), DstPort: dst.Port()}
}

// ---- TCP ----

var held = make(chan struct{}, maxHeld)

func (e *engine) serveTCP(addr string) error {
	lc := net.ListenConfig{Control: transparent}
	ln, err := lc.Listen(context.Background(), "tcp4", addr)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go e.handleTCP(c.(*net.TCPConn))
	}
}

func (e *engine) handleTCP(c *net.TCPConn) {
	cfg := e.cfg.Load()
	f := newFlow("tcp", addrPort(c.RemoteAddr()), addrPort(c.LocalAddr()))
	if cfg == nil || isPrivate(f.Dst) {
		e.dropTCP(c, f, netfirewall.Decision{Verdict: netfirewall.Drop})
		return
	}
	d := cfg.Start(f)
	var first []byte
	if d.Verdict == netfirewall.Continue {
		first = sniff(c)
		s := netfirewall.Sniff(first)
		f.App, f.Host = s.App, s.Host
		d = cfg.Established(f)
	}
	e.record(f, d)
	switch d.Verdict {
	case netfirewall.Pass:
		e.relay(c, f, first, cfg.TCPIdleSeconds)
	case netfirewall.Reject:
		_ = c.SetLinger(0)
		c.Close()
	default:
		e.dropTCP(c, f, d)
	}
}

// sniff reads the client's first bytes: until they show a whole ClientHello or HTTP request head, or show
// neither, or the client stops sending.
func sniff(c *net.TCPConn) []byte {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	deadline := time.Now().Add(sniffWait)
	for len(buf) < netfirewall.MaxSniff {
		_ = c.SetReadDeadline(deadline)
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if s := netfirewall.Sniff(buf); len(buf) > 0 && !s.More {
			break
		}
		if err != nil {
			break
		}
	}
	_ = c.SetReadDeadline(time.Time{})
	return buf
}

// dropTCP answers a dropped flow with silence, as a dropped packet would, then closes it.
func (e *engine) dropTCP(c *net.TCPConn, _ netfirewall.Flow, _ netfirewall.Decision) {
	select {
	case held <- struct{}{}:
		defer func() { <-held }()
		_ = c.SetReadDeadline(time.Now().Add(dropHold))
		_, _ = io.Copy(io.Discard, c)
	default:
	}
	_ = c.SetLinger(0)
	c.Close()
}

func (e *engine) relay(c *net.TCPConn, f netfirewall.Flow, first []byte, idleSeconds int) {
	defer c.Close()
	d := net.Dialer{Timeout: dialTimeout}
	up, err := d.Dial("tcp4", netip.AddrPortFrom(f.Dst, f.DstPort).String())
	if err != nil {
		_ = c.SetLinger(0)
		return
	}
	defer up.Close()
	idle := defaultTCPIdle
	if idleSeconds > 0 {
		idle = time.Duration(idleSeconds) * time.Second
	}
	if len(first) > 0 {
		if _, err := up.Write(first); err != nil {
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); pipe(up.(*net.TCPConn), c, idle) }()
	go func() { defer wg.Done(); pipe(c, up.(*net.TCPConn), idle) }()
	wg.Wait()
}

// pipe copies src to dst until src ends or is idle too long, then half-closes dst.
func pipe(dst, src *net.TCPConn, idle time.Duration) {
	buf := make([]byte, 32<<10)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				_ = src.SetLinger(0)
				src.Close()
				return
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				_ = dst.SetLinger(0)
				dst.Close()
				src.Close()
				return
			}
			_ = dst.CloseWrite()
			return
		}
	}
}

// ---- UDP ----

type udpKey struct{ client, dst netip.AddrPort }

type udpFlow struct {
	verdict netfirewall.Verdict
	last    atomic.Int64 // unix nanoseconds of the last datagram either way
	conns   []*net.UDPConn
}

func (fl *udpFlow) touch()              { fl.last.Store(time.Now().UnixNano()) }
func (fl *udpFlow) idle() time.Duration { return time.Since(time.Unix(0, fl.last.Load())) }
func (fl *udpFlow) close() {
	for _, c := range fl.conns {
		c.Close()
	}
}

type udpTable struct {
	mu    sync.Mutex
	flows map[udpKey]*udpFlow
}

func (e *engine) serveUDP(addr string) error {
	lc := net.ListenConfig{Control: func(n, a string, c syscall.RawConn) error {
		if err := transparent(n, a, c); err != nil {
			return err
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_RECVORIGDSTADDR, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr)
	if err != nil {
		return err
	}
	conn := pc.(*net.UDPConn)
	t := &udpTable{flows: map[udpKey]*udpFlow{}}
	go t.expire()
	buf := make([]byte, 64<<10)
	oob := make([]byte, 256)
	for {
		n, oobn, _, client, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
		dst, ok := origDst(oob[:oobn])
		if !ok {
			continue
		}
		e.handleUDP(t, udpKey{client: netip.AddrPortFrom(client.Addr().Unmap(), client.Port()), dst: dst}, buf[:n])
	}
}

// origDst reads IP_ORIGDSTADDR: where a diverted datagram was going.
func origDst(oob []byte) (netip.AddrPort, bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_IP && m.Header.Type == syscall.IP_ORIGDSTADDR && len(m.Data) >= 8 {
			port := binary.BigEndian.Uint16(m.Data[2:4])
			a := netip.AddrFrom4([4]byte(m.Data[4:8]))
			return netip.AddrPortFrom(a, port), true
		}
	}
	return netip.AddrPort{}, false
}

// handleUDP decides a flow on its first datagram. A flow that passes gets two sockets: one bound to the
// address the client sent to and connected to the client (the transparent proxy's socket for the flow:
// the client's later datagrams reach it directly, and replies leave from the address the client expects)
// and one to the server. Datagrams of a dropped flow keep arriving on the listener and are discarded
// until the flow has been idle long enough to be forgotten.
func (e *engine) handleUDP(t *udpTable, k udpKey, payload []byte) {
	t.mu.Lock()
	fl := t.flows[k]
	if fl != nil {
		t.mu.Unlock()
		fl.touch()
		return // a dropped flow (a passed one's datagrams arrive on its own socket)
	}
	fl = &udpFlow{verdict: netfirewall.Drop}
	fl.touch()
	t.flows[k] = fl
	t.mu.Unlock()

	f := newFlow("udp", k.client, k.dst)
	cfg := e.cfg.Load()
	if cfg == nil || isPrivate(f.Dst) {
		e.record(f, netfirewall.Decision{Verdict: netfirewall.Drop})
		return
	}
	d := cfg.Start(f)
	if d.Verdict == netfirewall.Continue {
		d = cfg.Established(f)
	}
	e.record(f, d)
	if d.Verdict != netfirewall.Pass {
		return
	}
	up, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(k.dst))
	if err != nil {
		return
	}
	lc := net.ListenConfig{Control: transparent}
	pc, err := lc.ListenPacket(context.Background(), "udp4", k.dst.String())
	if err != nil {
		up.Close()
		return
	}
	cs := pc.(*net.UDPConn)
	raw, err := cs.SyscallConn()
	if err == nil {
		var cerr error
		err = raw.Control(func(fd uintptr) {
			cerr = syscall.Connect(int(fd), &syscall.SockaddrInet4{Port: int(k.client.Port()), Addr: k.client.Addr().As4()})
		})
		if err == nil {
			err = cerr
		}
	}
	if err != nil {
		up.Close()
		cs.Close()
		return
	}
	fl.conns = []*net.UDPConn{up, cs}
	fl.verdict = netfirewall.Pass
	_, _ = up.Write(payload)
	go copyUDP(up, cs, fl) // client -> server
	go copyUDP(cs, up, fl) // server -> client
}

func copyUDP(dst, src *net.UDPConn, fl *udpFlow) {
	buf := make([]byte, 64<<10)
	for {
		_ = src.SetReadDeadline(time.Now().Add(udpIdle))
		n, err := src.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && fl.idle() < udpIdle {
				continue
			}
			return
		}
		fl.touch()
		_, _ = dst.Write(buf[:n])
	}
}

// expire forgets idle flows: a passed flow's sockets close, a dropped flow is decided again next time.
func (t *udpTable) expire() {
	for range time.Tick(30 * time.Second) {
		t.mu.Lock()
		for k, fl := range t.flows {
			if fl.idle() > udpIdle {
				fl.close()
				delete(t.flows, k)
			}
		}
		t.mu.Unlock()
	}
}
