/* SPDX-License-Identifier: MIT */

// Package evpn learns over BGP EVPN which hypervisor an IP address lives on
// and moves that address to the hypervisor's WireGuard peer. It only listens:
// it announces nothing, and it only uses a route that the peer itself
// originated, inside the ranges configured for that peer.
package evpn

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	holdTime    = 90 * time.Second
	keepRoutes  = 5 * time.Minute // after losing a session
	maxRoutes   = 10000           // per peer
	maxBackoff  = 30 * time.Second
	settleDelay = 100 * time.Millisecond
)

type peer struct {
	key      string // hex, as in the UAPI
	addr     netip.Addr
	allow    []netip.Prefix
	routes   map[string]route // by NLRI
	previous map[string]route // from the last session, until resynchronised
}

type route struct {
	addr netip.Addr
	seq  uint32 // MAC mobility: the latest move wins
}

type Speaker struct {
	set      func(uapi string) error
	logf     func(format string, args ...any)
	dial     func(ctx context.Context, addr string) (net.Conn, error)
	routerID netip.Addr
	fixed    map[netip.Prefix]bool // AllowedIPs from the config and our own addresses
	peers    []*peer
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	changed  chan struct{}

	mu        sync.Mutex
	installed map[netip.Addr]*peer
}

// Start parses config, which has the lines local=ADDR, static=PREFIX and, for
// each peer, peer=KEY,ADDR followed by its allow=PREFIX lines.
func Start(config string, set func(string) error, dial func(context.Context, string) (net.Conn, error), logf func(string, ...any)) (*Speaker, error) {
	s := &Speaker{
		set: set, dial: dial, logf: logf,
		fixed: map[netip.Prefix]bool{}, installed: map[netip.Addr]*peer{}, changed: make(chan struct{}, 1),
	}
	for _, line := range strings.Fields(config) {
		k, v, _ := strings.Cut(line, "=")
		if err := s.configure(k, v); err != nil {
			return nil, fmt.Errorf("%s: %w", line, err)
		}
	}
	if !s.routerID.IsValid() || len(s.peers) == 0 {
		return nil, errors.New("EVPN needs an IPv4 interface address and a peer with allowed routes")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	for _, p := range s.peers {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.run(ctx, p) }()
	}
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.install(ctx) }()
	return s, nil
}

func (s *Speaker) Stop() {
	s.cancel()
	s.wg.Wait()
}

func (s *Speaker) configure(k, v string) error {
	switch k {
	case "local":
		a, err := netip.ParseAddr(v)
		if err != nil {
			return err
		}
		s.fixed[netip.PrefixFrom(a, a.BitLen())] = true
		if a.Is4() && !s.routerID.IsValid() {
			s.routerID = a
		}
	case "static":
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return err
		}
		s.fixed[p.Masked()] = true
	case "peer":
		key, addr, _ := strings.Cut(v, ",")
		if b, err := hex.DecodeString(key); err != nil || len(b) != 32 {
			return errors.New("invalid public key")
		}
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return err
		}
		s.peers = append(s.peers, &peer{key: key, addr: a, routes: map[string]route{}})
	case "allow":
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return err
		}
		if len(s.peers) == 0 {
			return errors.New("no peer")
		}
		last := s.peers[len(s.peers)-1]
		last.allow = append(last.allow, p.Masked())
	default:
		return errors.New("unknown key")
	}
	return nil
}

func (s *Speaker) permitted(p *peer, a netip.Addr) bool {
	if s.fixed[netip.PrefixFrom(a, a.BitLen())] {
		return false
	}
	for _, r := range p.allow {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Speaker) run(ctx context.Context, p *peer) {
	backoff := time.Second
	var expire *time.Timer
	for {
		start := time.Now()
		err := s.session(ctx, p, func() {
			if expire != nil {
				expire.Stop()
				expire = nil
			}
		})
		if ctx.Err() != nil {
			if expire != nil {
				expire.Stop()
			}
			return
		}
		s.logf("EVPN: %s: %v", p.addr, err)
		if expire == nil {
			expire = time.AfterFunc(keepRoutes, func() { s.drop(p, true) })
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			expire.Stop()
			return
		case <-time.After(backoff):
			backoff = min(2*backoff, maxBackoff)
		}
	}
}

// drop forgets the routes of the previous session, or all of them.
func (s *Speaker) drop(p *peer, all bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.previous = nil
	if all {
		p.routes = map[string]route{}
	}
	s.notify()
}

func (s *Speaker) notify() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *Speaker) session(ctx context.Context, p *peer, established func()) error {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := s.dial(dctx, netip.AddrPortFrom(p.addr, 179).String())
	if err != nil {
		return err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()

	// The peer speaks first, and we join its AS: this is always iBGP, in which
	// a hypervisor passes on its own routes but not those of others.
	c.SetDeadline(time.Now().Add(15 * time.Second))
	body, err := expect(c, 1)
	if err != nil {
		return err
	}
	open, hold, err := answerOpen(body, s.routerID)
	if err != nil {
		return err
	}
	if _, err = c.Write(append(open, keepalive()...)); err != nil {
		return err
	}
	if _, err = expect(c, 4); err != nil {
		return err
	}
	c.SetDeadline(time.Time{})
	established()
	s.logf("EVPN: %s: established", p.addr)

	s.mu.Lock()
	if p.previous == nil {
		p.previous = map[string]route{}
	}
	for k, r := range p.routes {
		p.previous[k] = r
	}
	p.routes = map[string]route{}
	s.mu.Unlock()
	resync := time.AfterFunc(time.Minute, func() { s.drop(p, false) })
	defer resync.Stop()

	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(hold / 3)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				c.SetWriteDeadline(time.Now().Add(hold))
				if _, err := c.Write(keepalive()); err != nil {
					c.Close()
					return
				}
			}
		}
	}()
	for {
		c.SetReadDeadline(time.Now().Add(hold))
		typ, body, err := readMessage(c)
		if err != nil {
			return err
		}
		switch typ {
		case 2:
			if err := s.update(p, body); err != nil {
				return err
			}
		case 4, 5: // KEEPALIVE, ROUTE-REFRESH
		default:
			return unexpected(typ, body)
		}
	}
}

func (s *Speaker) update(p *peer, body []byte) error {
	u, err := parseUpdate(body)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range u.withdrawn {
		delete(p.routes, n.key)
		delete(p.previous, n.key)
	}
	for _, n := range u.reachable {
		delete(p.routes, n.key)
		delete(p.previous, n.key)
		if !u.foreign && n.addr.IsValid() && s.permitted(p, n.addr) {
			p.routes[n.key] = route{n.addr, u.seq}
		}
	}
	if len(p.routes) > maxRoutes {
		p.routes, p.previous = map[string]route{}, nil
		s.notify()
		return errors.New("too many routes")
	}
	s.notify()
	return nil
}

// choose picks one peer per address. Ties go to the first peer in the config.
func (s *Speaker) choose() map[netip.Addr]*peer {
	want, seq := map[netip.Addr]*peer{}, map[netip.Addr]uint32{}
	for _, current := range []bool{true, false} {
		found := map[netip.Addr]bool{}
		for a := range want {
			found[a] = true
		}
		for _, p := range s.peers {
			routes := p.routes
			if !current {
				routes = p.previous
			}
			for _, r := range routes {
				if found[r.addr] { // confirmed routes beat old ones
					continue
				}
				if want[r.addr] == nil || r.seq > seq[r.addr] {
					want[r.addr], seq[r.addr] = p, r.seq
				}
			}
		}
	}
	return want
}

func (s *Speaker) install(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.changed:
		}
		select { // collect bursts
		case <-ctx.Done():
			return
		case <-time.After(settleDelay):
		}
		s.mu.Lock()
		want := s.choose()
		var b strings.Builder
		for a, p := range s.installed {
			if want[a] == nil {
				writeAllowedIP(&b, p, "-", a)
			}
		}
		for a, p := range want {
			if s.installed[a] != p { // also takes it away from the old peer
				writeAllowedIP(&b, p, "", a)
			}
		}
		if b.Len() > 0 {
			if err := s.set(b.String()); err != nil {
				s.logf("EVPN: unable to update routes: %v", err)
			} else {
				s.installed = want
				s.logf("EVPN: %d routes installed", len(want))
			}
		}
		s.mu.Unlock()
	}
}

func writeAllowedIP(b *strings.Builder, p *peer, sign string, a netip.Addr) {
	fmt.Fprintf(b, "public_key=%s\nupdate_only=true\nallowed_ip=%s%s/%d\n", p.key, sign, a, a.BitLen())
}

// ---- BGP messages (RFC 4271, 4760, 7432) ----

var errMalformed = errors.New("malformed BGP message")

func message(typ byte, body []byte) []byte {
	b := []byte(strings.Repeat("\xff", 16))
	b = binary.BigEndian.AppendUint16(b, uint16(19+len(body)))
	return append(append(b, typ), body...)
}

func keepalive() []byte { return message(4, nil) }

func readMessage(r io.Reader) (byte, []byte, error) {
	var h [19]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[16:]))
	if n < 19 || n > 4096 {
		return 0, nil, errMalformed
	}
	body := make([]byte, n-19)
	_, err := io.ReadFull(r, body)
	return h[18], body, err
}

func expect(r io.Reader, want byte) ([]byte, error) {
	typ, body, err := readMessage(r)
	if err == nil && typ != want {
		err = unexpected(typ, body)
	}
	return body, err
}

func unexpected(typ byte, body []byte) error {
	if typ == 3 && len(body) >= 2 {
		return fmt.Errorf("peer sent BGP notification %d/%d", body[0], body[1])
	}
	return fmt.Errorf("unexpected BGP message type %d", typ)
}

// answerOpen builds our OPEN with the AS number from the peer's.
func answerOpen(b []byte, id netip.Addr) (open []byte, hold time.Duration, err error) {
	if len(b) < 10 || b[0] != 4 || len(b) != 10+int(b[9]) {
		return nil, 0, errMalformed
	}
	as := uint32(binary.BigEndian.Uint16(b[1:]))
	evpn, as4 := false, false
	for p := b[10:]; len(p) > 0; {
		if len(p) < 2 || len(p) < 2+int(p[1]) {
			return nil, 0, errMalformed
		}
		typ, caps := p[0], p[2:2+int(p[1])]
		p = p[2+int(p[1]):]
		for typ == 2 && len(caps) > 0 {
			if len(caps) < 2 || len(caps) < 2+int(caps[1]) {
				return nil, 0, errMalformed
			}
			code, v := caps[0], caps[2:2+int(caps[1])]
			caps = caps[2+int(caps[1]):]
			if code == 1 && string(v) == "\x00\x19\x00\x46" {
				evpn = true
			} else if code == 65 && len(v) == 4 {
				as, as4 = binary.BigEndian.Uint32(v), true
			}
		}
	}
	if !evpn || !as4 {
		return nil, 0, errors.New("peer does not offer EVPN")
	}
	hold = min(holdTime, time.Duration(binary.BigEndian.Uint16(b[3:]))*time.Second)
	if hold < 3*time.Second {
		return nil, 0, errors.New("peer's hold time is too short")
	}
	caps := binary.BigEndian.AppendUint32([]byte{1, 4, 0, 25, 0, 70, 65, 4}, as)
	body := append([]byte{4}, b[1:3]...)
	body = binary.BigEndian.AppendUint16(body, uint16(hold/time.Second))
	body = append(body, id.AsSlice()...)
	body = append(body, byte(len(caps)+2), 2, byte(len(caps)))
	return message(1, append(body, caps...)), hold, nil
}

type nlri struct {
	key  string
	addr netip.Addr // invalid if the route has none
}

type update struct {
	reachable, withdrawn []nlri
	seq                  uint32
	foreign              bool // not originated by the peer itself
}

func parseUpdate(b []byte) (u update, err error) {
	if len(b) < 4 {
		return u, errMalformed
	}
	n := int(binary.BigEndian.Uint16(b)) // withdrawn IPv4 routes
	if len(b) < 4+n {
		return u, errMalformed
	}
	b = b[2+n:]
	n = int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return u, errMalformed
	}
	for b = b[2 : 2+n]; len(b) > 0; {
		if len(b) < 4 {
			// The shortest possible attribute has 3 bytes and no value.
			if len(b) == 3 && b[0]&0x10 == 0 && b[2] == 0 {
				return u, nil
			}
			return u, errMalformed
		}
		typ, n, off := b[1], int(b[2]), 3
		if b[0]&0x10 != 0 {
			n, off = int(binary.BigEndian.Uint16(b[2:])), 4
		}
		if len(b) < off+n {
			return u, errMalformed
		}
		v := b[off : off+n]
		b = b[off+n:]
		switch typ {
		case 2, 9, 10: // AS_PATH, ORIGINATOR_ID, CLUSTER_LIST
			u.foreign = u.foreign || len(v) > 0
		case 14: // MP_REACH_NLRI
			if len(v) < 5 || len(v) < 5+int(v[3]) {
				return u, errMalformed
			}
			if string(v[:3]) == "\x00\x19\x46" {
				u.reachable, err = parseNLRI(v[5+int(v[3]):])
			}
		case 15: // MP_UNREACH_NLRI
			if len(v) < 3 {
				return u, errMalformed
			}
			if string(v[:3]) == "\x00\x19\x46" {
				u.withdrawn, err = parseNLRI(v[3:])
			}
		case 16: // EXTENDED_COMMUNITIES
			for ; len(v) >= 8; v = v[8:] {
				if v[0] == 6 && v[1] == 0 { // MAC mobility
					u.seq = binary.BigEndian.Uint32(v[4:])
				}
			}
		}
		if err != nil {
			return u, err
		}
	}
	return u, nil
}

// parseNLRI returns the MAC/IP advertisement routes and skips all other types.
func parseNLRI(b []byte) (out []nlri, err error) {
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return nil, errMalformed
		}
		typ, v := b[0], b[2:2+int(b[1])]
		b = b[2+int(b[1]):]
		if typ != 2 {
			continue
		}
		// RD 8, ESI 10, tag 4, MAC length 1, MAC 6, IP length 1, IP, labels
		if len(v) < 33 {
			return nil, errMalformed
		}
		n := int(v[29]) / 8
		if n != 0 && n != 4 && n != 16 || len(v) < 33+n {
			return nil, errMalformed
		}
		a, _ := netip.AddrFromSlice(v[30 : 30+n])
		out = append(out, nlri{string(v[:8]) + string(v[18:30+n]), a})
	}
	return out, nil
}
