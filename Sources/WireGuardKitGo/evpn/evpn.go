/* SPDX-License-Identifier: MIT */

// Package evpn learns over BGP EVPN which hypervisor an IP address lives on
// and moves that address to the hypervisor's WireGuard peer. It only listens:
// it announces nothing, and it only uses a route that the peer itself
// originated, inside the DynamicIPs configured for that peer.
package evpn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	holdTime    = 90 * time.Second
	keepRoutes  = 5 * time.Minute // after losing a session
	maxRoutes   = 10000           // per peer
	resyncTime  = 10 * time.Second
	retryDelay  = 5 * time.Second
	settleDelay = 100 * time.Millisecond
)

// Device is a device.Device that also understands dynamic_ip=PREFIX in the
// peer sections of a complete configuration.
type Device struct {
	*device.Device
	tun     tun.Device
	log     *device.Logger
	speaker *speaker
}

func NewDevice(t tun.Device, bind conn.Bind, log *device.Logger) *Device {
	return &Device{device.NewDevice(t, bind, log), t, log, nil}
}

func (d *Device) IpcSet(conf string) error {
	if !strings.HasPrefix(conf, "private_key=") { // a partial update keeps the peers
		return d.Device.IpcSet(conf)
	}
	d.stop()
	conf, peers, fixed, err := parseConfig(conf)
	if err != nil {
		return err
	}
	if err := d.Device.IpcSet(conf); err != nil || len(peers) == 0 {
		return err
	}
	name, err := d.tun.Name()
	if err != nil {
		return err
	}
	d.speaker = start(peers, fixed, d.Device.IpcSet, dialThrough(name), d.log.Verbosef)
	return nil
}

func (d *Device) Close() {
	d.stop()
	d.Device.Close()
}

func (d *Device) stop() {
	if d.speaker != nil {
		d.speaker.cancel()
		d.speaker.wg.Wait()
		d.speaker = nil
	}
}

// parseConfig takes the dynamic_ip lines out of conf. The first single IPv4
// address in a peer's AllowedIPs is its BGP address. All single addresses are fixed.
func parseConfig(conf string) (rest string, peers []*peer, fixed map[netip.Addr]bool, err error) {
	fixed = map[netip.Addr]bool{}
	var all []*peer
	for _, line := range strings.SplitAfter(conf, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		if k == "public_key" {
			all = append(all, &peer{key: v, routes: map[string]route{}})
		}
		if k == "allowed_ip" || k == "dynamic_ip" {
			prefix, err := netip.ParsePrefix(v)
			if err != nil || len(all) == 0 {
				return "", nil, nil, fmt.Errorf("invalid %s: %q", k, v)
			}
			p := all[len(all)-1]
			if k == "dynamic_ip" {
				p.allow = append(p.allow, prefix.Masked())
				continue
			}
			if prefix.IsSingleIP() {
				fixed[prefix.Addr()] = true
				if !p.addr.IsValid() && prefix.Addr().Is4() {
					p.addr = prefix.Addr()
				}
			}
		}
		rest += line
	}
	for _, p := range all {
		if len(p.allow) > 0 && p.addr.IsValid() {
			peers = append(peers, p)
		}
	}
	return rest, peers, fixed, nil
}

type peer struct {
	key    string // hex, as in the UAPI
	addr   netip.Addr
	allow  []netip.Prefix
	routes map[string]route // by NLRI
}

type route struct {
	addr  netip.Addr
	seq   uint32 // MAC mobility: the latest move wins
	stale bool   // from the previous session, not confirmed yet
}

type speaker struct {
	peers   []*peer
	fixed   map[netip.Addr]bool
	set     func(uapi string) error
	dial    func(ctx context.Context, addr string) (net.Conn, error)
	logf    func(format string, args ...any)
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	changed chan struct{}

	mu        sync.Mutex // protects the peers' routes
	installed map[netip.Addr]*peer
}

func start(peers []*peer, fixed map[netip.Addr]bool, set func(string) error, dial func(context.Context, string) (net.Conn, error), logf func(string, ...any)) *speaker {
	ctx, cancel := context.WithCancel(context.Background())
	s := &speaker{peers: peers, fixed: fixed, set: set, dial: dial, logf: logf, cancel: cancel, changed: make(chan struct{}, 1)}
	s.wg.Add(len(peers) + 1)
	for _, p := range peers {
		go func() { defer s.wg.Done(); s.run(ctx, p) }()
	}
	go func() { defer s.wg.Done(); s.install(ctx) }()
	return s
}

func (s *speaker) permitted(p *peer, a netip.Addr) bool {
	if s.fixed[a] {
		return false
	}
	for _, r := range p.allow {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

func (s *speaker) run(ctx context.Context, p *peer) {
	seen := time.Now()
	for ctx.Err() == nil {
		up, err := s.session(ctx, p)
		if up {
			seen = time.Now()
		} else if time.Since(seen) > keepRoutes {
			s.mu.Lock()
			p.routes = map[string]route{}
			s.mu.Unlock()
			s.notify()
		}
		s.logf("EVPN: %s: %v", p.addr, err)
		select {
		case <-ctx.Done():
		case <-time.After(retryDelay):
		}
	}
}

func (s *speaker) dropStale(p *peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(p.routes, func(_ string, r route) bool { return r.stale })
	s.notify()
}

func (s *speaker) notify() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// session returns when the connection ends, and whether it had been established.
func (s *speaker) session(ctx context.Context, p *peer) (bool, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := s.dial(dctx, netip.AddrPortFrom(p.addr, 179).String())
	if err != nil {
		return false, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()

	// The peer speaks first, and we join its AS: this is always iBGP, in which
	// a hypervisor passes on its own routes but not those of others.
	c.SetDeadline(time.Now().Add(15 * time.Second))
	body, err := expect(c, 1)
	if err != nil {
		return false, err
	}
	open, hold, err := answerOpen(body, c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap())
	if err != nil {
		return false, err
	}
	if _, err = c.Write(append(open, keepalive()...)); err != nil {
		return false, err
	}
	if _, err = expect(c, 4); err != nil {
		return false, err
	}
	c.SetDeadline(time.Time{})
	s.logf("EVPN: %s: established", p.addr)

	// The peer now sends all its routes again. Drop the old ones it does not repeat.
	s.mu.Lock()
	for k, r := range p.routes {
		r.stale = true
		p.routes[k] = r
	}
	s.mu.Unlock()
	defer time.AfterFunc(resyncTime, func() { s.dropStale(p) }).Stop()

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
			return true, err
		}
		switch typ {
		case 2:
			if err := s.update(p, body); err != nil {
				return true, err
			}
		case 4, 5: // KEEPALIVE, ROUTE-REFRESH
		default:
			return true, unexpected(typ, body)
		}
	}
}

func (s *speaker) update(p *peer, body []byte) error {
	u, err := parseUpdate(body)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range u.withdrawn {
		delete(p.routes, n.key)
	}
	for _, n := range u.reachable {
		delete(p.routes, n.key)
		if !u.foreign && n.addr.IsValid() && s.permitted(p, n.addr) {
			p.routes[n.key] = route{addr: n.addr, seq: u.seq}
		}
	}
	if len(p.routes) > maxRoutes {
		p.routes = map[string]route{}
		s.notify()
		return errors.New("too many routes")
	}
	s.notify()
	return nil
}

// choose picks one peer per address. Ties go to the first peer in the config.
func (s *speaker) choose() map[netip.Addr]*peer {
	want, seq := map[netip.Addr]*peer{}, map[netip.Addr]uint32{}
	for _, p := range s.peers {
		for _, r := range p.routes {
			if want[r.addr] == nil || r.seq > seq[r.addr] {
				want[r.addr], seq[r.addr] = p, r.seq
			}
		}
	}
	return want
}

func (s *speaker) install(ctx context.Context) {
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
		extended := int(b[0] >> 4 & 1) // two length bytes instead of one
		if len(b) < 3+extended {
			return u, errMalformed
		}
		typ, n, off := b[1], int(b[2]), 3
		if extended == 1 {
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
