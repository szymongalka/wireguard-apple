/* SPDX-License-Identifier: MIT */

package evpn

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func testSpeaker(t testing.TB) (*speaker, *peer, *peer) {
	conf := "private_key=00\nreplace_peers=true\npublic_key=11\ndynamic_ip=10.10.0.0/16\ndynamic_ip=100.64.0.0/10\n" +
		"allowed_ip=fd00::1/128\nallowed_ip=100.64.0.1/32\npublic_key=22\ndynamic_ip=10.10.5.0/24\nallowed_ip=100.64.0.2/32\nallowed_ip=10.10.0.53/32\n" +
		"public_key=33\nallowed_ip=10.20.0.0/16\n"
	rest, peers, fixed, err := parseConfig(conf)
	if err != nil || len(peers) != 2 || strings.Contains(rest, "dynamic") || strings.Count(rest, "\n") != 10 || peers[0].addr.String() != "100.64.0.1" {
		t.Fatal(rest, peers, err)
	}
	return &speaker{peers: peers, fixed: fixed, changed: make(chan struct{}, 1)}, peers[0], peers[1]
}

func TestImportPolicy(t *testing.T) {
	s, p1, p2 := testSpeaker(t)
	for _, x := range []struct {
		p    *peer
		a    string
		want bool
	}{
		{p1, "10.10.0.11", true},
		{p1, "10.10.5.7", true},
		{p2, "10.10.5.7", true},
		{p2, "10.10.0.11", false}, // outside this host's range
		{p1, "8.8.8.8", false},    // outside every range
		{p1, "10.10.0.53", false}, // pinned in AllowedIPs
		{p1, "100.64.0.2", false}, // another host's BGP address
	} {
		if got := s.permitted(x.p, netip.MustParseAddr(x.a)); got != x.want {
			t.Errorf("%s from %s: got %v", x.a, x.p.addr, got)
		}
	}
}

// evpnUpdate builds an UPDATE for one MAC/IP route.
func evpnUpdate(ip string, seq byte, extra ...byte) []byte {
	a := netip.MustParseAddr(ip).AsSlice()
	v := make([]byte, 30, 40)
	v[22], v[29] = 48, byte(len(a)*8)
	v = append(append(v, a...), 0, 0, 100)
	reach := append([]byte{0, 25, 70, 4, 10, 255, 0, 1, 0, 2, byte(len(v))}, v...)
	attrs := append([]byte{0x40, 1, 1, 0, 0x40, 2, 0, 0x80, 14, byte(len(reach))}, reach...)
	attrs = append(attrs, 0xc0, 16, 8, 6, 0, 0, 0, 0, 0, 0, seq)
	attrs = append(attrs, extra...)
	return append([]byte{0, 0, 0, byte(len(attrs))}, attrs...)
}

func TestUpdateAndMove(t *testing.T) {
	s, p1, p2 := testSpeaker(t)
	vm := netip.MustParseAddr("10.10.5.7")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.update(p1, evpnUpdate("10.10.5.7", 0)))
	if s.choose()[vm] != p1 {
		t.Fatal("route not learned")
	}
	must(s.update(p2, evpnUpdate("10.10.5.7", 1)))
	if s.choose()[vm] != p2 {
		t.Fatal("did not follow the move")
	}
	// A relayed route (ORIGINATOR_ID set, or a non-empty AS path) replaces and removes the direct one.
	must(s.update(p2, evpnUpdate("10.10.5.7", 9, 0x80, 9, 4, 1, 2, 3, 4)))
	if s.choose()[vm] != p1 {
		t.Fatal("used a relayed route")
	}
	must(s.update(p2, evpnUpdate("10.10.0.11", 9)))
	if len(s.choose()) != 1 {
		t.Fatal("used a route outside the peer's range")
	}
}

// TestSession runs the client against a scripted hypervisor that restarts BGP.
func TestSession(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	open := []byte{4, 0xfd, 0xe8, 0, 90, 1, 2, 3, 4, 14, 2, 12, 1, 4, 0, 25, 0, 70, 65, 4, 0, 0, 0xfd, 0xe8}
	accept := func() net.Conn {
		c, err := l.Accept()
		if err != nil {
			t.Error(err)
			return nil
		}
		c.Write(message(1, open))
		if _, err := expect(c, 1); err != nil {
			t.Error(err)
		}
		c.Write(keepalive())
		return c
	}
	s, p1, _ := testSpeaker(t)
	s.logf = t.Logf
	s.dial = func(ctx context.Context, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", l.Addr().String())
	}
	run := func(updates ...[]byte) {
		go func() {
			if c := accept(); c != nil {
				for _, u := range updates {
					c.Write(message(2, u))
				}
				c.Close()
			}
		}()
		if up, _ := s.session(context.Background(), p1); !up {
			t.Error("session was not established")
		}
	}
	a, b := netip.MustParseAddr("10.10.0.11"), netip.MustParseAddr("10.10.0.12")
	run(evpnUpdate("10.10.0.11", 0), evpnUpdate("10.10.0.12", 0))
	run(evpnUpdate("10.10.0.12", 0)) // the first VM is gone after the restart
	if w := s.choose(); w[a] != p1 || w[b] != p1 {
		t.Fatal("routes must survive a new session until it is in sync")
	}
	s.dropStale(p1)
	if w := s.choose(); w[a] != nil || w[b] != p1 {
		t.Fatal("only the route that was not repeated must go")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(evpnUpdate("10.10.0.11", 3))
	f.Add(evpnUpdate("fd00::1", 3))
	f.Add([]byte{4, 0xfd, 0xe8, 0, 90, 1, 2, 3, 4, 14, 2, 12, 1, 4, 0, 25, 0, 70, 65, 4, 0, 0, 0xfd, 0xe8})
	id := netip.MustParseAddr("100.64.0.100")
	f.Fuzz(func(t *testing.T, b []byte) {
		answerOpen(b, id)
		parseUpdate(b)
	})
}
