/* SPDX-License-Identifier: MIT */

package evpn

import (
	"net/netip"
	"strings"
	"testing"
)

func testSpeaker(t testing.TB) (*Speaker, *peer, *peer) {
	s := &Speaker{fixed: map[netip.Prefix]bool{}, changed: make(chan struct{}, 1)}
	for _, l := range []string{
		"local=100.64.0.100", "static=100.64.0.1/32", "static=100.64.0.2/32", "static=10.10.0.53/32",
		"peer=" + strings.Repeat("11", 32) + ",100.64.0.1", "allow=10.10.0.0/16", "allow=100.64.0.0/10",
		"peer=" + strings.Repeat("22", 32) + ",100.64.0.2", "allow=10.10.5.0/24",
	} {
		k, v, _ := strings.Cut(l, "=")
		if err := s.configure(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return s, s.peers[0], s.peers[1]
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
		{p2, "10.10.0.11", false},   // outside this host's range
		{p1, "8.8.8.8", false},      // outside every range
		{p1, "10.10.0.53", false},   // pinned in AllowedIPs
		{p1, "100.64.0.100", false}, // our own address
		{p1, "100.64.0.2", false},   // another host's BGP address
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
	// Routes confirmed by a current session beat leftovers, whatever their sequence.
	p2.previous = map[string]route{"x": {vm, 50}}
	if s.choose()[vm] != p1 {
		t.Fatal("used an outdated route")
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
