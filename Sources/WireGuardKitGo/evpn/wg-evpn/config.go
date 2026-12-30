//go:build darwin

/* SPDX-License-Identifier: MIT */

package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type config struct {
	uapi      string
	addresses []netip.Prefix
	routes    []netip.Prefix
	mtu       int
}

// parse reads the same file as the app and translates it for the device.
func parse(text string) (*config, error) {
	c := &config{mtu: 1420}
	var private, iface, peers strings.Builder
	var endpoints []netip.Addr
	routed := map[netip.Prefix]bool{}
	section := ""
	needKey := false // a [Peer] whose PublicKey has not been seen
	for i, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fail := func(err error) error { return fmt.Errorf("line %d: %w", i+1, err) }
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			if section != "[interface]" && section != "[peer]" {
				return nil, fail(errors.New("unknown section"))
			}
			if needKey {
				return nil, fail(errors.New("the peer above has no PublicKey"))
			}
			needKey = section == "[peer]"
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if section == "[peer]" && needKey && k != "publickey" {
			return nil, fail(errors.New("PublicKey must come first in [Peer]"))
		}
		var err error
		switch section + k {
		case "[interface]privatekey":
			err = key(&private, "private_key", v)
		case "[interface]listenport":
			err = number(&iface, "listen_port", v)
		case "[interface]mtu":
			if c.mtu, err = strconv.Atoi(v); err == nil && (c.mtu < 1280 || c.mtu > 65535) {
				err = errors.New("MTU is out of range")
			}
		case "[interface]address":
			c.addresses, err = prefixes(c.addresses, v)
		case "[interface]dns":
			fmt.Println("DNS is ignored by wg-evpn")
		case "[peer]publickey":
			err = key(&peers, "public_key", v)
			peers.WriteString("replace_allowed_ips=true\n")
			needKey = false
		case "[peer]presharedkey":
			err = key(&peers, "preshared_key", v)
		case "[peer]persistentkeepalive":
			if strings.EqualFold(v, "off") {
				v = "0"
			}
			err = number(&peers, "persistent_keepalive_interval", v)
		case "[peer]endpoint":
			var a *net.UDPAddr
			if a, err = net.ResolveUDPAddr("udp", v); err == nil {
				ap := a.AddrPort()
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				endpoints = append(endpoints, ap.Addr())
				fmt.Fprintf(&peers, "endpoint=%s\n", ap)
			}
		case "[peer]allowedips", "[peer]dynamicips":
			var ps []netip.Prefix
			ps, err = prefixes(nil, v)
			for _, p := range ps {
				p = p.Masked()
				fmt.Fprintf(&peers, "%s=%s\n", map[string]string{"allowedips": "allowed_ip", "dynamicips": "dynamic_ip"}[k], p)
				if !routed[p] {
					routed[p] = true
					c.routes = append(c.routes, p)
				}
			}
		default:
			err = fmt.Errorf("unknown field %q", k)
		}
		if err != nil {
			return nil, fail(err)
		}
	}
	if private.Len() == 0 || len(c.addresses) == 0 || needKey {
		return nil, errors.New("PrivateKey, Address or a PublicKey is missing")
	}
	// The app gets this right through the system's VPN support. Here such a
	// route would send the encrypted packets back into the tunnel.
	for _, r := range c.routes {
		for _, e := range endpoints {
			if r.Contains(e) {
				return nil, fmt.Errorf("%s contains the endpoint %s, which wg-evpn does not support", r, e)
			}
		}
	}
	c.uapi = private.String() + iface.String() + "replace_peers=true\n" + peers.String()
	return c, nil
}

func key(b *strings.Builder, name, v string) error {
	k, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(k) != 32 {
		return errors.New("invalid key") // never print it
	}
	fmt.Fprintf(b, "%s=%s\n", name, hex.EncodeToString(k))
	return nil
}

func number(b *strings.Builder, name, v string) error {
	n, err := strconv.ParseUint(v, 10, 16)
	fmt.Fprintf(b, "%s=%d\n", name, n)
	return err
}

func prefixes(out []netip.Prefix, v string) ([]netip.Prefix, error) {
	for _, s := range strings.Split(v, ",") {
		s = strings.TrimSpace(s)
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
