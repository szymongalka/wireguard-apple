//go:build darwin

/* SPDX-License-Identifier: MIT */

package main

import (
	"encoding/base64"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/apple/evpn"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

var testKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))

const testPeer = "[Peer]\nPublicKey = KEY\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 100.64.0.1/32\nDynamicIPs = 10.10.0.0/16\n"

func testConfig(peers string) string {
	return strings.ReplaceAll("[Interface]\nPrivateKey = KEY # secret\nAddress = 100.64.0.100/32\n"+peers, "KEY", testKey)
}

func TestParse(t *testing.T) {
	other := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("o", 32)))
	c, err := parse(testConfig(testPeer + strings.ReplaceAll(strings.ReplaceAll(testPeer, "KEY", other), "100.64.0.1/", "100.64.0.2/")))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.routes) != 3 { // the shared range only once
		t.Fatal(c.routes)
	}
	// The real device must accept the result.
	dev := evpn.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(c.uapi); err != nil {
		t.Fatal(err)
	}
	if got, _ := dev.IpcGet(); strings.Count(got, "public_key=") != 2 || strings.Contains(got, "10.10.0.0") {
		t.Fatal(got)
	}
}

func TestRefuses(t *testing.T) {
	for name, conf := range map[string]string{
		"route over the endpoint": testConfig(testPeer + "AllowedIPs = 0.0.0.0/0\n"),
		"unknown field":           testConfig(testPeer + "PostUp = x\n"),
		"bad range":               testConfig(testPeer + "DynamicIPs = 10.0.0.0/40\n"),
		"no public key":           testConfig("[Peer]\nAllowedIPs = 10.0.0.0/8\n"),
		"no private key":          "[Interface]\nAddress = 10.0.0.1/32\n",
	} {
		if _, err := parse(conf); err == nil {
			t.Errorf("accepted: %s", name)
		} else if strings.Contains(err.Error(), testKey) {
			t.Errorf("printed a key: %s", name)
		}
	}
}
