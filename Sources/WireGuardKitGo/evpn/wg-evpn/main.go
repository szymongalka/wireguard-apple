//go:build darwin

/* SPDX-License-Identifier: MIT */

// wg-evpn runs a tunnel with DynamicIPs from the terminal, without the app:
// sudo wg-evpn FILE.conf. Everything it sets up disappears when it exits.
package main

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.zx2c4.com/wireguard/apple/evpn"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
)

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) != 2 {
		log.Fatal("usage: sudo wg-evpn FILE.conf")
	}
	if err := run(os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

func run(path string) error {
	text, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	c, err := parse(string(text))
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	t, err := tun.CreateTUN("utun", c.mtu)
	if err != nil {
		return fmt.Errorf("unable to create the tunnel (sudo?): %w", err)
	}
	name, err := t.Name()
	if err != nil {
		t.Close()
		return err
	}
	dev := evpn.NewDevice(t, conn.NewStdNetBind(), &device.Logger{Verbosef: log.Printf, Errorf: log.Printf})
	defer dev.Close() // also removes the interface with its addresses and routes

	for _, a := range c.addresses {
		if a.Addr().Is4() {
			err = command("ifconfig", name, "inet", a.String(), a.Addr().String(), "alias")
		} else {
			err = command("ifconfig", name, "inet6", a.String(), "alias")
		}
		if err != nil {
			return err
		}
	}
	if err := command("ifconfig", name, "up"); err != nil {
		return err
	}
	for _, r := range c.routes {
		if err := command("route", "-q", "-n", "add", family(r), r.String(), "-interface", name); err != nil {
			return err
		}
	}
	if err := dev.IpcSet(c.uapi); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}

	// Lets "sudo wg show" display the tunnel.
	if f, err := ipc.UAPIOpen(name); err != nil {
		log.Print(err)
	} else if l, err := ipc.UAPIListen(name, f); err != nil {
		log.Print(err)
	} else {
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go dev.IpcHandle(c)
			}
		}()
	}
	log.Printf("%s is up, press Ctrl-C to stop", name)
	select {
	case <-stop:
	case <-dev.Wait():
	}
	return nil
}

func family(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "-inet"
	}
	return "-inet6"
}

func command(name string, args ...string) error {
	if out, err := exec.Command("/sbin/"+name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, out)
	}
	return nil
}
