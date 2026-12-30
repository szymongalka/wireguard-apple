//go:build linux

/* SPDX-License-Identifier: MIT */

// Runs the tunnel like the app does: testlab IFNAME UAPI-FILE EVPN-FILE
package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"golang.zx2c4.com/wireguard/apple/evpn"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	name := os.Args[1]
	l := device.NewLogger(device.LogLevelVerbose, "")
	dev := device.NewDevice(must(tun.CreateTUN(name, 1420)), conn.NewStdNetBind(), l)
	if err := dev.IpcSet(string(must(os.ReadFile(os.Args[2])))); err != nil {
		log.Fatal(err)
	}
	dev.Up()
	uapi := must(ipc.UAPIListen(name, must(ipc.UAPIOpen(name))))
	go func() {
		for {
			c, err := uapi.Accept()
			if err != nil {
				return
			}
			go dev.IpcHandle(c)
		}
	}()
	s := must(evpn.Start(string(must(os.ReadFile(os.Args[3]))), dev.IpcSet, evpn.DialThrough(name), l.Verbosef))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT)
	<-sig
	s.Stop()
	uapi.Close()
	dev.Close()
	fmt.Println("clean exit")
}
