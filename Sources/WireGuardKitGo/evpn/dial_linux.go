/* SPDX-License-Identifier: MIT */

package evpn

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// DialThrough is the Linux counterpart, used only by the tests.
func DialThrough(name string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) (err error) {
			c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), name) })
			return err
		}}
		return d.DialContext(ctx, "tcp", addr)
	}
}
