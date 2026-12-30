/* SPDX-License-Identifier: MIT */

package evpn

import (
	"context"
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// dialThrough returns a dialer bound to the tunnel interface. Without this,
// sockets of a packet tunnel provider bypass its own tunnel.
func dialThrough(name string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			var err error
			cerr := c.Control(func(fd uintptr) {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			})
			return errors.Join(cerr, err)
		}}
		return d.DialContext(ctx, "tcp4", addr)
	}
}
