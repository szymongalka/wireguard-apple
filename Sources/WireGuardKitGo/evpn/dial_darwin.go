/* SPDX-License-Identifier: MIT */

package evpn

import (
	"context"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// DialThrough returns a dialer bound to the tunnel interface. Without this,
// sockets of a packet tunnel provider bypass its own tunnel.
func DialThrough(name string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Control: func(network, _ string, c syscall.RawConn) (err error) {
			level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
			if strings.HasSuffix(network, "6") {
				level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
			}
			if cerr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), level, opt, iface.Index) }); cerr != nil {
				return cerr
			}
			return err
		}}
		return d.DialContext(ctx, "tcp", addr)
	}
}
