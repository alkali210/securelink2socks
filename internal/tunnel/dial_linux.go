// SPDX-License-Identifier: AGPL-3.0-or-later
package tunnel

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/n0madic/go-openvpn"
)

const wsl2TCPMSS = 1200

var isWSL2 = sync.OnceValue(func() bool {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && strings.Contains(strings.ToLower(string(release)), "microsoft-standard-wsl2")
})

func dialOpenVPN(ctx context.Context, cfg *openvpn.Config) (*openvpn.Client, error) {
	switch cfg.Network {
	case "tcp", "tcp4", "tcp6":
		if isWSL2() {
			cfg.DialTransport = dialWSL2TCP
		}
	}
	return openvpn.Dial(ctx, cfg)
}

func dialWSL2TCP(ctx context.Context, network, addr string) (openvpn.Transport, error) {
	// Set before connect so the peer also segments its traffic to fit.
	// WSL 2's mirrored route can advertise a larger MSS than the path delivers.
	dialer := net.Dialer{Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error
		if err := conn.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, wsl2TCPMSS)
		}); err != nil {
			return err
		}
		return sockErr
	}}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return openvpn.NewStreamTransport(conn), nil
}
