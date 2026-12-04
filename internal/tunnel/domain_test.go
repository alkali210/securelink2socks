package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"securelink2socks/internal/acl"
	"securelink2socks/internal/gateway"
)

func TestDomainAuthorizationAndResolution(t *testing.T) {
	policy, err := acl.ParsePush("app [domain:allowed.example][proto:tcp port:443],app [addr:192.0.2.1/32][proto:tcp port:80]")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, ip string
		port     uint16
		allow    bool
	}{
		{"ALLOWED.EXAMPLE.", "198.51.100.1", 443, true},
		{"allowed.example", "198.51.100.1", 80, false},
		{"other.example", "198.51.100.1", 443, false},
		{"other.example", "192.0.2.1", 80, true},
		{"allowed.example", "127.0.0.1", 443, false},
		{"allowed.example", "::1", 443, false},
	} {
		t.Run(tc.host+tc.ip+strconv.Itoa(int(tc.port)), func(t *testing.T) {
			calls := 0
			conn, err := dialDomain(t.Context(), policy, acl.LocalDomains{}, tc.host, tc.port, func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(tc.ip)}, nil
			}, func(_ context.Context, n, a string) (net.Conn, error) {
				calls++
				if n != "tcp4" || a != netip.AddrPortFrom(netip.MustParseAddr(tc.ip), tc.port).String() {
					t.Fatal("wrong destination")
				}
				x, y := net.Pipe()
				t.Cleanup(func() { x.Close(); y.Close() })
				return x, nil
			})
			if tc.allow {
				if err != nil || conn == nil || calls != 1 {
					t.Fatal("allowed request failed", err)
				}
			} else if !errors.Is(err, gateway.ErrDenied) || calls != 0 {
				t.Fatal("unauthorized dial", err, calls)
			}
		})
	}
	if policy.AllowsTCP(netip.MustParseAddrPort("198.51.100.1:443")) {
		t.Fatal("domain grant escaped to IP ACL")
	}
}

func TestLocalDomainGrantIsScopedToTheRequest(t *testing.T) {
	policy, err := acl.ParsePush("app [addr:192.0.2.1/32][proto:tcp port:443]")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "extra-domains.txt"), []byte("unlisted.xmu.edu.cn:443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	local, err := acl.LoadLocalDomains(home)
	if err != nil {
		t.Fatal(err)
	}
	defaultLocal, err := acl.LoadLocalDomains(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("198.51.100.7")
	for _, tc := range []struct {
		name, host string
		port       uint16
		policy     *acl.Snapshot
		local      acl.LocalDomains
		want       error
	}{
		{"default deny", "unlisted.xmu.edu.cn", 443, policy, acl.LocalDomains{}, gateway.ErrDenied},
		{"explicit grant", "UNLISTED.XMU.EDU.CN.", 443, policy, local, nil},
		{"other port", "unlisted.xmu.edu.cn", 80, policy, local, gateway.ErrDenied},
		{"other host same IP", "other.xmu.edu.cn", 443, policy, local, gateway.ErrDenied},
		{"IP literal", ip.String(), 443, policy, local, gateway.ErrDenied},
		{"no active policy", "unlisted.xmu.edu.cn", 443, nil, local, gateway.ErrDenied},
		{"default wildcard HTTPS", "DEEP.DEPARTMENT.XMU.EDU.CN.", 443, policy, defaultLocal, nil},
		{"default wildcard HTTP", "department.xmu.edu.cn", 80, policy, defaultLocal, nil},
		{"wildcard non-web port", "department.xmu.edu.cn", 8443, policy, defaultLocal, gateway.ErrDenied},
		{"wildcard excludes apex", "xmu.edu.cn", 443, policy, defaultLocal, gateway.ErrDenied},
		{"wildcard excludes unrelated suffix", "department.xmu.edu.cn.invalid", 443, policy, defaultLocal, gateway.ErrDenied},
		{"wildcard excludes IP literal", ip.String(), 443, policy, defaultLocal, gateway.ErrDenied},
		{"wildcard needs active policy", "department.xmu.edu.cn", 443, nil, defaultLocal, gateway.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := dialDomain(t.Context(), tc.policy, tc.local, tc.host, tc.port, func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{ip}, nil
			}, func(_ context.Context, network, address string) (net.Conn, error) {
				if tc.want != nil || network != "tcp4" || address != netip.AddrPortFrom(ip, tc.port).String() {
					t.Fatalf("unexpected dial: %s %s", network, address)
				}
				client, server := net.Pipe()
				t.Cleanup(func() { server.Close() })
				return client, nil
			})
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, tc.want) || (conn == nil) != (tc.want != nil) {
				t.Fatalf("dial connected=%v, error=%v, want error %v", conn != nil, err, tc.want)
			}
		})
	}
}

func TestVPNDNSUsesOnlyPushedServer(t *testing.T) {
	server := netip.MustParseAddr("192.0.2.53")
	ips, err := lookupIPv4(t.Context(), "localhost", []netip.Addr{server}, func(ctx context.Context, n, a string) (net.Conn, error) {
		if a != "192.0.2.53:53" || (n != "udp4" && n != "tcp4") {
			t.Errorf("unexpected DNS route %s %s", n, a)
		}
		client, remote := net.Pipe()
		go func() {
			defer remote.Close()
			q := make([]byte, 4096)
			n, err := remote.Read(q)
			if err != nil {
				return
			}
			q = q[:n]
			if len(q) < 17 {
				return
			}
			// Copy only the question (the resolver can append an EDNS record).
			end := 12
			for end < len(q) && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end += 5
			if end > len(q) {
				return
			}
			r := append([]byte(nil), q[:end]...)
			r[2] = 0x81
			r[3] = 0x80
			binary.BigEndian.PutUint16(r[6:8], 1)
			binary.BigEndian.PutUint16(r[10:12], 0)
			r = append(r, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 198, 51, 100, 7)
			remote.Write(r)
		}()
		return client, nil
	})
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.7" {
		t.Fatal(ips, err)
	}
	calls := 0
	_, err = lookupIPv4(t.Context(), "allowed.example", nil, func(context.Context, string, string) (net.Conn, error) { calls++; return nil, nil })
	if err == nil || calls != 0 {
		t.Fatal("missing VPN DNS fell back")
	}
}
