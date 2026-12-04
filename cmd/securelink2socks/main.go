// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"

	"securelink2socks/internal/acl"
	"securelink2socks/internal/app"
	"securelink2socks/internal/gateway"
	"securelink2socks/internal/securelink"
	"securelink2socks/internal/socks"
	"securelink2socks/internal/storage"
	"securelink2socks/internal/tunnel"
)

const usage = `securelink2socks — XMU userspace SOCKS5 gateway

Usage:
  securelink2socks                    Run SOCKS5 and prompt for login when needed
  securelink2socks serve              SOCKS5 TCP on 127.0.0.1:1080
  securelink2socks login              Browser SSO / reuse or refresh session
  securelink2socks login --force      Start a fresh browser SSO login
  securelink2socks check              Authenticate, fetch config, check handshake/ACL
  securelink2socks check --aead-probe  Compatibility alias for the verified AEAD policy
  securelink2socks export-mihomo [--fragment] [--output file.yaml]
                                    Generate Mihomo routing from current VPN ACL
  securelink2socks probe IPv4:port    Also attempt an ACL-authorized TCP handshake

No environment variables are required. Keep this terminal open; Ctrl-C exits.
State: SECURELINK2SOCKS_HOME or ~/.securelink2socks
Optional callback injection: SL_CALLBACK_URL

Listen override: SECURELINK2SOCKS_LISTEN (127.0.0.1:port only)
Local TCP grants: extra-domains.txt in the state directory (default: *.xmu.edu.cn on TCP 80/443)
SOCKS supports NO AUTH, IPv4/domain TCP CONNECT; unavailable/denied fails closed.
No host TUN, route or DNS changes are made.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

type services struct {
	login func(context.Context, string, bool, string, io.Writer) error
	serve func(context.Context, string, io.Writer, func(context.Context) error) error
}

func run(ctx context.Context, args []string, out io.Writer) error {
	return runWithServices(ctx, args, out, services{login: login, serve: serve})
}

func runWithServices(ctx context.Context, args []string, out io.Writer, svc services) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "help" || args[0] == "-h") {
		_, err := io.WriteString(out, usage)
		return err
	}
	automatic := len(args) == 0
	if automatic {
		args = []string{"serve"}
	}
	var exportOpts exportOptions
	var target netip.AddrPort
	aeadProbe := len(args) == 2 && args[0] == "check" && args[1] == "--aead-probe"
	forceLogin := len(args) == 2 && args[0] == "login" && args[1] == "--force"
	switch args[0] {
	case "export-mihomo":
		var err error
		exportOpts, err = parseExportOptions(args[1:])
		if err != nil {
			return err
		}
	case "login", "check", "serve":
		if len(args) != 1 && !aeadProbe && !forceLogin {
			return errors.New("unexpected arguments; use --help")
		}
	case "probe":
		if len(args) != 2 {
			return errors.New("probe requires IPv4:port")
		}
		var err error
		target, err = netip.ParseAddrPort(args[1])
		if err != nil || !target.Addr().Is4() || target.Port() == 0 {
			return errors.New("probe requires literal IPv4 and nonzero port")
		}
	default:
		return errors.New("unknown command; use --help")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	home, err := storage.Home()
	if err != nil {
		return err
	}
	if args[0] == "export-mihomo" {
		if err := exportOpts.resolve(home); err != nil {
			return err
		}
	}
	callback := os.Getenv("SL_CALLBACK_URL")
	if args[0] == "serve" {
		var reauthenticate func(context.Context) error
		if automatic {
			if err := svc.login(ctx, home, false, callback, out); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			reauthenticate = func(ctx context.Context) error {
				fmt.Fprintln(out, "SecureLink login required. Sign in again in this terminal.")
				// The startup callback, if supplied, may already have been consumed.
				return svc.login(ctx, home, true, "", out)
			}
		}
		return svc.serve(ctx, home, out, reauthenticate)
	}
	if args[0] == "login" {
		return svc.login(ctx, home, forceLogin, callback, out)
	}
	c, err := securelink.New(home)
	if err != nil {
		return err
	}
	if err := authenticate(ctx, c, false, callback, out); err != nil {
		return err
	}
	config, err := c.VPNConfig(ctx)
	if errors.Is(err, securelink.ErrNeedsLogin) {
		if err = c.EnsureSession(ctx, true); err == nil {
			config, err = c.VPNConfig(ctx)
		}
	}
	if err != nil {
		return err
	}
	profile, err := c.Profile(config)
	if err != nil {
		return err
	}
	perform := func(profile securelink.Profile) (tunnel.Report, error) {
		if args[0] == "export-mihomo" {
			return exportMihomo(ctx, profile, exportOpts)
		}
		if aeadProbe {
			return tunnel.CheckAEAD(ctx, profile)
		}
		return tunnel.Check(ctx, profile, target)
	}
	if aeadProbe {
		fmt.Fprintln(out, "AEAD policy: using profile CA + serverAuth verification; no CBC fallback.")
	}
	report, err := perform(profile)
	if errors.Is(err, tunnel.ErrVPNAuthRejected) {
		fmt.Fprintln(out, "VPN authentication rejected; refreshing SecureLink session once...")
		if err = c.EnsureSession(ctx, true); err != nil {
			return err
		}
		config, err = c.VPNConfig(ctx)
		if err != nil {
			return err
		}
		profile, err = c.Profile(config)
		if err != nil {
			return err
		}
		report, err = perform(profile)
	}
	if args[0] == "export-mihomo" {
		if err == nil {
			fmt.Fprintln(out, "Mihomo configuration written to", exportOpts.output)
		}
		return err
	}
	if report.IPv4 != "" || report.Stage != "" {
		if e := json.NewEncoder(out).Encode(report); e != nil {
			return e
		}
	}
	return err
}

func login(ctx context.Context, home string, force bool, callback string, out io.Writer) error {
	c, err := securelink.New(home)
	if err != nil {
		return err
	}
	return authenticate(ctx, c, force, callback, out)
}

type sessionClient interface {
	EnsureSession(context.Context, bool) error
	Login(context.Context, string, securelink.CallbackPrompt) error
}

func authenticate(ctx context.Context, c sessionClient, force bool, callback string, out io.Writer) error {
	var err error
	if callback != "" {
		err = c.Login(ctx, callback, nil)
	} else {
		if force {
			err = securelink.ErrNeedsLogin
		} else {
			err = c.EnsureSession(ctx, false)
		}
		if errors.Is(err, securelink.ErrNeedsLogin) {
			err = c.Login(ctx, "", func(ctx context.Context, loginURL string) (string, error) {
				return prompt(ctx, loginURL, out, os.Stdin)
			})
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "SecureLink session ready.")
	return nil
}

func serve(ctx context.Context, home string, out io.Writer, reauthenticate func(context.Context) error) error {
	localDomains, err := acl.LoadLocalDomains(home)
	if err != nil {
		return err
	}
	address := os.Getenv("SECURELINK2SOCKS_LISTEN")
	if address == "" {
		address = "127.0.0.1:1080"
	}
	listener, err := socks.Listen(address)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "SOCKS5 listening on", listener.Addr().String())
	backend := &gateway.Backend{}
	notify := func(state app.State) {
		fmt.Fprintln(out, "VPN state:", state)
		if state == app.NeedsLogin && reauthenticate == nil {
			fmt.Fprintln(out, "Run securelink2socks login --force in another terminal using the same state directory.")
		}
	}
	supervisor := &app.Supervisor{
		Backend: backend, Connect: app.Connector(home, localDomains, notify), Notify: notify,
		Login: reauthenticate, WaitLogin: app.WaitForLogin(home),
	}
	return serveSOCKS(ctx, listener, supervisor)
}

func serveSOCKS(ctx context.Context, listener net.Listener, supervisor *app.Supervisor) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer cancel()
		done <- supervisor.Run(ctx)
	}()
	err := socks.Serve(ctx, listener, supervisor.Backend)
	cancel()
	if loginErr := <-done; loginErr != nil {
		return loginErr
	}
	return err
}

func prompt(ctx context.Context, loginURL string, out io.Writer, in io.Reader) (string, error) {
	u, err := url.Parse(loginURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("invalid SSO browser URL")
	}
	fmt.Fprintln(out, "Opening SecureLink SSO page...")
	if err = openBrowser(loginURL); err != nil {
		fmt.Fprintln(out, "Open this SSO URL in your browser:", loginURL)
	}
	fmt.Fprintln(out, "Finish authentication in browser.\nPaste final callback URL:")
	fmt.Fprint(out, "> ")
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		s := bufio.NewScanner(in)
		s.Buffer(make([]byte, 4096), 128*1024)
		if s.Scan() {
			ch <- result{line: strings.TrimSpace(s.Text())}
		} else {
			ch <- result{err: errors.New("callback input ended")}
		}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-ch:
		return r.line, r.err
	}
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
