package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"securelink2socks/internal/app"
	"securelink2socks/internal/gateway"
	"securelink2socks/internal/securelink"
)

func TestOfflineCLI(t *testing.T) {
	for _, arg := range []string{"--help", "help", "-h"} {
		var out bytes.Buffer
		if err := run(context.Background(), []string{arg}, &out); err != nil || !strings.Contains(out.String(), "Usage:") {
			t.Fatal("missing help", err)
		}
	}
	for _, args := range [][]string{{"unknown"}, {"serve", "extra"}, {"login", "bad"}, {"probe"}, {"probe", "example.com:443"}, {"probe", "[::1]:443"}, {"probe", "192.0.2.1:0"}} {
		if err := run(context.Background(), args, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestStartupDispatch(t *testing.T) {
	t.Setenv("SECURELINK2SOCKS_E2E", "")
	home := t.TempDir()
	t.Setenv("SECURELINK2SOCKS_HOME", home)
	t.Setenv("SL_CALLBACK_URL", "startup-callback")
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"automatic", nil, []string{"login", "serve", "interactive"}},
		{"serve", []string{"serve"}, []string{"serve"}},
		{"login", []string{"login"}, []string{"login"}},
		{"forced", []string{"login", "--force"}, []string{"force"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			svc := services{
				login: func(ctx context.Context, got string, force bool, callback string, out io.Writer) error {
					if got != home {
						t.Fatal("wrong state directory")
					}
					if force && callback == "" {
						calls = append(calls, "interactive")
						return nil
					}
					if callback != "startup-callback" {
						t.Fatal("startup callback was not passed to login")
					}
					if force {
						calls = append(calls, "force")
					} else {
						calls = append(calls, "login")
					}
					return nil
				},
				serve: func(ctx context.Context, got string, out io.Writer, reauthenticate func(context.Context) error) error {
					if got != home {
						t.Fatal("wrong state directory")
					}
					calls = append(calls, "serve")
					if reauthenticate != nil {
						return reauthenticate(ctx)
					}
					return nil
				},
			}
			if err := runWithServices(context.Background(), tc.args, io.Discard, svc); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("calls %v, want %v", calls, tc.want)
			}
		})
	}
}

func TestAutomaticStartupStopsOnLoginFailureOrCancellation(t *testing.T) {
	t.Setenv("SECURELINK2SOCKS_HOME", t.TempDir())
	failed := errors.New("login failed")
	for _, cancelLogin := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		svc := services{
			login: func(context.Context, string, bool, string, io.Writer) error {
				if cancelLogin {
					cancel()
					return nil
				}
				return failed
			},
			serve: func(context.Context, string, io.Writer, func(context.Context) error) error {
				t.Fatal("service started after failed/canceled login")
				return nil
			},
		}
		err := runWithServices(ctx, nil, io.Discard, svc)
		cancel()
		want := failed
		if cancelLogin {
			want = context.Canceled
		}
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
}

func TestSOCKSStopsWhenInteractiveLoginCannotRecover(t *testing.T) {
	failed := errors.New("login failed")
	for _, tc := range []struct {
		name              string
		loginErr, wantErr error
		wantConnections   int
	}{
		{"failed", failed, failed, 1},
		{"rejected after fresh login", nil, securelink.ErrNeedsLogin, 2},
		{"canceled", context.Canceled, context.Canceled, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			address := listener.Addr().String()
			connections, logins := 0, 0
			supervisor := &app.Supervisor{
				Backend: &gateway.Backend{},
				Connect: func(context.Context) (gateway.Tunnel, error) {
					connections++
					return nil, securelink.ErrNeedsLogin
				},
				Login: func(ctx context.Context) error {
					logins++
					if tc.loginErr == context.Canceled {
						cancel()
						return ctx.Err()
					}
					return tc.loginErr
				},
			}
			if err := serveSOCKS(ctx, listener, supervisor); !errors.Is(err, tc.wantErr) {
				t.Fatalf("service error = %v, want %v", err, tc.wantErr)
			}
			if logins != 1 || connections != tc.wantConnections {
				t.Fatalf("made %d connection attempts and %d browser login attempts", connections, logins)
			}
			if conn, err := net.DialTimeout("tcp4", address, time.Second); err == nil {
				conn.Close()
				t.Fatal("SOCKS still accepts connections after login failure")
			}
		})
	}
}

type fakeSession struct {
	ensureErr       error
	ensured, logged bool
}

func (s *fakeSession) EnsureSession(context.Context, bool) error {
	s.ensured = true
	return s.ensureErr
}
func (s *fakeSession) Login(context.Context, string, securelink.CallbackPrompt) error {
	s.logged = true
	return nil
}

func TestAuthenticationOnlyPromptsWhenNeeded(t *testing.T) {
	offline := errors.New("network unavailable")
	for _, tc := range []struct {
		name                         string
		sessionErr                   error
		force, wantEnsure, wantLogin bool
	}{
		{"cached", nil, false, true, false},
		{"expired", securelink.ErrNeedsLogin, false, true, true},
		{"network failure", offline, false, true, false},
		{"forced", nil, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &fakeSession{ensureErr: tc.sessionErr}
			err := authenticate(context.Background(), s, tc.force, "", io.Discard)
			if tc.sessionErr == offline {
				if !errors.Is(err, offline) {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if s.ensured != tc.wantEnsure || s.logged != tc.wantLogin {
				t.Fatalf("ensure=%v login=%v", s.ensured, s.logged)
			}
		})
	}
}

func TestCanceledCommandsRemainOffline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, args := range [][]string{nil, {"serve"}, {"login"}, {"check"}, {"check", "--aead-probe"}, {"probe", "192.0.2.1:443"}} {
		if err := run(ctx, args, io.Discard); !errors.Is(err, context.Canceled) {
			t.Fatalf("%v: %v", args, err)
		}
	}
}
