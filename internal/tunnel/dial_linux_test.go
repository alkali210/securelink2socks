package tunnel

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDialWSL2TCPAdvertisesReducedMSS(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	client, err := dialWSL2TCP(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	raw, err := peer.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mss int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		mss, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	if mss <= 0 || mss > 1200 {
		t.Fatalf("peer sends segments of up to %d bytes; want at most 1200", mss)
	}
}
