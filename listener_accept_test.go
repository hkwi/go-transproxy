package transproxy

import (
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestListenerGroupStopsCompetingFDRecoveries(t *testing.T) {
	group := NewListenerGroup()
	defer group.Close()
	type result struct {
		attempts int
		err      error
	}
	waiting := make(chan struct{}, 2)
	stopped := make(chan result, 2)
	for _, category := range []string{"HTTP-Proxy", "HTTPS-Proxy"} {
		if err := group.start("127.0.0.1:0", category, func(l *TCPListener) error {
			attempts := 0
			_, err := acceptWithRecovery(l.Addr(), l.category, func() (net.Conn, error) {
				return l.managed.accept(func() (net.Conn, error) {
					attempts++
					return nil, syscall.EMFILE
				})
			}, time.Now, func(time.Duration) bool {
				waiting <- struct{}{}
				return l.waitForRetry(time.Hour)
			})
			stopped <- result{attempts, err}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < cap(waiting); i++ {
		select {
		case <-waiting:
		case <-time.After(time.Second):
			t.Fatal("listener did not enter FD recovery")
		}
	}

	group.StopAccepting()

	for i := 0; i < cap(stopped); i++ {
		select {
		case got := <-stopped:
			if got.attempts != 1 || got.err == nil || !strings.Contains(got.err.Error(), "closed during accept recovery") {
				t.Fatalf("recovery was not canceled: %+v", got)
			}
		case <-time.After(time.Second):
			t.Fatal("listener did not exit FD recovery")
		}
	}
	for _, l := range group.listeners {
		if _, err := l.Accept(); err != errAcceptsStopped {
			t.Fatalf("accept after the shutdown barrier: %v", err)
		}
	}
}

func TestStopAcceptingInterruptsAcceptWithoutClosingSocket(t *testing.T) {
	group := NewListenerGroup()
	defer group.Close()
	socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	l, err := group.manageTCP(socket)
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	entered, paused := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := l.accept(func() (net.Conn, error) {
			close(entered)
			return socket.Accept()
		})
		done <- err
	}()
	<-entered
	go func() {
		group.StopAccepting()
		close(paused)
	}()
	select {
	case <-paused:
	case <-time.After(time.Second):
		t.Fatal("shutdown barrier did not interrupt socket accept")
	}
	select {
	case err := <-done:
		if err != errAcceptsStopped {
			t.Fatalf("interrupted accept: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("socket accept did not return")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := net.Listen("tcp4", addr); err == nil {
		other.Close()
		t.Fatal("serving goroutine closed the socket before redirect cleanup")
	}
	group.Close()
	other, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("socket remained open after final shutdown: %v", err)
	}
	other.Close()
}

func TestStopAcceptingDrainsInFlightSetup(t *testing.T) {
	group := NewListenerGroup()
	socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer group.Close()
	l, err := group.manageTCP(socket)
	if err != nil {
		t.Fatal(err)
	}
	entered, finish, paused := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-finish:
		default:
			close(finish)
		}
	}()
	conn := &acceptTestConn{}
	done := make(chan error, 1)
	go func() {
		_, err := l.accept(func() (net.Conn, error) {
			close(entered)
			<-finish
			return conn, nil
		})
		done <- err
	}()
	<-entered
	go func() {
		group.StopAccepting()
		close(paused)
	}()
	select {
	case <-l.stopping:
	case <-time.After(time.Second):
		t.Fatal("listener did not stop accepting")
	}
	select {
	case <-paused:
		t.Fatal("shutdown barrier finished while setup was still running")
	default:
	}
	close(finish)
	select {
	case <-paused:
		if !conn.closed {
			t.Fatal("stopped listener handed off a connection instead of closing it")
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown barrier did not finish after setup")
	}
	select {
	case err := <-done:
		if err != errAcceptsStopped {
			t.Fatalf("interrupted setup: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("interrupted setup did not return")
	}
}
