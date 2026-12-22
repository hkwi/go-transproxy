package transproxy

import (
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestProxyClientConnectionPeak(t *testing.T) {
	group := NewListenerGroup()
	defer group.Close()
	type hijackResult struct {
		conn net.Conn
		err  error
	}
	hijacked := make(chan hijackResult, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		hijacked <- hijackResult{conn, err}
	})
	for _, name := range []string{"proxy-a", "proxy-b"} {
		if err := group.startHTTP("127.0.0.1:0", name, handler, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := group.StartHTTP("127.0.0.1:0", "metrics", handler); err != nil {
		t.Fatal(err)
	}
	open := func(listener int) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", group.listeners[listener].Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case result := <-hijacked:
			if result.err != nil {
				t.Fatal(result.err)
			}
			t.Cleanup(func() { result.conn.Close() })
			return result.conn
		case <-time.After(time.Second):
			t.Fatal("handler did not hijack connection")
			return nil
		}
	}
	check := func(wantActive, wantPeak int) {
		t.Helper()
		active, peak := group.ProxyClientConnections()
		if active != wantActive || peak != wantPeak {
			t.Fatalf("active, peak = %d, %d; want %d, %d", active, peak, wantActive, wantPeak)
		}
	}

	check(0, 0)
	open(2) // Metrics sockets must not affect the proxy counts.
	check(0, 0)
	a := open(0)
	b := open(1)
	check(2, 2)
	if err := a.(*TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	check(2, 2)
	a.Close()
	a.Close()
	check(1, 2)
	b.Close()
	check(0, 2)
	open(0).Close()
	check(0, 2)
}
