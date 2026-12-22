package transproxy

import (
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

type acceptTestConn struct {
	net.Conn
	closed bool
}

func (c *acceptTestConn) Close() error {
	c.closed = true
	return nil
}

type acceptTestListener struct {
	net.Listener
	conn net.Conn
}

func (l acceptTestListener) Accept() (net.Conn, error) { return l.conn, nil }

func TestAcceptRecoversFromTemporaryFileLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"accept", &net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.EMFILE)}},
		{"original destination", originalDstError{os.NewSyscallError("fcntl", syscall.EMFILE)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected := new(acceptTestConn)
			attempts := 0
			var delays []time.Duration
			conn, err := acceptWithRecovery(&net.TCPAddr{}, func() (net.Conn, error) {
				attempts++
				if attempts == 1 {
					return nil, tc.err
				}
				return expected, nil
			}, func(delay time.Duration) { delays = append(delays, delay) })
			if attempts != 2 || len(delays) != 1 || delays[0] != acceptRetryDelay || conn != expected || err != nil {
				t.Fatalf("temporary FD failure not recovered: attempts=%d delays=%v conn=%v err=%v", attempts, delays, conn, err)
			}
		})
	}
}

func TestAcceptStopsRetryingPersistentFileLimit(t *testing.T) {
	attempts := 0
	var delays []time.Duration
	conn, err := acceptWithRecovery(&net.TCPAddr{}, func() (net.Conn, error) {
		attempts++
		return nil, &net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.ENFILE)}
	}, func(delay time.Duration) { delays = append(delays, delay) })

	if conn != nil || err == nil || attempts != acceptMaxRetries+1 || len(delays) != acceptMaxRetries {
		t.Fatalf("persistent FD failure not surfaced: attempts=%d delays=%v conn=%v err=%v", attempts, delays, conn, err)
	}
	for i, delay := range delays {
		if delay != acceptRetryDelay<<uint(i) {
			t.Errorf("retry %d had backoff %s", i, delay)
		}
	}
	if temporary, ok := err.(interface{ Temporary() bool }); ok && temporary.Temporary() {
		t.Fatal("net/http would retry this failure after the retry budget")
	}
}

func TestAcceptSkipsFailedOriginalDestinationLookup(t *testing.T) {
	expected := new(acceptTestConn)
	attempts := 0
	conn, err := acceptWithRecovery(&net.TCPAddr{}, func() (net.Conn, error) {
		attempts++
		if attempts == 1 {
			return nil, originalDstError{errors.New("test destination lookup failure")}
		}
		return expected, nil
	}, func(time.Duration) { t.Error("a per-connection error should not delay acceptance") })
	if attempts != 2 || conn != expected || err != nil {
		t.Fatalf("per-connection error stopped listener: attempts=%d conn=%v err=%v", attempts, conn, err)
	}
}

func TestTCPListenerClosesRejectedConnection(t *testing.T) {
	conn := new(acceptTestConn)
	l := &TCPListener{Listener: acceptTestListener{conn: conn}}
	got, err := l.accept()
	if got != nil || err == nil || !conn.closed {
		t.Fatalf("invalid TCP connection not rejected and closed: conn=%v err=%v closed=%t", got, err, conn.closed)
	}
}

func TestListenerGroupReportsServeFailure(t *testing.T) {
	group := NewListenerGroup()
	defer group.Close()
	serveErr := errors.New("test listener failure")
	if err := group.start("127.0.0.1:0", "test-proxy", func(l *TCPListener) error {
		return serveErr
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-group.Failures():
		if got == nil || !strings.Contains(got.Error(), serveErr.Error()) {
			t.Fatalf("unexpected failure: %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("listener failure never reached supervisor")
	}
}

func TestListenerGroupCloseUnblocksAccept(t *testing.T) {
	group := NewListenerGroup()
	defer group.Close()
	stopped := make(chan error, 1)
	if err := group.start("127.0.0.1:0", "test-proxy", func(l *TCPListener) error {
		_, err := l.Accept()
		stopped <- err
		return err
	}); err != nil {
		t.Fatal(err)
	}

	group.Close()
	select {
	case err := <-stopped:
		if err == nil {
			t.Fatal("expected closing the listener to interrupt Accept")
		}
	case <-time.After(time.Second):
		t.Fatal("listener was left open by supervisor shutdown")
	}
}

func TestListenerGroupServesAndSupervisesPlainHTTP(t *testing.T) {
	group := NewListenerGroup()
	defer group.Close()
	if err := group.StartHTTP("127.0.0.1:0", "test-http", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	l := group.listeners[0]
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Get("http://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d", http.StatusNoContent, resp.StatusCode)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case failure := <-group.Failures():
		if !strings.Contains(failure.Error(), "test-http listener on "+l.Addr().String()+" stopped:") {
			t.Fatalf("unexpected listener failure: %v", failure)
		}
	case <-time.After(time.Second):
		t.Fatal("HTTP listener failure never reached the supervisor")
	}
}
