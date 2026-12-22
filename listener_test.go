package transproxy

import (
	"bytes"
	"errors"
	"log"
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
		phase string
		err   error
	}{
		{"accept", &net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.EMFILE)}},
		{"original_destination", originalDstError{&net.OpError{Op: "file", Err: os.NewSyscallError("fcntl", syscall.EMFILE)}}},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			var output bytes.Buffer
			log.SetOutput(&output)
			defer log.SetOutput(os.Stderr)
			expected := new(acceptTestConn)
			start := time.Unix(1, 0)
			now := start
			var delays []time.Duration
			conn, err := acceptWithRecovery(&net.TCPAddr{}, "test-proxy", func() (net.Conn, error) {
				if now.Sub(start) < 2*time.Second {
					return nil, tc.err
				}
				return expected, nil
			}, func() time.Time { return now }, func(delay time.Duration) bool {
				delays = append(delays, delay)
				now = now.Add(delay)
				return true
			})
			if len(delays) <= acceptMaxRetries || delays[0] != acceptRetryDelay || conn != expected || err != nil {
				t.Fatalf("temporary FD failure not recovered: delays=%v conn=%v err=%v", delays, conn, err)
			}
			for _, delay := range delays {
				if delay > fdAcceptMaxRetryDelay {
					t.Fatalf("uncapped retry delay: %s", delay)
				}
			}
			for _, event := range []string{"fd_exhausted", "fd_recovered"} {
				if want := "event=" + event + " phase=" + tc.phase + " errno=EMFILE"; strings.Count(output.String(), want) != 1 {
					t.Errorf("expected one %q event, got %s", want, output.String())
				}
			}
		})
	}
}

func TestAcceptStopsRetryingPersistentFileLimit(t *testing.T) {
	start := time.Unix(1, 0)
	now := start
	conn, err := acceptWithRecovery(&net.TCPAddr{}, "test-proxy", func() (net.Conn, error) {
		return nil, &net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.ENFILE)}
	}, func() time.Time { return now }, func(delay time.Duration) bool {
		if delay <= 0 || delay > fdAcceptMaxRetryDelay {
			t.Fatalf("unexpected wait %s", delay)
		}
		now = now.Add(delay)
		return true
	})

	if conn != nil || err == nil || now.Sub(start) != fdAcceptRecoveryTimeout ||
		!strings.Contains(err.Error(), "event=fd_recovery_timeout phase=accept errno=ENFILE") {
		t.Fatalf("persistent FD failure not surfaced: elapsed=%s conn=%v err=%v", now.Sub(start), conn, err)
	}
	if temporary, ok := err.(interface{ Temporary() bool }); ok && temporary.Temporary() {
		t.Fatal("net/http would retry this failure after the retry budget")
	}
}

func TestAcceptKeepsRetryBudgetForOtherTemporaryErrors(t *testing.T) {
	retries := 0
	_, err := acceptWithRecovery(&net.TCPAddr{}, "test-proxy", func() (net.Conn, error) {
		return nil, &net.OpError{Op: "accept", Err: syscall.ECONNABORTED}
	}, time.Now, func(delay time.Duration) bool {
		if delay != acceptRetryDelay<<uint(retries) {
			t.Errorf("retry %d had backoff %s", retries, delay)
		}
		retries++
		return true
	})
	if err == nil || retries != acceptMaxRetries || strings.Contains(err.Error(), "fd_recovery_timeout") {
		t.Fatalf("unexpected non-FD retry result: retries=%d, err=%v", retries, err)
	}
}

func TestTCPListenerCloseCancelsFDRecovery(t *testing.T) {
	l, err := NewTCPListener("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	waiting := make(chan struct{})
	stopped := make(chan error, 1)
	go func() {
		_, err := acceptWithRecovery(l.Addr(), "test-proxy", func() (net.Conn, error) {
			return nil, syscall.EMFILE
		}, time.Now, func(time.Duration) bool {
			close(waiting)
			return l.waitForRetry(time.Hour)
		})
		stopped <- err
	}()
	select {
	case <-waiting:
	case <-time.After(time.Second):
		t.Fatal("FD recovery did not begin")
	}
	l.Close()
	select {
	case err := <-stopped:
		if err == nil || !strings.Contains(err.Error(), "closed during accept recovery") {
			t.Fatalf("unexpected error after closing listener: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener was left waiting for FD recovery after close")
	}
}

func TestUpstreamDialLogsFileLimitSeparately(t *testing.T) {
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)
	logUpstreamDialFailure("warn", "HTTPS-Proxy", &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)})
	logUpstreamDialFailure("warn", "HTTPS-Proxy", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED})
	if got := output.String(); strings.Count(got, "Failed to connect to destination") != 2 ||
		strings.Count(got, "event=fd_exhausted") != 1 || !strings.Contains(got, "phase=upstream_dial errno=EMFILE") {
		t.Fatalf("unexpected upstream dial logs: %s", got)
	}
}

func TestAcceptSkipsFailedOriginalDestinationLookup(t *testing.T) {
	expected := new(acceptTestConn)
	attempts := 0
	conn, err := acceptWithRecovery(&net.TCPAddr{}, "test-proxy", func() (net.Conn, error) {
		attempts++
		if attempts == 1 {
			return nil, originalDstError{errors.New("test destination lookup failure")}
		}
		return expected, nil
	}, time.Now, func(time.Duration) bool { t.Error("a per-connection error should not delay acceptance"); return false })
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
