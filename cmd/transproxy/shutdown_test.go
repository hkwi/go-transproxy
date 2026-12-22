package main

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestProxyShutdownLogsConnectionCountsBeforeCleanup(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		level   string
	}{
		{"signal", nil, "info:"},
		{"listener failure", errors.New("listener failed event=test_listener_failure"), "error:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sig chan os.Signal
			var failures chan error
			if tc.failure == nil {
				sig = make(chan os.Signal, 1)
				sig <- syscall.SIGTERM
			} else {
				failures = make(chan error, 1)
				failures <- tc.failure
			}
			var output bytes.Buffer
			log.SetOutput(&output)
			defer log.SetOutput(os.Stderr)

			stopped := false
			got := waitForProxyShutdown(sig, failures, func() (int, int) { return 2, 7 }, func() error {
				stopped = true
				lines := strings.Split(strings.TrimSpace(output.String()), "\n")
				if !strings.Contains(lines[len(lines)-1], tc.level+" Proxy servers stopping. event=proxy_shutdown activeProxyClientConnections=2 peakProxyClientConnections=7") {
					t.Errorf("shutdown log before cleanup = %q", lines)
				}
				if tc.failure != nil && (len(lines) != 2 || !strings.Contains(lines[0], tc.failure.Error())) {
					t.Errorf("expected a separate listener error before the shutdown log, got %q", lines)
				}
				return nil
			})
			if !stopped || got != tc.failure {
				t.Fatalf("shutdown = stopped %t, error %v; want stopped, %v", stopped, got, tc.failure)
			}
		})
	}
}

func TestShutdownPreservesListenerAndCleanupErrors(t *testing.T) {
	failures := make(chan error, 1)
	failures <- errors.New("listener failed")
	got := waitForProxyShutdown(nil, failures, func() (int, int) { return 0, 0 }, func() error {
		return errors.New("cleanup failed")
	})
	if got == nil || !strings.Contains(got.Error(), "listener failed") ||
		!strings.Contains(got.Error(), "cleanup failed") {
		t.Fatalf("expected both failures, got %v", got)
	}
}

func TestShutdownRemovesRedirectsBeforeClosingListeners(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"success", nil},
		{"cleanup failure", errors.New("test xtables lock failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var order []string
			err := shutdownProxies(
				func() { order = append(order, "stop-accepting") },
				func() error { order = append(order, "iptables"); return tc.err },
				func() { order = append(order, "listeners") },
				func() { order = append(order, "dns") },
			)
			if got := strings.Join(order, ","); got != "stop-accepting,iptables,listeners,dns" {
				t.Fatalf("shutdown order = %s", got)
			}
			if (tc.err == nil && err != nil) || (tc.err != nil && (err == nil || !strings.Contains(err.Error(), tc.err.Error()))) {
				t.Fatalf("cleanup error = %v, want %v", err, tc.err)
			}
		})
	}
}
