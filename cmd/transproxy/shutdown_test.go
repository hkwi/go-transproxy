package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestListenerFailureRunsCleanupAndRemainsAFailure(t *testing.T) {
	failures := make(chan error, 1)
	failure := errors.New("listener failed")
	failures <- failure
	stopped := false

	got := waitForProxyShutdown(nil, failures, func() error {
		stopped = true
		return nil
	})
	if !stopped || got != failure {
		t.Fatalf("listener failure did not shut down with an error: stopped=%t, error=%v", stopped, got)
	}
}

func TestSignalUsesSuccessfulShutdown(t *testing.T) {
	sig := make(chan os.Signal, 1)
	sig <- syscall.SIGTERM
	stopped := false
	got := waitForProxyShutdown(sig, nil, func() error {
		stopped = true
		return nil
	})
	if !stopped || got != nil {
		t.Fatalf("signal did not shut down cleanly: stopped=%t, error=%v", stopped, got)
	}
}

func TestShutdownPreservesListenerAndCleanupErrors(t *testing.T) {
	failures := make(chan error, 1)
	failures <- errors.New("listener failed")
	got := waitForProxyShutdown(nil, failures, func() error {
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
				func() error { order = append(order, "iptables"); return tc.err },
				func() { order = append(order, "listeners") },
				func() { order = append(order, "dns") },
			)
			if got := strings.Join(order, ","); got != "iptables,listeners,dns" {
				t.Fatalf("shutdown order = %s", got)
			}
			if (tc.err == nil && err != nil) || (tc.err != nil && (err == nil || !strings.Contains(err.Error(), tc.err.Error()))) {
				t.Fatalf("cleanup error = %v, want %v", err, tc.err)
			}
		})
	}
}
