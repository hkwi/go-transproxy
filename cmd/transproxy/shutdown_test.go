package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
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

func TestStopIPTablesDoesNotWaitIndefinitely(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)
	err := stopIPTables(func() error {
		<-unblock
		return nil
	}, 10*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "cleanup timed out") {
		t.Fatalf("expected cleanup timeout, got %v", err)
	}
}
