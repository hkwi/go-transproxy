package transproxy

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/cybozu-go/transocks"
)

const (
	acceptRetryDelay        = 25 * time.Millisecond
	acceptMaxRetries        = 5
	fdAcceptRecoveryTimeout = 10 * time.Second
	fdAcceptMaxRetryDelay   = time.Second
)

type TCPListener struct {
	net.Listener
	category     string
	closing      chan struct{}
	closeOnce    sync.Once
	proxyClients *proxyClientConnections
	managed      *managedTCPListener
}

type TCPConn struct {
	*net.TCPConn
	OrigAddr     string
	proxyClients *proxyClientConnections
	closeOnce    sync.Once
}

func (c *TCPConn) Close() error {
	err := c.TCPConn.Close()
	if c.proxyClients != nil {
		c.closeOnce.Do(c.proxyClients.closed)
	}
	return err
}

func NewTCPListener(listenAddress string) (*TCPListener, error) {
	return newTCPListener(listenAddress, "TCP-Listener")
}

func newTCPListener(listenAddress, category string) (*TCPListener, error) {
	l, err := net.Listen("tcp", listenAddress)
	if err != nil {
		return nil, err
	}
	return &TCPListener{Listener: l, category: category, closing: make(chan struct{})}, nil
}

func (l *TCPListener) Accept() (net.Conn, error) {
	attempt := l.accept
	if l.managed != nil {
		attempt = func() (net.Conn, error) { return l.managed.accept(l.accept) }
	}
	conn, err := acceptWithRecovery(l.Addr(), l.category, attempt, time.Now, l.waitForRetry)
	if err == nil {
		tc := conn.(*TCPConn)
		log.Printf("debug: OriginalDST: %s localAddr='%s' remoteAddr='%s'", tc.OrigAddr, tc.LocalAddr(), tc.RemoteAddr())
	}
	return conn, err
}

func (l *TCPListener) Close() error {
	l.closeOnce.Do(func() {
		if l.closing != nil {
			close(l.closing)
		}
	})
	if l.managed != nil {
		return l.managed.Close()
	}
	return l.Listener.Close()
}

func (l *TCPListener) waitForRetry(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var stopping <-chan struct{}
	if l.managed != nil {
		stopping = l.managed.stopping
	}
	select {
	case <-l.closing:
		return false
	case <-stopping:
		return false
	case <-timer.C:
		return true
	}
}

type originalDstError struct{ err error }

func (e originalDstError) Error() string {
	return fmt.Sprintf("GetOriginalDST failed: %v", e.err)
}

func (l *TCPListener) accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	tc, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("accepted non-TCP connection")
	}

	orig, err := transocks.GetOriginalDST(tc)
	if err != nil {
		tc.Close()
		return nil, originalDstError{err}
	}

	return l.proxyClients.track(tc, orig.String()), nil
}

func acceptWithRecovery(addr net.Addr, category string, accept func() (net.Conn, error), now func() time.Time, wait func(time.Duration) bool) (net.Conn, error) {
	retries := 0
	var fdSince time.Time
	fdDelay := acceptRetryDelay
	fdRetries := 0
	var fdPhase, fdErrno string
	for {
		conn, err := accept()
		if err == nil {
			if fdRetries != 0 {
				log.Printf("info: category='%s' event=fd_recovered phase=%s errno=%s listener=%q retries=%d elapsedMs=%d",
					category, fdPhase, fdErrno, addr, fdRetries, now().Sub(fdSince)/time.Millisecond)
			}
			if retries != 0 {
				log.Printf("info: Accept recovered on %s after %d retries", addr, retries)
			}
			return conn, nil
		}

		cause := err
		setup, setupFailed := err.(originalDstError)
		if setupFailed {
			cause = setup.err
		}
		if errno := fileLimitErrno(cause); errno != "" {
			phase := "accept"
			if setupFailed {
				phase = "original_destination"
			}
			observed := now()
			if fdRetries == 0 {
				fdSince, fdPhase, fdErrno = observed, phase, errno
				log.Printf("warn: category='%s' event=fd_exhausted phase=%s errno=%s listener=%q recoveryTimeoutMs=%d error=%q",
					category, phase, errno, addr, fdAcceptRecoveryTimeout/time.Millisecond, err)
			}
			elapsed := observed.Sub(fdSince)
			remaining := fdAcceptRecoveryTimeout - elapsed
			if remaining <= 0 {
				return nil, fmt.Errorf("event=fd_recovery_timeout phase=%s errno=%s listener=%q retries=%d elapsedMs=%d: %v",
					phase, errno, addr, fdRetries, elapsed/time.Millisecond, err)
			}
			delay := fdDelay
			if delay > remaining {
				delay = remaining
			}
			if !wait(delay) {
				return nil, fmt.Errorf("listener on %s closed during accept recovery", addr)
			}
			fdRetries++
			fdDelay *= 2
			if fdDelay > fdAcceptMaxRetryDelay {
				fdDelay = fdAcceptMaxRetryDelay
			}
			continue
		}
		if syscallErr, ok := cause.(*os.SyscallError); ok {
			cause = syscallErr.Err
		}
		if temporary, ok := cause.(interface{ Temporary() bool }); ok && temporary.Temporary() {
			if retries == acceptMaxRetries {
				return nil, fmt.Errorf("accept on %s failed after %d retries: %v", addr, retries, err)
			}
			if retries == 0 {
				log.Printf("warn: Temporary accept failure on %s; retrying: %v", addr, err)
			}
			if !wait(acceptRetryDelay << uint(retries)) {
				return nil, fmt.Errorf("listener on %s closed during accept recovery", addr)
			}
			retries++
			continue
		}
		if setupFailed {
			log.Printf("warn: Dropped accepted connection on %s: %v", addr, err)
			continue
		}
		return nil, err
	}
}

func ListenTCP(listenAddress string, handler func(tc *TCPConn)) {
	l, err := NewTCPListener(listenAddress)
	if err != nil {
		log.Fatalf("alert: Error listening for tcp connections - %v", err)
	}
	defer l.Close()
	if err := serveTCP(l, handler); err != nil {
		log.Printf("warn: Error accepting new connection - %v", err)
	}
}

func serveTCP(l *TCPListener, handler func(*TCPConn)) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go func(tc *TCPConn) {
			defer tc.Close()
			handler(tc)
		}(conn.(*TCPConn))
	}
}

type ListenerGroup struct {
	mu           sync.Mutex
	listeners    []*managedTCPListener
	stopping     bool
	closed       bool
	failures     chan error
	proxyClients proxyClientConnections
}

func NewListenerGroup() *ListenerGroup {
	return &ListenerGroup{failures: make(chan error, 1)}
}

func (g *ListenerGroup) Failures() <-chan error {
	return g.failures
}

func (g *ListenerGroup) start(addr, category string, serve func(*TCPListener) error) error {
	l, err := newTCPListener(addr, category)
	if err != nil {
		return fmt.Errorf("%s: listen on %s: %v", category, addr, err)
	}
	l.managed, err = g.manageTCP(l.Listener.(*net.TCPListener))
	if err != nil {
		return fmt.Errorf("%s: %v", category, err)
	}
	if g != nil {
		l.proxyClients = &g.proxyClients
	}
	g.serve(l, category, func() error { return serve(l) })
	return nil
}

func (g *ListenerGroup) StartHTTP(addr, category string, handler http.Handler) error {
	return g.startHTTP(addr, category, handler, false)
}

func (g *ListenerGroup) startHTTP(addr, category string, handler http.Handler, proxy bool) error {
	if addr == "" {
		addr = ":http"
	}
	socket, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("%s: listen on %s: %v", category, addr, err)
	}
	l, err := g.manageTCP(socket.(*net.TCPListener))
	if err != nil {
		return fmt.Errorf("%s: %v", category, err)
	}
	if proxy && g != nil {
		l.proxyClients = &g.proxyClients
	}
	g.serve(l, category, func() error { return http.Serve(l, handler) })
	return nil
}

func (g *ListenerGroup) manageTCP(socket *net.TCPListener) (*managedTCPListener, error) {
	l := &managedTCPListener{TCPListener: socket, stopping: make(chan struct{})}
	if g != nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.stopping || g.closed {
			socket.Close()
			return nil, fmt.Errorf("listener group is stopping")
		}
		g.listeners = append(g.listeners, l)
	}
	return l, nil
}

func (g *ListenerGroup) serve(l net.Listener, category string, serve func() error) {
	log.Printf("info: Started listener on %s category='%s'", l.Addr(), category)
	go func() {
		err := serve()
		l.Close()
		g.reportFailure(fmt.Errorf("%s listener on %s stopped: %v", category, l.Addr(), err))
	}()
}

func (g *ListenerGroup) reportFailure(err error) {
	if g == nil {
		log.Printf("error: %v", err)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.stopping && !g.closed {
		select {
		case g.failures <- err:
		default:
		}
	}
}

// StopAccepting interrupts TCP accepts and waits for their setup to finish without releasing the listening sockets.
func (g *ListenerGroup) StopAccepting() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopping = true
	for _, l := range g.listeners {
		l.stopAccepting()
	}
	for _, l := range g.listeners {
		l.inFlight.Wait()
	}
}

func (g *ListenerGroup) Close() {
	g.mu.Lock()
	g.closed = true
	listeners := g.listeners
	g.listeners = nil
	g.mu.Unlock()
	for _, l := range listeners {
		l.stopAccepting()
		l.TCPListener.Close()
	}
}
