package transproxy

import (
	"errors"
	"net"
	"sync"
	"time"
)

var errAcceptsStopped = errors.New("listener is no longer accepting connections")

type managedTCPListener struct {
	*net.TCPListener
	proxyClients *proxyClientConnections
	stopping     chan struct{}
	mu           sync.Mutex
	inFlight     sync.WaitGroup
}

func (l *managedTCPListener) Accept() (net.Conn, error) {
	return l.accept(func() (net.Conn, error) {
		conn, err := l.AcceptTCP()
		if err != nil {
			return nil, err
		}
		if l.proxyClients != nil {
			return l.proxyClients.track(conn, ""), nil
		}
		return conn, nil
	})
}

func (l *managedTCPListener) accept(attempt func() (net.Conn, error)) (net.Conn, error) {
	l.mu.Lock()
	select {
	case <-l.stopping:
		l.mu.Unlock()
		return nil, errAcceptsStopped
	default:
	}
	l.inFlight.Add(1)
	l.mu.Unlock()
	defer l.inFlight.Done()

	conn, err := attempt()
	select {
	case <-l.stopping:
		if conn != nil {
			conn.Close()
		}
		return nil, errAcceptsStopped
	default:
		return conn, err
	}
}

func (l *managedTCPListener) stopAccepting() {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-l.stopping:
		return
	default:
		close(l.stopping)
	}
	if err := l.SetDeadline(time.Now()); err != nil {
		l.TCPListener.Close()
	}
}

func (l *managedTCPListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-l.stopping:
		// Serve may call Close before the redirect rules have been removed.
		return nil
	default:
		return l.TCPListener.Close()
	}
}
