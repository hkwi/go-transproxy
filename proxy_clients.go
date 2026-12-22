package transproxy

import (
	"net"
	"sync"
)

type proxyClientConnections struct {
	mu     sync.Mutex
	active int
	peak   int
}

func (g *ListenerGroup) ProxyClientConnections() (active, peak int) {
	c := &g.proxyClients
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active, c.peak
}

func (c *proxyClientConnections) track(conn *net.TCPConn, origAddr string) *TCPConn {
	if c != nil {
		c.mu.Lock()
		c.active++
		if c.active > c.peak {
			c.peak = c.active
		}
		c.mu.Unlock()
	}
	return &TCPConn{TCPConn: conn, OrigAddr: origAddr, proxyClients: c}
}

func (c *proxyClientConnections) closed() {
	c.mu.Lock()
	c.active--
	c.mu.Unlock()
}

type proxyClientListener struct {
	*net.TCPListener
	clients *proxyClientConnections
}

func (l *proxyClientListener) Accept() (net.Conn, error) {
	conn, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return l.clients.track(conn, ""), nil
}
