package transproxy

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type dnsForwarding struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	dials  sync.WaitGroup
}

func newDNSForwarding() *dnsForwarding {
	ctx, cancel := context.WithCancel(context.Background())
	return &dnsForwarding{ctx: ctx, cancel: cancel}
}

func (f *dnsForwarding) dial(network, addr string, timeout time.Duration) (net.Conn, error) {
	f.mu.Lock()
	if err := f.ctx.Err(); err != nil {
		f.mu.Unlock()
		return nil, err
	}
	f.dials.Add(1)
	f.mu.Unlock()
	defer f.dials.Done()

	dialer := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return dialer.DialContext(f.ctx, network, addr)
}

func (f *dnsForwarding) stop() {
	f.mu.Lock()
	f.cancel()
	f.mu.Unlock()
	f.dials.Wait()
}

func (f *dnsForwarding) exchange(req *dns.Msg, network, addr string, timeout time.Duration) (*dns.Msg, error) {
	raw, err := f.dial(network, addr, timeout)
	if err != nil {
		return nil, err
	}
	defer raw.Close()

	conn := &dns.Conn{Conn: raw}
	if opt := req.IsEdns0(); opt != nil && opt.UDPSize() >= dns.MinMsgSize {
		conn.UDPSize = opt.UDPSize()
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if err := conn.WriteMsg(req); err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	resp, err := conn.ReadMsg()
	if err == nil && resp.Id != req.Id {
		err = dns.ErrId
	}
	return resp, err
}
