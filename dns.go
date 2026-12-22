package transproxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const dnsUpstreamTimeout = 10 * time.Second

type DNSProxy struct {
	DNSProxyConfig
	listeners       []*dnsListener
	forwarding      *dnsForwarding
	upstreamTimeout time.Duration
	doh             *dnsHTTPUpstream
}

type dnsListener struct {
	server   *dns.Server
	stopping chan struct{}
	done     chan struct{}
	failures *ListenerGroup
	failed   sync.Once
}

type DNSProxyConfig struct {
	ListenerFailures    *ListenerGroup
	Enabled             bool
	ListenAddress       string
	EnableUDP           bool
	EnableTCP           bool
	Endpoint            string
	PublicDNS           string
	PrivateDNS          string
	DNSOverHTTPSEnabled bool
	NoProxyDomains      []string
}

func NewDNSProxy(c DNSProxyConfig) *DNSProxy {
	c.PublicDNS = withDNSPort(c.PublicDNS)
	c.PrivateDNS = withDNSPort(c.PrivateDNS)

	return &DNSProxy{
		DNSProxyConfig: c, forwarding: newDNSForwarding(), upstreamTimeout: dnsUpstreamTimeout,
	}
}

func withDNSPort(addr string) string {
	if addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return net.JoinHostPort(addr, "53")
		}
	}
	return addr
}

func (s *DNSProxy) Start() error {
	if !s.Enabled || (!s.EnableUDP && !s.EnableTCP) {
		log.Printf("debug: Disabled category='DNS-Proxy'")
		return nil
	}
	if len(s.listeners) != 0 {
		return fmt.Errorf("DNS proxy already started")
	}
	if s.forwarding == nil || s.forwarding.ctx.Err() != nil {
		s.forwarding = newDNSForwarding()
	}
	forwarding := s.forwarding

	var doh *dnsHTTPUpstream
	if s.DNSOverHTTPSEnabled {
		var err error
		doh, err = newDNSHTTPUpstream(s.Endpoint, s.upstreamTimeout, forwarding)
		if err != nil {
			return fmt.Errorf("initialize DNS-over-HTTPS: %v", err)
		}
		log.Printf("info: Using DNS-over-HTTPS category='DNS-Proxy'")
	} else if s.PublicDNS != "" {
		log.Printf("info: Using public DNS %s category='DNS-Proxy'", s.PublicDNS)
	}
	if s.PrivateDNS != "" {
		log.Printf("info: Using private DNS %s category='DNS-Proxy'", s.PrivateDNS)
	} else if s.PublicDNS == "" && doh == nil {
		return fmt.Errorf("DNS proxy requires an upstream")
	}

	s.doh = doh
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		s.handle(forwarding, w, req, doh)
	})
	for _, transport := range []struct {
		name    string
		enabled bool
	}{{"udp", s.EnableUDP}, {"tcp", s.EnableTCP}} {
		if !transport.enabled {
			continue
		}
		listener, err := startDNSListener(s.ListenAddress, transport.name, s.ListenerFailures, handler)
		if err != nil {
			s.Stop()
			return fmt.Errorf("start %s DNS listener on %s: %v", transport.name, s.ListenAddress, err)
		}
		s.listeners = append(s.listeners, listener)
		log.Printf("info: Started %s listener on %s category='DNS-Proxy'", transport.name, listener.server.Addr)
	}
	return nil
}

func startDNSListener(addr, network string, failures *ListenerGroup, handler dns.Handler) (*dnsListener, error) {
	if addr == "" {
		addr = ":domain"
	}
	ready := make(chan error, 1)
	started := false
	listener := &dnsListener{
		stopping: make(chan struct{}),
		done:     make(chan struct{}),
		failures: failures,
		server: &dns.Server{
			Net: network, Handler: handler, MsgAcceptFunc: acceptProxyDNSMessage,
			NotifyStartedFunc: func() {
				started = true
				ready <- nil
			},
		},
	}
	var socket io.Closer
	switch network {
	case "tcp":
		tcp, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		l, err := failures.manageTCP(tcp.(*net.TCPListener))
		if err != nil {
			return nil, err
		}
		socket = l
		listener.server.Addr = l.Addr().String()
		listener.server.Listener = dnsTCPAcceptor{Listener: l, owner: listener}
	case "udp":
		conn, err := net.ListenPacket(network, addr)
		if err != nil {
			return nil, err
		}
		socket = conn
		listener.server.Addr = conn.LocalAddr().String()
		listener.server.PacketConn = conn
		listener.server.DecorateReader = func(r dns.Reader) dns.Reader {
			return dnsUDPReader{Reader: r, owner: listener}
		}
	default:
		return nil, fmt.Errorf("unsupported DNS transport %q", network)
	}

	go func() {
		defer close(listener.done)
		err := listener.server.ActivateAndServe()
		if !started {
			socket.Close()
			ready <- err
			return
		}
		listener.reportStopped(err)
	}()
	if err := <-ready; err != nil {
		return nil, err
	}
	return listener, nil
}

func acceptProxyDNSMessage(header dns.Header) dns.MsgAcceptAction {
	const (
		responseBit = 1 << 15
		opcodeMask  = 0xf << 11
	)
	if header.Bits&responseBit != 0 || header.Bits&opcodeMask != dns.OpcodeUpdate<<11 {
		return dns.DefaultMsgAcceptFunc(header)
	}
	if header.Qdcount != 1 {
		return dns.MsgReject
	}
	return dns.MsgAccept
}

func (l *dnsListener) observeSocketError(err error) {
	if err == nil {
		return
	}
	if e, ok := err.(net.Error); ok && e.Temporary() {
		return
	}
	l.reportStopped(err)
}

func (l *dnsListener) reportStopped(err error) {
	select {
	case <-l.stopping:
		return
	default:
	}
	l.failed.Do(func() {
		if err == nil {
			err = fmt.Errorf("server returned without shutdown")
		}
		l.failures.reportFailure(fmt.Errorf("%s DNS listener on %s stopped: %v", l.server.Net, l.server.Addr, err))
	})
}

type dnsTCPAcceptor struct {
	net.Listener
	owner *dnsListener
}

func (a dnsTCPAcceptor) Accept() (net.Conn, error) {
	conn, err := a.Listener.Accept()
	a.owner.observeSocketError(err)
	return conn, err
}

type dnsUDPReader struct {
	dns.Reader
	owner *dnsListener
}

func (r dnsUDPReader) ReadUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, *dns.SessionUDP, error) {
	msg, session, err := r.Reader.ReadUDP(conn, timeout)
	r.owner.observeSocketError(err)
	return msg, session, err
}

func (s *DNSProxy) handle(f *dnsForwarding, w dns.ResponseWriter, req *dns.Msg, doh *dnsHTTPUpstream) {
	if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		w = newDNSUDPResponseWriter(w, req)
	}
	observation := newDNSObservation(w, req)
	defer observation.logResponse()

	if f.ctx.Err() != nil {
		observation.failure = "proxy_stopping"
		dns.HandleFailed(observation, req)
		return
	}
	if len(req.Question) == 0 {
		observation.failure = "no_question"
		dns.HandleFailed(observation, req)
		return
	}
	zone := req.Question[0]
	private := s.usePrivateDNS(zone.Name, s.PublicDNS != "" || doh != nil)
	if req.Opcode == dns.OpcodeUpdate {
		if zone.Qtype != dns.TypeSOA || zone.Qclass == 0 || zone.Qclass == dns.ClassANY || zone.Qclass == dns.ClassNONE {
			observation.failure = "invalid_update_zone"
			observation.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeFormatError))
			return
		}
		if !private || s.PrivateDNS == "" {
			observation.failure = "update_requires_private_dns"
			observation.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeRefused))
			return
		}
	}
	if private {
		if s.PrivateDNS == "" {
			observation.failure = "no_private_dns"
			dns.HandleFailed(observation, req)
			return
		}
		network := "udp"
		if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			network = "tcp"
		}
		s.forwardDNS(f, observation, req, network, s.PrivateDNS)
	} else if doh != nil {
		doh.serve(f.ctx, observation, req)
	} else {
		s.forwardDNS(f, observation, req, "tcp", s.PublicDNS)
	}
}

type dnsUDPResponseWriter struct {
	dns.ResponseWriter
	request *dns.Msg
	limit   int
}

func newDNSUDPResponseWriter(w dns.ResponseWriter, req *dns.Msg) dnsUDPResponseWriter {
	const maxIPv4UDPPayload = 65535 - 20 - 8
	limit := dns.MinMsgSize
	if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > limit {
		limit = int(opt.UDPSize())
		if limit > maxIPv4UDPPayload {
			limit = maxIPv4UDPPayload
		}
	}
	return dnsUDPResponseWriter{ResponseWriter: w, request: req, limit: limit}
}

func (w dnsUDPResponseWriter) WriteMsg(msg *dns.Msg) error {
	if msg.Len() > w.limit {
		if msg.IsTsig() != nil {
			return fmt.Errorf("signed DNS response exceeds the %d-byte UDP limit", w.limit)
		}
		msg.Compress = true
		if msg.Len() > w.limit {
			truncated := dns.Msg{MsgHdr: msg.MsgHdr, Question: w.request.Question}
			truncated.Truncated = true
			if opt := w.request.IsEdns0(); opt != nil {
				truncated.SetEdns0(dns.MinMsgSize, opt.Do())
			}
			*msg = truncated
		}
	}
	return w.ResponseWriter.WriteMsg(msg)
}

func (s *DNSProxy) usePrivateDNS(name string, hasPublicUpstream bool) bool {
	return !hasPublicUpstream || matchesNoProxyDomain(s.NoProxyDomains, name)
}

func (s *DNSProxy) forwardDNS(f *dnsForwarding, w *dnsObservation, req *dns.Msg, network, upstream string) {
	w.upstream, w.upstreamTransport = upstream, network
	resp, err := f.exchange(req, network, upstream, s.upstreamTimeout)
	if resp != nil {
		w.upstreamID = dnsID(resp.Id)
	}
	if err != nil {
		w.failure = upstreamFailure(f.ctx, err)
		if resp != nil && resp.Id != req.Id {
			w.failure = "upstream_id_mismatch"
		}
		w.upstreamError = err
		dns.HandleFailed(w, req)
		return
	}
	w.WriteMsg(resp)
}

// StopForwarding prevents new upstream DNS dials without closing the DNS listeners.
func (s *DNSProxy) StopForwarding() {
	if s.forwarding != nil {
		s.forwarding.stop()
	}
	if s.doh != nil {
		s.doh.client.CloseIdleConnections()
	}
}

func (s *DNSProxy) Stop() {
	const shutdownTimeout = 2 * time.Second
	for _, listener := range s.listeners {
		close(listener.stopping)
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		err := listener.server.ShutdownContext(ctx)
		cancel()
		if err != nil {
			log.Printf("error: Shut down %s DNS listener: %v category='DNS-Proxy'", listener.server.Net, err)
		}
	}
	s.listeners = nil
	s.StopForwarding()
	s.doh = nil
}
