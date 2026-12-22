package transproxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"sync"
	"time"

	secop "github.com/fardog/secureoperator"
	"github.com/miekg/dns"
)

type DNSProxy struct {
	DNSProxyConfig
	listeners []*dnsListener
	udpClient *dns.Client
	tcpClient *dns.Client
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
		DNSProxyConfig: c,
		udpClient:      &dns.Client{Net: "udp", Timeout: 10 * time.Second},
		tcpClient:      &dns.Client{Net: "tcp", Timeout: 10 * time.Second},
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

	var doh *dnsHTTPUpstream
	if s.DNSOverHTTPSEnabled {
		endpoint, err := url.Parse(s.Endpoint)
		if err != nil {
			return fmt.Errorf("invalid DNS-over-HTTPS endpoint URL")
		}
		provider, err := secop.NewGDNSProvider(s.Endpoint, &secop.GDNSOptions{Pad: true})
		if err != nil {
			return fmt.Errorf("initialize DNS-over-HTTPS: %v", err)
		}
		doh = &dnsHTTPUpstream{host: endpoint.Host, provider: provider}
		log.Printf("info: Using DNS-over-HTTPS category='DNS-Proxy'")
	} else if s.PublicDNS != "" {
		log.Printf("info: Using public DNS %s category='DNS-Proxy'", s.PublicDNS)
	}
	if s.PrivateDNS != "" {
		log.Printf("info: Using private DNS %s category='DNS-Proxy'", s.PrivateDNS)
	} else if s.PublicDNS == "" && doh == nil {
		return fmt.Errorf("DNS proxy requires an upstream")
	}

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		s.handle(w, req, doh)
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
		l, err := net.Listen(network, addr)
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

func (s *DNSProxy) handle(w dns.ResponseWriter, req *dns.Msg, doh *dnsHTTPUpstream) {
	if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		w = newDNSUDPResponseWriter(w, req)
	}
	observation := newDNSObservation(w, req)
	defer observation.logResponse()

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
		client := s.udpClient
		if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			client = s.tcpClient
		}
		forwardDNS(observation, req, client, s.PrivateDNS)
	} else if doh != nil {
		doh.serve(observation, req)
	} else {
		forwardDNS(observation, req, s.tcpClient, s.PublicDNS)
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

type dnsHTTPUpstream struct {
	host     string
	provider secop.Provider
}

func (u *dnsHTTPUpstream) serve(w *dnsObservation, req *dns.Msg) {
	w.upstream, w.upstreamTransport = u.host, "https"
	provider := observedDoHProvider{Provider: u.provider, observation: w}
	secop.NewHandler(provider, &secop.HandlerOptions{}).Handle(w, req)
}

type observedDoHProvider struct {
	secop.Provider
	observation *dnsObservation
}

func (p observedDoHProvider) Query(q secop.DNSQuestion) (*secop.DNSResponse, error) {
	resp, err := p.Provider.Query(q)
	if err != nil {
		p.observation.failure = upstreamFailure(err)
	}
	return resp, err
}

func (s *DNSProxy) usePrivateDNS(name string, hasPublicUpstream bool) bool {
	return !hasPublicUpstream || matchesNoProxyDomain(s.NoProxyDomains, name)
}

func forwardDNS(w *dnsObservation, req *dns.Msg, client *dns.Client, upstream string) {
	w.upstream, w.upstreamTransport = upstream, client.Net
	resp, _, err := client.Exchange(req, upstream)
	if resp != nil {
		w.upstreamID = dnsID(resp.Id)
	}
	if err != nil {
		w.failure = upstreamFailure(err)
		if resp != nil && resp.Id != req.Id {
			w.failure = "upstream_id_mismatch"
		}
		w.upstreamError = err
		dns.HandleFailed(w, req)
		return
	}
	w.WriteMsg(resp)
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
}
