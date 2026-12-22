package transproxy

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"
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
}

type DNSProxyConfig struct {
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

	var domains []string
	for _, domain := range c.NoProxyDomains {
		if domain = strings.TrimSpace(domain); domain != "" {
			domains = append(domains, strings.ToLower(dns.Fqdn(domain)))
		}
	}
	c.NoProxyDomains = domains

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
		listener, err := startDNSListener(s.ListenAddress, transport.name, handler)
		if err != nil {
			s.Stop()
			return fmt.Errorf("start %s DNS listener on %s: %v", transport.name, s.ListenAddress, err)
		}
		s.listeners = append(s.listeners, listener)
		log.Printf("info: Started %s listener on %s category='DNS-Proxy'", transport.name, s.ListenAddress)
	}
	return nil
}

func startDNSListener(addr, network string, handler dns.Handler) (*dnsListener, error) {
	ready := make(chan error, 1)
	started := false
	listener := &dnsListener{
		stopping: make(chan struct{}),
		server: &dns.Server{
			Addr: addr, Net: network, Handler: handler,
			NotifyStartedFunc: func() {
				started = true
				ready <- nil
			},
		},
	}
	go func() {
		err := listener.server.ListenAndServe()
		if !started {
			ready <- err
			return
		}
		select {
		case <-listener.stopping:
		default:
			log.Printf("error: %s DNS listener on %s stopped: %v category='DNS-Proxy'", network, addr, err)
		}
	}()
	if err := <-ready; err != nil {
		return nil, err
	}
	return listener, nil
}

func (s *DNSProxy) handle(w dns.ResponseWriter, req *dns.Msg, doh *dnsHTTPUpstream) {
	observation := newDNSObservation(w, req)
	defer observation.logResponse()

	if len(req.Question) == 0 {
		observation.failure = "no_question"
		dns.HandleFailed(observation, req)
		return
	}
	if s.usePrivateDNS(req.Question[0].Name, s.PublicDNS != "" || doh != nil) {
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
	if !hasPublicUpstream {
		return true
	}
	name = strings.ToLower(dns.Fqdn(name))
	for _, domain := range s.NoProxyDomains {
		if strings.HasPrefix(domain, ".") && domain != "." {
			if strings.HasSuffix(name, domain) {
				return true
			}
		} else if dns.IsSubDomain(domain, name) {
			return true
		}
	}
	return false
}

func forwardDNS(w *dnsObservation, req *dns.Msg, client *dns.Client, upstream string) {
	w.upstream, w.upstreamTransport = upstream, client.Net
	resp, _, err := client.Exchange(req, upstream)
	if resp != nil {
		w.upstreamID = dnsID(resp.Id)
	}
	if err == dns.ErrTruncated && resp != nil && resp.Id == req.Id && resp.Response && resp.Truncated {
		truncated := new(dns.Msg).SetRcode(req, resp.Rcode)
		truncated.Truncated = true
		truncated.RecursionAvailable = resp.RecursionAvailable
		resp, err = truncated, nil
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
	for _, listener := range s.listeners {
		close(listener.stopping)
		if err := listener.server.Shutdown(); err != nil {
			log.Printf("error: Shut down %s DNS listener: %v category='DNS-Proxy'", listener.server.Net, err)
		}
	}
	s.listeners = nil
}
