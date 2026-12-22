package transproxy

import (
	"fmt"
	"log"
	"net"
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

	var doh dns.Handler
	if s.DNSOverHTTPSEnabled {
		provider, err := secop.NewGDNSProvider(s.Endpoint, &secop.GDNSOptions{Pad: true})
		if err != nil {
			return fmt.Errorf("initialize DNS-over-HTTPS: %v", err)
		}
		doh = dns.HandlerFunc(secop.NewHandler(provider, &secop.HandlerOptions{}).Handle)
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

func (s *DNSProxy) handle(w dns.ResponseWriter, req *dns.Msg, doh dns.Handler) {
	if len(req.Question) == 0 {
		dns.HandleFailed(w, req)
		return
	}
	q := req.Question[0]
	host, _, _ := net.SplitHostPort(w.RemoteAddr().String())
	log.Printf("info: category='DNS-Proxy' remoteAddr='%s' questionName='%s' questionType='%s'", host, q.Name, dns.TypeToString[q.Qtype])

	if s.usePrivateDNS(q.Name, s.PublicDNS != "" || doh != nil) {
		if s.PrivateDNS == "" {
			log.Printf("warn: No private DNS for %s category='DNS-Proxy'", q.Name)
			dns.HandleFailed(w, req)
			return
		}
		client := s.udpClient
		if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			client = s.tcpClient
		}
		forwardDNS(w, req, client, s.PrivateDNS)
	} else if doh != nil {
		doh.ServeDNS(w, req)
	} else {
		forwardDNS(w, req, s.tcpClient, s.PublicDNS)
	}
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

func forwardDNS(w dns.ResponseWriter, req *dns.Msg, client *dns.Client, upstream string) {
	resp, _, err := client.Exchange(req, upstream)
	if err == dns.ErrTruncated && resp != nil && resp.Id == req.Id && resp.Response && resp.Truncated {
		truncated := new(dns.Msg).SetRcode(req, resp.Rcode)
		truncated.Truncated = true
		truncated.RecursionAvailable = resp.RecursionAvailable
		resp, err = truncated, nil
	}
	if err != nil {
		log.Printf("warn: DNS query for %s via %s to %s failed: %v category='DNS-Proxy'", req.Question[0].Name, client.Net, upstream, err)
		dns.HandleFailed(w, req)
		return
	}
	if err := w.WriteMsg(resp); err != nil {
		log.Printf("warn: DNS response for %s failed: %v category='DNS-Proxy'", req.Question[0].Name, err)
	}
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
