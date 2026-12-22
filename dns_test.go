package transproxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const testDNSDeadline = 2 * time.Second

func testDNSAddress(l *dnsListener) string {
	if l.server.Listener != nil {
		return l.server.Listener.Addr().String()
	}
	return l.server.PacketConn.LocalAddr().String()
}

func testDNSQuery(id uint16, name string) *dns.Msg {
	q := new(dns.Msg).SetQuestion(name, dns.TypeA)
	q.Id = id
	return q
}

func testDNSAnswer(w dns.ResponseWriter, q *dns.Msg) {
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
		A:   net.IPv4(192, 0, 2, 10),
	}}
	_ = w.WriteMsg(r)
}

func TestDNSProxyPrivateOnlyOnBothTransports(t *testing.T) {
	tcpUpstream, err := startDNSListener("127.0.0.1:0", "tcp", nil, dns.HandlerFunc(testDNSAnswer))
	if err != nil {
		t.Fatal(err)
	}
	defer (&DNSProxy{listeners: []*dnsListener{tcpUpstream}}).Stop()
	upstreamAddr := testDNSAddress(tcpUpstream)
	udpUpstream, err := startDNSListener(upstreamAddr, "udp", nil, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Truncated = true
		_ = w.WriteMsg(r)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer (&DNSProxy{listeners: []*dnsListener{udpUpstream}}).Stop()

	proxy := NewDNSProxy(DNSProxyConfig{
		Enabled: true, EnableUDP: true, EnableTCP: true, ListenAddress: "127.0.0.1:0",
		PrivateDNS: upstreamAddr, NoProxyDomains: []string{"internal.test"},
	})
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	if len(proxy.listeners) != 2 {
		t.Fatalf("expected both listeners, got %d", len(proxy.listeners))
	}

	query := testDNSQuery(1001, "unmatched.test.")
	for _, l := range proxy.listeners {
		client := &dns.Client{Net: l.server.Net, Timeout: testDNSDeadline}
		resp, _, err := client.Exchange(query, testDNSAddress(l))
		switch l.server.Net {
		case "udp":
			if err != nil || resp == nil || !resp.Truncated || resp.Id != query.Id {
				t.Fatalf("expected truncated UDP response with matching ID, got %v (%v)", resp, err)
			}
		case "tcp":
			if err != nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Fatalf("expected TCP answer from private upstream, got %v (%v)", resp, err)
			}
		default:
			t.Fatalf("unexpected listener %s", l.server.Net)
		}
	}
}

func TestDNSListenerTCPIdleConnectionDoesNotBlockQueries(t *testing.T) {
	listener, err := startDNSListener("127.0.0.1:0", "tcp", nil, dns.HandlerFunc(testDNSAnswer))
	if err != nil {
		t.Fatal(err)
	}
	defer (&DNSProxy{listeners: []*dnsListener{listener}}).Stop()
	addr := testDNSAddress(listener)
	idle, err := net.DialTimeout("tcp", addr, testDNSDeadline)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if err := idle.SetReadDeadline(time.Now().Add(2 * testDNSDeadline)); err != nil {
		t.Fatal(err)
	}

	client := &dns.Client{Net: "tcp", Timeout: testDNSDeadline / 2}
	query := testDNSQuery(1001, "parallel.test.")
	resp, _, err := client.Exchange(query, addr)
	if err != nil || resp.Id != query.Id || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected a TCP answer while another connection is idle, got %v (%v)", resp, err)
	}

	var b [1]byte
	if n, err := idle.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("expected server to close the idle connection after its read timeout, got %d bytes (%v)", n, err)
	}
}

func TestDNSProxyForwardsDoHAnswer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "resolver.test." || r.URL.Query().Get("type") != "1" {
			http.Error(w, "unexpected query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"Status":0,"Question":[{"name":"resolver.test.","type":1}],"Answer":[{"name":"resolver.test.","type":1,"TTL":60,"data":"192.0.2.10"}]}`)
	}))
	defer upstream.Close()
	proxy := NewDNSProxy(DNSProxyConfig{
		Enabled: true, EnableUDP: true, ListenAddress: "127.0.0.1:0",
		DNSOverHTTPSEnabled: true, Endpoint: upstream.URL,
	})
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	client := &dns.Client{Net: "udp", Timeout: testDNSDeadline}
	query := testDNSQuery(1001, "resolver.test.")
	resp, _, err := client.Exchange(query, testDNSAddress(proxy.listeners[0]))
	if err != nil || resp.Id != query.Id || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected the DoH answer, got %v (%v)", resp, err)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 10)) {
		t.Fatalf("unexpected DoH answer: %v", resp.Answer[0])
	}
}

func TestDNSProxyPreservesIDsForConcurrentQueries(t *testing.T) {
	arrivals := make(chan uint16, 2)
	release := make(chan struct{})
	upstream, err := startDNSListener("127.0.0.1:0", "tcp", nil, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		arrivals <- q.Id
		select {
		case <-release:
			testDNSAnswer(w, q)
		case <-time.After(testDNSDeadline):
			dns.HandleFailed(w, q)
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer (&DNSProxy{listeners: []*dnsListener{upstream}}).Stop()
	proxy := NewDNSProxy(DNSProxyConfig{
		Enabled: true, EnableUDP: true, ListenAddress: "127.0.0.1:0",
		PublicDNS: testDNSAddress(upstream), NoProxyDomains: []string{""},
	})
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()

	type result struct {
		id   uint16
		resp *dns.Msg
		err  error
	}
	results := make(chan result, 2)
	addr := testDNSAddress(proxy.listeners[0])
	for _, id := range []uint16{1001, 2002} {
		go func(id uint16) {
			client := &dns.Client{Net: "udp", Timeout: testDNSDeadline}
			resp, _, err := client.Exchange(testDNSQuery(id, "parallel.test."), addr)
			results <- result{id, resp, err}
		}(id)
	}

	seen := make(map[uint16]bool)
	for i := 0; i < 2; i++ {
		select {
		case id := <-arrivals:
			seen[id] = true
		case <-time.After(testDNSDeadline):
			t.Fatal("both simultaneous DNS transactions did not reach the upstream")
		}
	}
	if !seen[1001] || !seen[2002] {
		t.Fatalf("upstream received unexpected IDs: %v", seen)
	}
	unblock()
	for i := 0; i < 2; i++ {
		select {
		case r := <-results:
			if r.err != nil || r.resp.Id != r.id || len(r.resp.Answer) != 1 {
				t.Errorf("client ID %d received %v (%v)", r.id, r.resp, r.err)
			}
		case <-time.After(testDNSDeadline):
			t.Fatal("DNS client did not finish")
		}
	}
}

func TestDNSProxyRollsBackUDPWhenTCPBindFails(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	addr := occupied.Addr().String()
	proxy := NewDNSProxy(DNSProxyConfig{
		Enabled: true, EnableUDP: true, EnableTCP: true, ListenAddress: addr,
		PrivateDNS: "127.0.0.1:1",
	})
	defer proxy.Stop()
	if err := proxy.Start(); err == nil || !strings.Contains(err.Error(), "start tcp DNS listener") {
		t.Fatalf("expected TCP bind error, got %v", err)
	}
	conn, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("UDP port retained after startup failed: %v", err)
	}
	conn.Close()
}

func TestNoProxyDomainRoutingConsistentBetweenDNSAndConnections(t *testing.T) {
	domains := []string{"", ".INTERNAL.TEST.", " Corp.Test "}
	proxy := NewDNSProxy(DNSProxyConfig{NoProxyDomains: domains})
	noProxy := NoProxy{Domains: domains}
	for name, want := range map[string]bool{
		"external.test.":     false,
		"internal.test.":     false,
		"HOST.INTERNAL.TEST": true,
		"corp.test":          true,
		"host.corp.test.":    true,
		"notcorp.test.":      false,
	} {
		if got := proxy.usePrivateDNS(name, true); got != want {
			t.Errorf("private DNS route for %q = %t, want %t", name, got, want)
		}
		if got := !useProxy(noProxy, name); got != want {
			t.Errorf("direct connection route for %q = %t, want %t", name, got, want)
		}
	}
}
