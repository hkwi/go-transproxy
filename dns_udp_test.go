package transproxy

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSProxyLimitsUDPResponses(t *testing.T) {
	const name = "sizing.test."
	txt := []string{strings.Repeat("a", 200), strings.Repeat("b", 200), strings.Repeat("c", 200), strings.Repeat("d", 200)}
	upstream, err := startDNSListener("127.0.0.1:0", "tcp", nil, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		resp := new(dns.Msg).SetReply(q)
		resp.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: txt,
		}}
		w.WriteMsg(resp)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer (&DNSProxy{listeners: []*dnsListener{upstream}}).Stop()
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		data := fmt.Sprintf(`%q %q %q %q`, txt[0], txt[1], txt[2], txt[3])
		fmt.Fprintf(w, `{"Status":0,"Question":[{"name":%q,"type":16}],"Answer":[{"name":%q,"type":16,"TTL":60,"data":%q}]}`, name, name, data)
	}))
	defer doh.Close()

	for _, cfg := range []DNSProxyConfig{
		{PublicDNS: testDNSAddress(upstream)},
		{DNSOverHTTPSEnabled: true, Endpoint: doh.URL},
	} {
		upstreamName := "public TCP"
		if cfg.DNSOverHTTPSEnabled {
			upstreamName = "DoH"
		}
		t.Run(upstreamName, func(t *testing.T) {
			cfg.Enabled, cfg.EnableUDP, cfg.EnableTCP = true, true, true
			cfg.ListenAddress = "127.0.0.1:0"
			proxy := NewDNSProxy(cfg)
			if err := proxy.Start(); err != nil {
				t.Fatal(err)
			}
			defer proxy.Stop()
			query := new(dns.Msg).SetQuestion(name, dns.TypeTXT)
			addr := testDNSAddress(proxy.listeners[0])
			for _, tc := range []struct {
				advertised uint16
				limit      int
				truncated  bool
			}{{0, 512, true}, {256, 512, true}, {700, 700, true}, {1024, 1024, false}} {
				q := query.Copy()
				if tc.advertised != 0 {
					q.SetEdns0(tc.advertised, false)
				}
				resp, size := readDNSUDPResponse(t, q, addr)
				if size > tc.limit || resp.Truncated != tc.truncated || resp.Id != q.Id || resp.Rcode != dns.RcodeSuccess {
					t.Fatalf("EDNS size %d: got %d bytes, TC=%t, ID=%d, RCODE=%d", tc.advertised, size, resp.Truncated, resp.Id, resp.Rcode)
				}
				if !tc.truncated && len(resp.Answer) != 1 {
					t.Fatalf("EDNS size %d: expected a full answer", tc.advertised)
				}
				if tc.truncated && tc.advertised != 0 && resp.IsEdns0() == nil {
					t.Fatal("truncated EDNS response omitted the OPT record")
				}
			}
			client := &dns.Client{Net: "tcp", Timeout: testDNSDeadline}
			resp, _, err := client.Exchange(query, testDNSAddress(proxy.listeners[1]))
			if err != nil || resp.Truncated || resp.Id != query.Id || len(resp.Answer) != 1 || resp.Len() <= dns.MinMsgSize {
				t.Fatalf("expected a full response on TCP retry, got %v (%v)", resp, err)
			}
		})
	}
}

func readDNSUDPResponse(t *testing.T, query *dns.Msg, addr string) (*dns.Msg, int) {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, testDNSDeadline)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(testDNSDeadline)); err != nil {
		t.Fatal(err)
	}
	client := &dns.Conn{Conn: conn, UDPSize: dns.DefaultMsgSize}
	if err := client.WriteMsg(query); err != nil {
		t.Fatal(err)
	}
	packet, err := client.ReadMsgHeader(nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(packet); err != nil {
		t.Fatal(err)
	}
	return resp, len(packet)
}
