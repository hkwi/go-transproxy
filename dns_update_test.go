package transproxy

import (
	"testing"

	"github.com/miekg/dns"
)

func TestDNSProxyRoutesUpdatesOnlyToPrivateDNS(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			privateRequests := make(chan *dns.Msg, 4)
			publicRequests := make(chan *dns.Msg, 4)
			upstream := func(network string, received chan<- *dns.Msg) *dnsListener {
				t.Helper()
				l, err := startDNSListener("127.0.0.1:0", network, nil, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					select {
					case received <- req:
					default:
					}
					w.WriteMsg(new(dns.Msg).SetReply(req))
				}))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup((&DNSProxy{listeners: []*dnsListener{l}}).Stop)
				return l
			}
			private := upstream(network, privateRequests)
			public := upstream("tcp", publicRequests)
			proxy := NewDNSProxy(DNSProxyConfig{
				Enabled: true, EnableUDP: network == "udp", EnableTCP: network == "tcp",
				ListenAddress: "127.0.0.1:0", PrivateDNS: testDNSAddress(private), PublicDNS: testDNSAddress(public),
				NoProxyDomains: []string{"internal.test"},
			})
			if err := proxy.Start(); err != nil {
				t.Fatal(err)
			}
			defer proxy.Stop()
			client := &dns.Client{Net: network, Timeout: testDNSDeadline}
			exchange := func(q *dns.Msg, wantRcode int) {
				t.Helper()
				resp, _, err := client.Exchange(q, testDNSAddress(proxy.listeners[0]))
				if err != nil || !resp.Response || resp.Id != q.Id || resp.Opcode != q.Opcode || resp.Rcode != wantRcode {
					t.Fatalf("exchange: want %s, got %v (%v)", dns.RcodeToString[wantRcode], resp, err)
				}
			}

			update := new(dns.Msg).SetUpdate("internal.test.")
			update.NameUsed([]dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: "fixture-a.internal.test."}},
				&dns.A{Hdr: dns.RR_Header{Name: "fixture-b.internal.test."}},
			})
			exchange(update, dns.RcodeSuccess)
			select {
			case req := <-privateRequests:
				if req.Opcode != dns.OpcodeUpdate || req.Question[0] != update.Question[0] || len(req.Answer) != 2 {
					t.Fatalf("private upstream received %v", req)
				}
			default:
				t.Fatal("private upstream did not receive the update")
			}

			exchange(new(dns.Msg).SetUpdate("external.test."), dns.RcodeRefused)
			badZone := update.Copy()
			badZone.Question[0].Qtype = dns.TypeA
			exchange(badZone, dns.RcodeFormatError)
			if len(publicRequests) != 0 || len(privateRequests) != 0 {
				t.Fatal("a refused update was forwarded")
			}
			exchange(new(dns.Msg).SetQuestion("external.test.", dns.TypeA), dns.RcodeSuccess)
			if len(publicRequests) != 1 {
				t.Fatal("normal public query was not forwarded")
			}
		})
	}
}
