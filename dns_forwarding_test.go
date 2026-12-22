package transproxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestStopForwardingKeepsDNSUDPListenerBound(t *testing.T) {
	for _, viaDoH := range []bool{false, true} {
		name := "DNS"
		if viaDoH {
			name = "DoH"
		}
		t.Run(name, func(t *testing.T) {
			requests := make(chan struct{}, 2)
			c := DNSProxyConfig{Enabled: true, EnableUDP: true, ListenAddress: "127.0.0.1:0"}
			if viaDoH {
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests <- struct{}{}
					fmt.Fprintf(w, `{"Status":0,"Question":[{"name":%q,"type":1}]}`, r.URL.Query().Get("name"))
				}))
				defer upstream.Close()
				c.Endpoint, c.DNSOverHTTPSEnabled = upstream.URL, true
			} else {
				upstream, err := startDNSListener("127.0.0.1:0", "udp", nil, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
					requests <- struct{}{}
					testDNSAnswer(w, req)
				}))
				if err != nil {
					t.Fatal(err)
				}
				defer (&DNSProxy{listeners: []*dnsListener{upstream}}).Stop()
				c.PrivateDNS = testDNSAddress(upstream)
			}
			proxy := NewDNSProxy(c)
			if err := proxy.Start(); err != nil {
				t.Fatal(err)
			}
			defer proxy.Stop()
			addr := testDNSAddress(proxy.listeners[0])
			client := &dns.Client{Net: "udp", Timeout: testDNSDeadline}
			exchange := func(name string, want int) {
				t.Helper()
				q := new(dns.Msg).SetQuestion(name, dns.TypeA)
				resp, _, err := client.Exchange(q, addr)
				if err != nil || !resp.Response || resp.Id != q.Id || resp.Rcode != want {
					t.Fatalf("expected RCODE=%d, got %v (%v)", want, resp, err)
				}
			}
			exchange("before-stop.test.", dns.RcodeSuccess)
			if len(requests) != 1 {
				t.Fatal("normal query did not reach the upstream")
			}
			proxy.StopForwarding()
			exchange("after-stop.test.", dns.RcodeServerFailure)
			if len(requests) != 1 {
				t.Fatal("shutdown query was forwarded")
			}
			if viaDoH {
				dial := proxy.doh.client.Transport.(*http.Transport).DialContext
				conn, err := dial(context.Background(), "tcp", proxy.doh.endpoint.Host)
				if conn != nil {
					conn.Close()
				}
				if err != context.Canceled {
					t.Fatalf("DoH transport could still dial after stop: %v", err)
				}
			}
		})
	}
}

func TestStopForwardingCancelsDoHOverHTTP2(t *testing.T) {
	started := make(chan int, 1)
	canceled := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		started <- req.ProtoMajor
		select {
		case <-req.Context().Done():
			close(canceled)
		case <-time.After(testDNSDeadline):
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	proxy := NewDNSProxy(DNSProxyConfig{})
	upstream, err := newDNSHTTPUpstream(server.URL, dnsUpstreamTimeout, proxy.forwarding)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.client.CloseIdleConnections()
	upstream.client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	done := make(chan *dns.Msg, 1)
	go func() {
		w := &capturedDNSReply{}
		proxy.handle(proxy.forwarding, w, testDNSQuery(1001, "stop.test."), upstream)
		done <- w.msg
	}()
	select {
	case version := <-started:
		if version != 2 {
			t.Errorf("DoH upstream HTTP version = %d, want 2", version)
		}
	case <-time.After(testDNSDeadline):
		t.Fatal("DoH request did not reach the local server")
	}
	proxy.StopForwarding()
	select {
	case resp := <-done:
		if resp == nil || !resp.Response || resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("canceled DNS reply = %v", resp)
		}
	case <-time.After(testDNSDeadline):
		t.Fatal("DoH request did not return after forwarding stopped")
	}
	select {
	case <-canceled:
	case <-time.After(testDNSDeadline):
		t.Fatal("DoH HTTP request was not canceled")
	}
}
