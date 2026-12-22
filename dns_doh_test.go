package transproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDoHNegativeAndUnmatchedResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body, result, level string
		rcode                     int
	}{
		{"NXDOMAIN", `{"Status":3,"Question":[{"name":"resolver.test.","type":1}]}`, "nxdomain", "info", dns.RcodeNameError},
		{"SERVFAIL", `{"Status":2,"Question":[{"name":"resolver.test.","type":1}]}`, "upstream_rcode", "warn", dns.RcodeServerFailure},
		{"unmatched question", `{"Status":0,"Question":[{"name":"other.test.","type":1}]}`, "invalid_response", "warn", dns.RcodeServerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, tc.body)
			}))
			defer server.Close()
			proxy := NewDNSProxy(DNSProxyConfig{})
			upstream, err := newDNSHTTPUpstream(server.URL, testDNSDeadline, proxy.forwarding)
			if err != nil {
				t.Fatal(err)
			}
			output, restore := captureDNSLog()
			defer restore()
			req := testDNSQuery(1001, "resolver.test.")
			w := &capturedDNSReply{}
			proxy.handle(proxy.forwarding, w, req, upstream)
			if w.msg == nil || !w.msg.Response || w.msg.Id != req.Id || w.msg.Rcode != tc.rcode {
				t.Fatalf("unexpected DoH reply: %v", w.msg)
			}
			checkDNSLog(t, output, tc.level, "result="+tc.result)
		})
	}
}

func TestDoHTimeoutCancelsResponseBody(t *testing.T) {
	canceled := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-req.Context().Done():
			close(canceled)
		case <-time.After(testDNSDeadline):
		}
	}))
	defer server.Close()
	proxy := NewDNSProxy(DNSProxyConfig{})
	upstream, err := newDNSHTTPUpstream(server.URL, 200*time.Millisecond, proxy.forwarding)
	if err != nil {
		t.Fatal(err)
	}
	upstream.client.Transport = server.Client().Transport
	output, restore := captureDNSLog()
	defer restore()
	w := &capturedDNSReply{}
	proxy.handle(proxy.forwarding, w, testDNSQuery(1001, "resolver.test."), upstream)
	if w.msg == nil || !w.msg.Response || w.msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got %v", w.msg)
	}
	checkDNSLog(t, output, "warn", "result=upstream_timeout", "rcode=SERVFAIL")
	select {
	case <-canceled:
	case <-time.After(testDNSDeadline):
		t.Fatal("HTTP request was not canceled")
	}
}
