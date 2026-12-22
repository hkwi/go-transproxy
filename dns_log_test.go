package transproxy

import (
	"bytes"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type capturedDNSReply struct {
	dns.ResponseWriter
	msg *dns.Msg
	err error
}

func (w *capturedDNSReply) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345}
}

func (w *capturedDNSReply) WriteMsg(msg *dns.Msg) error {
	w.msg = msg
	return w.err
}

func captureDNSLog() (*bytes.Buffer, func()) {
	var output bytes.Buffer
	log.SetOutput(&output)
	return &output, func() { log.SetOutput(os.Stderr) }
}

func checkDNSLog(t *testing.T, output *bytes.Buffer, level string, fields ...string) {
	t.Helper()
	for _, line := range strings.Split(output.String(), "\n") {
		if !strings.Contains(line, "event=dns_response") {
			continue
		}
		for _, field := range append(fields, level+": category=") {
			if !strings.Contains(line, field) {
				t.Errorf("response log is missing %q: %s", field, line)
			}
		}
		return
	}
	t.Errorf("missing DNS response log in %q", output.String())
}

func TestDNSResponseLogResults(t *testing.T) {
	for _, tc := range []struct {
		name, result, rcode, level string
		change                     func(*dns.Msg, *capturedDNSReply)
	}{
		{"answer", "ok", "NOERROR", "info", nil},
		{"empty", "empty_answer", "NOERROR", "info", func(m *dns.Msg, _ *capturedDNSReply) { m.Answer = nil }},
		{"negative", "nxdomain", "NXDOMAIN", "info", func(m *dns.Msg, _ *capturedDNSReply) { m.Rcode = dns.RcodeNameError }},
		{"upstream servfail", "upstream_rcode", "SERVFAIL", "warn", func(m *dns.Msg, _ *capturedDNSReply) { m.Rcode = dns.RcodeServerFailure }},
		{"truncated", "truncated", "NOERROR", "info", func(m *dns.Msg, _ *capturedDNSReply) { m.Truncated = true }},
		{"wrong ID", "response_id_mismatch", "NOERROR", "warn", func(m *dns.Msg, _ *capturedDNSReply) { m.Id = 2002 }},
		{"query instead of reply", "invalid_response", "NOERROR", "warn", func(m *dns.Msg, _ *capturedDNSReply) { m.Response = false }},
		{"write failure", "write_error", "NOERROR", "warn", func(_ *dns.Msg, w *capturedDNSReply) { w.err = errors.New("test write failure") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, restore := captureDNSLog()
			defer restore()
			req := testDNSQuery(1001, "example.test.")
			w := &capturedDNSReply{}
			observation := newDNSObservation(w, req)
			testDNSAnswer(w, req)
			if tc.change != nil {
				tc.change(w.msg, w)
			}
			if err := observation.WriteMsg(w.msg); err != w.err {
				t.Fatalf("WriteMsg returned %v, want %v", err, w.err)
			}
			observation.logResponse()
			checkDNSLog(t, output, tc.level, "result="+tc.result, "rcode="+tc.rcode,
				"requestID=1001", `questionName="example.test."`, `transport="udp"`, "elapsedMs=")
			queryLine := strings.SplitN(output.String(), "\n", 2)[0]
			if !strings.Contains(queryLine, "event=dns_request") || !strings.Contains(queryLine, "requestID=1001") {
				t.Errorf("query log cannot be correlated with the response: %q", queryLine)
			}
			if strings.Contains(output.String(), "192.0.2.10") {
				t.Error("answer record was included in DNS logs")
			}
		})
	}
}

func TestDNSLogDistinguishesUpstreamFailures(t *testing.T) {
	upstream, err := startDNSListener("127.0.0.1:0", "udp", nil, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		switch q.Question[0].Name {
		case "servfail.test.":
			dns.HandleFailed(w, q)
		case "wrong-id.test.":
			resp := new(dns.Msg).SetReply(q)
			resp.Id = 2002
			_ = w.WriteMsg(resp)
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer (&DNSProxy{listeners: []*dnsListener{upstream}}).Stop()
	addr := testDNSAddress(upstream)
	proxy := NewDNSProxy(DNSProxyConfig{PrivateDNS: addr})

	for _, tc := range []struct {
		name, result, upstreamID string
	}{
		{"servfail.test.", "upstream_rcode", "1001"},
		{"timeout.test.", "upstream_timeout", "none"},
		{"wrong-id.test.", "upstream_id_mismatch", "2002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, restore := captureDNSLog()
			defer restore()
			if tc.result == "upstream_timeout" {
				proxy.upstreamTimeout = 100 * time.Millisecond
			} else {
				proxy.upstreamTimeout = testDNSDeadline
			}
			req := testDNSQuery(1001, tc.name)
			w := &capturedDNSReply{}
			proxy.handle(proxy.forwarding, w, req, nil)
			if w.msg == nil || w.msg.Id != 1001 || w.msg.Rcode != dns.RcodeServerFailure {
				t.Fatalf("expected SERVFAIL for original transaction, got %v", w.msg)
			}
			checkDNSLog(t, output, "warn", "result="+tc.result, "upstreamID="+tc.upstreamID,
				"rcode=SERVFAIL", "responseID=1001", `upstreamTransport="udp"`, `upstream="`+addr+`"`)
		})
	}
}

func TestDNSResponseLogDoHFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	proxy := NewDNSProxy(DNSProxyConfig{})
	upstream, err := newDNSHTTPUpstream(server.URL, testDNSDeadline, proxy.forwarding)
	if err != nil {
		t.Fatal(err)
	}
	output, restore := captureDNSLog()
	defer restore()
	proxy.handle(proxy.forwarding, &capturedDNSReply{}, testDNSQuery(1001, "doh.test."), upstream)
	checkDNSLog(t, output, "warn", "result=upstream_error", "rcode=SERVFAIL",
		`upstream="`+upstream.endpoint.Host+`"`, `upstreamTransport="http"`, `upstreamError="DoH HTTP status 503"`)
}
