package transproxy

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSListenerReportsFailureBeforeQueriesFinish(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			group := NewListenerGroup()
			defer group.Close()
			arrived, release := make(chan struct{}), make(chan struct{})
			unblock := func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}
			listener, err := startDNSListener("127.0.0.1:0", network, group, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				close(arrived)
				<-release
				testDNSAnswer(w, q)
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer (&DNSProxy{listeners: []*dnsListener{listener}}).Stop()
			defer unblock()
			addr := testDNSAddress(listener)
			conn, err := net.DialTimeout(network, addr, testDNSDeadline)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetWriteDeadline(time.Now().Add(testDNSDeadline)); err != nil {
				t.Fatal(err)
			}
			if err := (&dns.Conn{Conn: conn}).WriteMsg(testDNSQuery(1001, "pending.test.")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-arrived:
			case <-time.After(testDNSDeadline):
				t.Fatal("DNS query did not reach the handler")
			}

			if network == "tcp" {
				err = listener.server.Listener.Close()
			} else {
				err = listener.server.PacketConn.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case failure := <-group.Failures():
				if want := network + " DNS listener on " + addr + " stopped:"; !strings.Contains(failure.Error(), want) {
					t.Fatalf("unexpected listener failure: %v", failure)
				}
			case <-time.After(testDNSDeadline):
				t.Fatal("listener failure was not reported while the DNS query was pending")
			}

			conn.Close()
			unblock()
			waitDNSListenerDone(t, listener)
			assertNoDNSListenerFailure(t, group)
		})
	}
}

func TestDNSProxyStopDoesNotReportListenerFailure(t *testing.T) {
	group := NewListenerGroup()
	defer group.Close()
	proxy := NewDNSProxy(DNSProxyConfig{
		ListenerFailures: group, Enabled: true, ListenAddress: "127.0.0.1:0",
		EnableUDP: true, EnableTCP: true, PublicDNS: "127.0.0.1:1",
	})
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	listeners := proxy.listeners
	proxy.Stop()
	for _, listener := range listeners {
		waitDNSListenerDone(t, listener)
	}
	assertNoDNSListenerFailure(t, group)
}

func waitDNSListenerDone(t *testing.T, listener *dnsListener) {
	t.Helper()
	select {
	case <-listener.done:
	case <-time.After(testDNSDeadline):
		t.Fatal("DNS server did not exit")
	}
}

func assertNoDNSListenerFailure(t *testing.T, group *ListenerGroup) {
	t.Helper()
	select {
	case failure := <-group.Failures():
		t.Fatalf("unexpected listener failure: %v", failure)
	default:
	}
}
