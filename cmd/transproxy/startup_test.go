package main

import (
	"net"
	"strings"
	"testing"

	"github.com/comail/colog"
)

func TestRunProxiesReportsHTTPBindFailure(t *testing.T) {
	defer withProxyTestEnv(t, map[string]string{"http_proxy": "http://test:unused@127.0.0.1:1"})()
	oldExplicit, oldDisableIPTables := *explicitProxyOnly, *disableIPTables
	defer func() { *explicitProxyOnly, *disableIPTables = oldExplicit, oldDisableIPTables }()
	*disableIPTables = true
	for _, addr := range []*string{
		metricsListenAddress, explicitProxyWithAuthListenAddress, explicitProxyListenAddress,
		tcpProxyListenAddress, httpProxyListenAddress, httpsProxyListenAddress, dnsProxyListenAddress,
	} {
		defer func(addr *string, old string) { *addr = old }(addr, *addr)
		*addr = "127.0.0.1:0"
	}
	for _, mode := range []struct {
		name         string
		explicitOnly bool
	}{{"all proxies", false}, {"explicit only", true}} {
		t.Run(mode.name, func(t *testing.T) {
			*explicitProxyOnly = mode.explicitOnly
			for _, tc := range []struct {
				category string
				addr     *string
			}{
				{"Prometheus-Exporter", metricsListenAddress},
				{"Explicit-Proxy(Auth)", explicitProxyWithAuthListenAddress},
				{"Explicit-Proxy(NoAuth)", explicitProxyListenAddress},
			} {
				t.Run(tc.category, func(t *testing.T) {
					occupied, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer occupied.Close()
					old := *tc.addr
					defer func() { *tc.addr = old }()
					*tc.addr = occupied.Addr().String()
					want := tc.category + ": listen on " + *tc.addr
					if err := runProxies(colog.LInfo, nil); err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("expected bind error for %q, got %v", want, err)
					}
				})
			}
		})
	}
}
