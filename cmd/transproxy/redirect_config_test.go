package main

import (
	"bytes"
	"log"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/comail/colog"
)

func TestParseRedirectListenPort(t *testing.T) {
	for addr, want := range map[string]int{":3129": 3129, "127.0.0.1:1": 1, "[::]:65535": 65535, "[::1]:3131": 3131} {
		if got, err := parseRedirectListenPort(addr); err != nil || got != want {
			t.Errorf("parseRedirectListenPort(%q) = %d, %v; want %d", addr, got, err, want)
		}
	}
	for _, addr := range []string{"", "localhost", "::1:3131", ":", ":https", ":0", ":-1", ":65536"} {
		if _, err := parseRedirectListenPort(addr); err == nil {
			t.Errorf("accepted invalid redirection listen address %q", addr)
		}
	}
}

func TestParseTCPDestPorts(t *testing.T) {
	for value, want := range map[string][]int{"": nil, "22, 443,65535": {22, 443, 65535}} {
		if got, err := parseTCPDestPorts(value); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("parseTCPDestPorts(%q) = %v, %v; want %v", value, got, err, want)
		}
	}
	for _, value := range []string{"0", "-1", "65536", "22,", "22,,443", "22,https"} {
		if _, err := parseTCPDestPorts(value); err == nil {
			t.Errorf("accepted invalid destination ports %q", value)
		}
	}
}

func TestRedirectConfigOnlyValidatesUsedPorts(t *testing.T) {
	defer withRedirectTestFlags(t, map[string]string{
		"explicit-proxy-only":    "false",
		"disable-iptables":       "false",
		"http-proxy-listen":      "[::]:3129",
		"https-proxy-listen":     ":3130",
		"tcp-proxy-listen":       ":0",
		"tcp-proxy-dports":       "",
		"dns-proxy-listen":       ":0",
		"public-dns":             "",
		"private-dns":            "",
		"dns-over-https-enabled": "false",
		"dns-over-tcp-disabled":  "false",
		"dns-tcp":                "true",
		"dns-udp":                "true",
	})()
	c, err := redirectConfigFromFlags()
	if err != nil || c == nil || c.HTTPToPort != 3129 || c.TCPToPort != 0 || c.DNSToPort != 0 {
		t.Fatalf("expected HTTP redirect with unused TCP and DNS ports, got %+v (%v)", c, err)
	}
	defer withRedirectTestFlags(t, map[string]string{"public-dns": "192.0.2.53", "tcp-proxy-listen": "[::]:3128"})()
	if _, err := redirectConfigFromFlags(); err == nil || !strings.Contains(err.Error(), "-dns-proxy-listen") {
		t.Fatalf("expected active DNS redirect to reject port zero, got %v", err)
	}
	defer withRedirectTestFlags(t, map[string]string{"dns-proxy-listen": "[::]:3131"})()
	c, err = redirectConfigFromFlags()
	if err != nil || c == nil || c.DNSToPort != 3131 || c.TCPToPort != 3128 || c.PublicDNS != "192.0.2.53" {
		t.Fatalf("expected both DNS and its public upstream redirect ports, got %+v (%v)", c, err)
	}
}

func TestRunProxiesValidatesRedirectPortsBeforeListening(t *testing.T) {
	defer withRedirectTestFlags(t, map[string]string{
		"explicit-proxy-only": "false", "disable-iptables": "false", "tcp-proxy-dports": "22",
		"http-proxy-listen": "localhost", "metrics-listen": "must-not-bind",
	})()
	if err := runProxies(colog.LInfo, nil); err == nil || !strings.Contains(err.Error(), "-http-proxy-listen") {
		t.Fatalf("expected invalid redirect configuration before a bind, got %v", err)
	}
	for _, flag := range []string{"explicit-proxy-only", "disable-iptables"} {
		t.Run(flag, func(t *testing.T) {
			defer withRedirectTestFlags(t, map[string]string{flag: "true"})()
			if c, err := redirectConfigFromFlags(); err != nil || c != nil {
				t.Fatalf("should not parse disabled redirects, got %+v (%v)", c, err)
			}
		})
	}
}

func TestRedirectConfigWarnsWhenDNSInterceptDestinationIsUnused(t *testing.T) {
	const dest = "192.0.2.0/24"
	defer withRedirectTestFlags(t, map[string]string{
		"dns-intercept-destination": dest, "private-dns": "192.0.2.53", "public-dns": "",
		"dns-over-https-enabled": "false", "dns-tcp": "true", "dns-udp": "true",
		"explicit-proxy-only": "false", "disable-iptables": "false",
	})()
	for _, tc := range []struct {
		name, warning string
		flags         map[string]string
	}{
		{name: "active"},
		{name: "unset", flags: map[string]string{"dns-intercept-destination": "", "disable-iptables": "true"}},
		{"explicit only", "-explicit-proxy-only", map[string]string{"explicit-proxy-only": "true"}},
		{"manual rules", "-disable-iptables", map[string]string{"disable-iptables": "true"}},
		{"no upstream", "no DNS upstream", map[string]string{"private-dns": ""}},
		{"no transports", "both DNS transports are disabled", map[string]string{"dns-tcp": "false", "dns-udp": "false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer withRedirectTestFlags(t, tc.flags)()
			var output bytes.Buffer
			log.SetOutput(&output)
			defer log.SetOutput(os.Stderr)
			c, err := redirectConfigFromFlags()
			if err != nil {
				t.Fatal(err)
			}
			if tc.warning == "" {
				if output.Len() != 0 {
					t.Fatalf("unexpected warning: %s", output.String())
				}
				if tc.name == "active" && (c == nil || c.DNSInterceptDestination != dest) {
					t.Fatalf("active destination lost: %+v", c)
				}
				return
			}
			if got := output.String(); !strings.Contains(got, "warn: Ignoring -dns-intercept-destination:") || !strings.Contains(got, tc.warning) {
				t.Fatalf("expected an unused destination warning containing %q, got %s", tc.warning, got)
			}
			if c != nil && c.DNSInterceptDestination != "" {
				t.Fatalf("ignored destination leaked into redirect configuration: %+v", c)
			}
		})
	}
}

func TestRunProxiesValidatesDNSInterceptDestinationBeforeListening(t *testing.T) {
	defer withRedirectTestFlags(t, map[string]string{
		"dns-intercept-destination": "2001:db8::53", "metrics-listen": "must-not-bind",
		"explicit-proxy-only": "false", "disable-iptables": "false", "private-dns": "192.0.2.53",
	})()
	for _, tc := range []struct {
		name  string
		flags map[string]string
	}{
		{name: "active"},
		{"explicit only", map[string]string{"explicit-proxy-only": "true"}},
		{"manual rules", map[string]string{"disable-iptables": "true"}},
		{"no upstream", map[string]string{"private-dns": "", "public-dns": "", "dns-over-https-enabled": "false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer withRedirectTestFlags(t, tc.flags)()
			if err := runProxies(colog.LInfo, nil); err == nil || !strings.Contains(err.Error(), "-dns-intercept-destination:") || !strings.Contains(err.Error(), "IPv4") {
				t.Fatalf("expected invalid DNS interception destination before any bind, got %v", err)
			}
		})
	}
}

func withRedirectTestFlags(t *testing.T, values map[string]string) func() {
	t.Helper()
	original := make(map[string]string)
	restore := func() {
		for name, value := range original {
			if err := fs.Set(name, value); err != nil {
				t.Error(err)
			}
		}
	}
	for name, value := range values {
		original[name] = fs.Lookup(name).Value.String()
		if err := fs.Set(name, value); err != nil {
			restore()
			t.Fatal(err)
		}
	}
	return restore
}
