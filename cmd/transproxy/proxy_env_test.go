package main

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

var proxyTestKeys = []string{
	"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY",
	"REQUEST_METHOD", "TRANSPROXY_TEST_PROXY_ENV",
}

func withProxyTestEnv(t *testing.T, values map[string]string) func() {
	t.Helper()
	original := make(map[string]string)
	for _, key := range proxyTestKeys {
		if value, ok := os.LookupEnv(key); ok {
			original[key] = value
		}
	}
	restore := func() {
		for _, key := range proxyTestKeys {
			if value, ok := original[key]; ok {
				_ = os.Setenv(key, value)
			} else {
				_ = os.Unsetenv(key)
			}
		}
	}
	for _, key := range proxyTestKeys {
		var err error
		if value, ok := values[key]; ok {
			err = os.Setenv(key, value)
		} else {
			err = os.Unsetenv(key)
		}
		if err != nil {
			restore()
			t.Fatal(err)
		}
	}
	return restore
}

func TestNormalizeProxyEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values map[string]string
		want   string
		warn   bool
	}{
		{name: "unset"},
		{name: "lower only", values: map[string]string{"http_proxy": "lower.invalid"}, want: "lower.invalid"},
		{name: "upper only", values: map[string]string{"HTTP_PROXY": "upper.invalid"}, want: "upper.invalid"},
		{name: "empty lower", values: map[string]string{"http_proxy": "", "HTTP_PROXY": "upper.invalid"}, want: "upper.invalid"},
		{name: "same values", values: map[string]string{"http_proxy": "same.invalid", "HTTP_PROXY": "same.invalid"}, want: "same.invalid"},
		{name: "different values", values: map[string]string{
			"http_proxy": "http://user:lower-test-secret@lower.invalid",
			"HTTP_PROXY": "http://user:upper-test-secret@upper.invalid",
		}, want: "http://user:lower-test-secret@lower.invalid", warn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer withProxyTestEnv(t, tc.values)()
			var output bytes.Buffer
			log.SetOutput(&output)
			defer log.SetOutput(os.Stderr)
			if err := normalizeProxyEnvironment(); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"http_proxy", "HTTP_PROXY"} {
				if got := os.Getenv(key); got != tc.want {
					t.Errorf("%s = %q, want %q", key, got, tc.want)
				}
			}
			message := output.String()
			if got := strings.Contains(message, "using http_proxy instead of HTTP_PROXY"); got != tc.warn {
				t.Errorf("unexpected conflict log: %q", message)
			}
			if strings.Contains(message, "test-secret") {
				t.Error("proxy credentials leaked into log")
			}
		})
	}
}

func TestNormalizeProxyEnvironmentDoesNotPromoteCGIHTTPProxy(t *testing.T) {
	defer withProxyTestEnv(t, map[string]string{
		"REQUEST_METHOD": "GET",
		"HTTP_PROXY":     "http://unused.invalid",
	})()
	err := normalizeProxyEnvironment()
	if err == nil || !strings.Contains(err.Error(), "refusing to use HTTP_PROXY in a CGI environment") {
		t.Fatalf("expected CGI guard, got %v", err)
	}
	if _, found := os.LookupEnv("http_proxy"); found {
		t.Fatal("uppercase HTTP_PROXY was promoted in a CGI environment")
	}
}

func TestNormalizedEnvironmentControlsGoHTTPProxy(t *testing.T) {
	if os.Getenv("TRANSPROXY_TEST_PROXY_ENV") == "" {
		defer withProxyTestEnv(t, map[string]string{
			"TRANSPROXY_TEST_PROXY_ENV": "child",
			"http_proxy":                "http://http-lower.invalid",
			"HTTP_PROXY":                "http://http-upper.invalid",
			"https_proxy":               "http://https-lower.invalid",
			"HTTPS_PROXY":               "http://https-upper.invalid",
			"no_proxy":                  "skip-lower.invalid",
			"NO_PROXY":                  "skip-upper.invalid",
		})()
		cmd := exec.Command(os.Args[0], "-test.run=^TestNormalizedEnvironmentControlsGoHTTPProxy$")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child proxy lookup failed: %v\n%s", err, output)
		}
		return
	}

	if err := normalizeProxyEnvironment(); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{
		"http://external.invalid":    "http-lower.invalid",
		"https://external.invalid":   "https-lower.invalid",
		"http://skip-upper.invalid":  "http-lower.invalid",
		"https://skip-lower.invalid": "",
		"http://skip-lower.invalid":  "",
		"https://skip-upper.invalid": "https-lower.invalid",
	} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := http.ProxyFromEnvironment(req)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if proxy != nil {
			got = proxy.Host
		}
		if got != want {
			t.Errorf("proxy for %s = %q, want %q", target, got, want)
		}
	}
}

func TestParseNoProxyIgnoresEmptyEntries(t *testing.T) {
	for _, value := range []string{"", " , "} {
		if got := parseNoProxy(value); len(got.Domains) != 0 {
			t.Errorf("blank NO_PROXY entries were interpreted as domains: %v", got.Domains)
		}
	}
}
