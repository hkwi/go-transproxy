package main

import (
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/comail/colog"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	transproxy "github.com/wadahiro/go-transproxy"
)

func orPanic(err error) {
	if err != nil {
		panic(err)
	}
}

var (
	fs       = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	loglevel = fs.String(
		"loglevel",
		"info",
		"Log level, one of: debug, info, warn, error, fatal, panic",
	)

	privateDNS = fs.String("private-dns", "",
		"Private DNS address for no_proxy targets (IP[:port])")

	publicDNS = fs.String("public-dns", "",
		"Public DNS address (IP[:port]) Note: Your proxy needs to support CONNECT method to the Public DNS port, and the public DNS needs to support TCP")

	tcpProxyDestPorts = fs.String(
		"tcp-proxy-dports", "22", "TCP Proxy dports, as `port1,port2,...` (empty disables the incoming TCP redirect)",
	)

	tcpProxyListenAddress = fs.String(
		"tcp-proxy-listen", ":3128", "TCP Proxy listen address, as `[host]:port`",
	)

	httpProxyListenAddress = fs.String(
		"http-proxy-listen", ":3129", "HTTP Proxy listen address, as `[host]:port`",
	)

	httpsProxyListenAddress = fs.String(
		"https-proxy-listen", ":3130", "HTTPS Proxy listen address, as `[host]:port`",
	)

	dnsProxyListenAddress = fs.String(
		"dns-proxy-listen", ":3131", "DNS Proxy listen address, as `[host]:port`",
	)

	explicitProxyListenAddress = fs.String(
		"explicit-proxy-listen", ":3132", "Explicit Proxy listen address for HTTP/HTTPS, as `[host]:port` Note: This proxy doesn't use authentication info of the `http_proxy` and `https_proxy` environment variables",
	)

	explicitProxyWithAuthListenAddress = fs.String(
		"explicit-proxy-with-auth-listen", ":3133", "Explicit Proxy with auth listen address for HTTP/HTTPS, as `[host]:port` Note: This proxy uses authentication info of the `http_proxy` and `https_proxy` environment variables",
	)

	metricsListenAddress = fs.String(
		"metrics-listen", ":3134", "hoge",
	)

	explicitProxyOnly = fs.Bool(
		"explicit-proxy-only", false, "Boot Explicit Proxies only",
	)

	dnsOverTCPDisabled = fs.Bool(
		"dns-over-tcp-disabled", false, "Disable DNS-over-TCP for querying to public DNS")

	dnsOverHTTPSEnabled = fs.Bool(
		"dns-over-https-enabled", false, "Use DNS-over-HTTPS service as public DNS")

	dnsOverHTTPSEndpoint = fs.String(
		"dns-over-https-endpoint",
		"https://dns.google.com/resolve",
		"DNS-over-HTTPS endpoint URL",
	)

	dnsEnableTCP            = fs.Bool("dns-tcp", true, "DNS Listen on TCP")
	dnsEnableUDP            = fs.Bool("dns-udp", true, "DNS Listen on UDP")
	dnsInterceptDestination = fs.String("dns-intercept-destination", "", "IPv4 address or CIDR for automatic DNS redirection (empty matches all destinations)")
	disableIPTables         = fs.Bool("disable-iptables", false, "Disable automatic iptables configuration")
)

func main() {
	fs.Usage = func() {
		_, exe := filepath.Split(os.Args[0])
		fmt.Fprint(os.Stderr, "go-transproxy.\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n\n  %s [options]\n\nOptions:\n\n", exe)
		fs.PrintDefaults()
	}
	fs.Parse(os.Args[1:])

	rand.Seed(time.Now().UTC().UnixNano())

	// setup logger
	colog.SetDefaultLevel(colog.LDebug)
	colog.SetMinLevel(colog.LInfo)
	level, err := colog.ParseLevel(*loglevel)
	if err != nil {
		log.Fatalf("alert: Invalid log level: %s", err.Error())
	}
	colog.SetMinLevel(level)
	colog.SetFormatter(&colog.StdFormatter{
		Colors: true,
		Flag:   log.Ldate | log.Ltime | log.Lmicroseconds,
	})
	colog.ParseFields(true)
	colog.Register()

	if err := normalizeProxyEnvironment(); err != nil {
		log.Fatalf("alert: Configure proxy environment: %v", err)
	}

	exporter, err := transproxy.NewExporter()
	if err != nil {
		panic(err)
	}
	prometheus.MustRegister(exporter)

	if err := runProxies(level, exporter); err != nil {
		log.Fatalf("alert: Proxy stopped: %v", err)
	}
}

func runProxies(level colog.Level, exporter *transproxy.Exporter) error {
	redirects, err := redirectConfigFromFlags()
	if err != nil {
		return err
	}
	listeners := transproxy.NewListenerGroup()
	defer listeners.Close()
	metrics := http.NewServeMux()
	metrics.Handle("/metrics", promhttp.Handler())
	if err := listeners.StartHTTP(*metricsListenAddress, "Prometheus-Exporter", metrics); err != nil {
		return err
	}
	if err := startExplicitProxy(listeners); err != nil {
		return err
	}
	if !*explicitProxyOnly {
		return startAllProxy(level, exporter, listeners, redirects)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	return waitForProxyShutdown(sig, listeners.Failures(), listeners.ProxyClientConnections, func() error {
		listeners.Close()
		return nil
	})
}

func normalizeProxyEnvironment() error {
	for _, lower := range []string{"http_proxy", "https_proxy", "no_proxy"} {
		upper := strings.ToUpper(lower)
		lowValue, upValue := os.Getenv(lower), os.Getenv(upper)
		if lowValue == upValue {
			continue
		}
		target, value := upper, lowValue
		if lowValue == "" {
			if lower == "http_proxy" && os.Getenv("REQUEST_METHOD") != "" {
				return fmt.Errorf("refusing to use %s in a CGI environment", upper)
			}
			target, value = lower, upValue
		} else if upValue != "" {
			log.Printf("warn: Conflicting proxy variables; using %s instead of %s", lower, upper)
		}
		if err := os.Setenv(target, value); err != nil {
			return fmt.Errorf("set %s: %v", target, err)
		}
	}
	return nil
}

func startAllProxy(level colog.Level, exporter *transproxy.Exporter, listeners *transproxy.ListenerGroup, redirects *transproxy.IPTablesConfig) error {
	np := parseNoProxy(os.Getenv("no_proxy"))
	// start servers
	tcpProxy := transproxy.NewTCPProxy(
		transproxy.TCPProxyConfig{
			Listeners:     listeners,
			ListenAddress: *tcpProxyListenAddress,
			NoProxy:       np,
		},
	)
	if err := tcpProxy.Start(); err != nil {
		return err
	}

	dnsProxy := transproxy.NewDNSProxy(
		transproxy.DNSProxyConfig{
			ListenerFailures:    listeners,
			Enabled:             useDNSProxy(),
			ListenAddress:       *dnsProxyListenAddress,
			EnableUDP:           *dnsEnableUDP,
			EnableTCP:           *dnsEnableTCP,
			Endpoint:            *dnsOverHTTPSEndpoint,
			PublicDNS:           *publicDNS,
			PrivateDNS:          *privateDNS,
			DNSOverHTTPSEnabled: *dnsOverHTTPSEnabled,
			NoProxyDomains:      np.Domains,
		},
	)
	if err := dnsProxy.Start(); err != nil {
		return err
	}
	defer dnsProxy.Stop()

	httpProxy := transproxy.NewHTTPProxy(
		transproxy.HTTPProxyConfig{
			Listeners:     listeners,
			ListenAddress: *httpProxyListenAddress,
			NoProxy:       np,
			Verbose:       level == colog.LDebug,
		},
		exporter,
	)
	if err := httpProxy.Start(); err != nil {
		return err
	}

	httpsProxy := transproxy.NewHTTPSProxy(
		transproxy.HTTPSProxyConfig{
			Listeners:     listeners,
			ListenAddress: *httpsProxyListenAddress,
			NoProxy:       np,
		},
		exporter,
	)
	if err := httpsProxy.Start(); err != nil {
		return err
	}

	log.Printf("info: All proxy servers started.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)

	var t *transproxy.IPTables
	var releaseCleanupFDs func()
	if redirects != nil {
		var err error
		releaseCleanupFDs, err = reserveIPTablesCleanupFDs()
		if err != nil {
			return fmt.Errorf("reserve file descriptors for iptables cleanup: %v", err)
		}
		defer releaseCleanupFDs()

		t, err = transproxy.NewIPTables(redirects)
		if err != nil {
			return fmt.Errorf("initialize iptables: %v", err)
		}
		if err := t.Start(); err != nil {
			return fmt.Errorf("install iptables rules: %v", err)
		}
		log.Printf(`info: iptables rules inserted as follows.
---
%s
---`, t.Show())
	}

	var removeRedirects func() error
	if t != nil {
		removeRedirects = func() error {
			return t.StopWithFDRecovery(func() {
				dnsProxy.StopForwarding()
				listeners.StopAccepting()
				releaseCleanupFDs()
			})
		}
	}
	return waitForProxyShutdown(sig, listeners.Failures(), listeners.ProxyClientConnections, func() error {
		return shutdownProxies(removeRedirects, listeners.Close, dnsProxy.Stop)
	})
}

func waitForProxyShutdown(sig <-chan os.Signal, failures <-chan error, connectionCounts func() (int, int), shutdown func() error) error {
	var failure error
	select {
	case <-sig:
	case failure = <-failures:
	}
	active, peak := connectionCounts()
	level := "info"
	if failure != nil {
		log.Printf("error: %v", failure)
		level = "error"
	}
	log.Printf("%s: Proxy servers stopping. event=proxy_shutdown activeProxyClientConnections=%d peakProxyClientConnections=%d", level, active, peak)
	if err := shutdown(); err != nil {
		if failure != nil {
			return fmt.Errorf("%v; shutdown: %v", failure, err)
		}
		return err
	}
	return failure
}

func reserveIPTablesCleanupFDs() (func(), error) {
	const reserveSize = 8
	var files []*os.File
	release := func() {
		for _, file := range files {
			file.Close()
		}
		files = nil
	}
	for i := 0; i < reserveSize; i++ {
		file, err := os.Open(os.DevNull)
		if err != nil {
			release()
			return nil, err
		}
		files = append(files, file)
	}
	return release, nil
}

func shutdownProxies(removeRedirects func() error, closeListeners, stopDNS func()) error {
	var err error
	if removeRedirects != nil {
		err = removeRedirects()
		if err != nil {
			err = fmt.Errorf("remove iptables rules: %v", err)
		} else {
			log.Printf("info: iptables rules deleted.")
		}
	}
	closeListeners()
	stopDNS()
	return err
}

func startExplicitProxy(listeners *transproxy.ListenerGroup) error {
	for _, config := range []transproxy.ExplicitProxyConfig{
		{Listeners: listeners, ListenAddress: *explicitProxyWithAuthListenAddress, UseProxyAuthorization: true},
		{Listeners: listeners, ListenAddress: *explicitProxyListenAddress},
	} {
		if err := transproxy.NewExplicitProxy(config).Start(); err != nil {
			return err
		}
	}
	return nil
}

func useDNSProxy() bool {
	if *privateDNS == "" && *publicDNS == "" && *dnsOverHTTPSEnabled == false {
		return false
	}
	return true
}

func redirectConfigFromFlags() (*transproxy.IPTablesConfig, error) {
	dnsEnabled := useDNSProxy()
	dest, err := dnsInterceptDestinationFromFlags(dnsEnabled)
	if err != nil {
		return nil, err
	}
	if *explicitProxyOnly || *disableIPTables {
		return nil, nil
	}
	tcpDPorts, err := parseTCPDestPorts(*tcpProxyDestPorts)
	if err != nil {
		return nil, fmt.Errorf("-tcp-proxy-dports: %v", err)
	}
	c := &transproxy.IPTablesConfig{
		DNSUDPEnabled:           dnsEnabled && *dnsEnableUDP,
		DNSTCPEnabled:           dnsEnabled && *dnsEnableTCP,
		DNSInterceptDestination: dest,
		TCPDPorts:               tcpDPorts,
	}
	redirectDNS := c.DNSUDPEnabled || c.DNSTCPEnabled
	if redirectDNS && !*dnsOverTCPDisabled && !*dnsOverHTTPSEnabled {
		c.PublicDNS = *publicDNS
	}
	for _, entry := range []struct {
		flag    string
		addr    string
		port    *int
		enabled bool
	}{
		{"-http-proxy-listen", *httpProxyListenAddress, &c.HTTPToPort, true},
		{"-https-proxy-listen", *httpsProxyListenAddress, &c.HTTPSToPort, true},
		{"-tcp-proxy-listen", *tcpProxyListenAddress, &c.TCPToPort, len(c.TCPDPorts) > 0 || c.PublicDNS != ""},
		{"-dns-proxy-listen", *dnsProxyListenAddress, &c.DNSToPort, redirectDNS},
	} {
		if !entry.enabled {
			continue
		}
		port, err := parseRedirectListenPort(entry.addr)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", entry.flag, err)
		}
		*entry.port = port
	}
	return c, nil
}

func dnsInterceptDestinationFromFlags(dnsEnabled bool) (string, error) {
	const flag = "-dns-intercept-destination"
	dest := *dnsInterceptDestination
	if dest == "" {
		return "", nil
	}
	if err := transproxy.ValidateDNSInterceptDestination(dest); err != nil {
		return "", fmt.Errorf("%s: %v", flag, err)
	}
	var reason string
	switch {
	case *explicitProxyOnly:
		reason = "-explicit-proxy-only is set"
	case *disableIPTables:
		reason = "-disable-iptables is set"
	case !dnsEnabled:
		reason = "no DNS upstream is configured"
	case !*dnsEnableTCP && !*dnsEnableUDP:
		reason = "both DNS transports are disabled"
	default:
		return dest, nil
	}
	log.Printf("warn: Ignoring %s: %s", flag, reason)
	return "", nil
}

func parseRedirectListenPort(addr string) (int, error) {
	_, value, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	port, err := parseRedirectPort(value)
	if err != nil {
		return 0, fmt.Errorf("address %q: %v", addr, err)
	}
	return port, nil
}

func parseTCPDestPorts(value string) ([]int, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var ports []int
	for _, part := range strings.Split(value, ",") {
		port, err := parseRedirectPort(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		ports = append(ports, port)
	}
	return ports, nil
}

func parseRedirectPort(value string) (int, error) {
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("expected a numeric port in 1-65535, got %q", value)
	}
	return int(port), nil
}

func parseNoProxy(noProxy string) transproxy.NoProxy {
	p := strings.Split(noProxy, ",")

	var ipArray []string
	var cidrArray []*net.IPNet
	var domainArray []string

	for _, v := range p {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		ip := net.ParseIP(v)
		if ip != nil {
			ipArray = append(ipArray, v)
			continue
		}

		_, ipnet, err := net.ParseCIDR(v)
		if err == nil {
			cidrArray = append(cidrArray, ipnet)
			continue
		}

		domainArray = append(domainArray, v)
	}

	return transproxy.NoProxy{
		IPs:     ipArray,
		CIDRs:   cidrArray,
		Domains: domainArray,
	}
}
