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
		"tcp-proxy-dports", "22", "TCP Proxy dports, as `port1,port2,...`",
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

	// seed the global random number generator, used in secureoperator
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

	log.Printf("info: Start listener on %s category='Prometheus-Exporter'", *metricsListenAddress)
	http.Handle("/metrics", promhttp.Handler())
	go func() {
		http.ListenAndServe(*metricsListenAddress, nil)
	}()

	if *explicitProxyOnly {
		startExplicitProxyOnly(level, exporter)
	} else if err := startAllProxy(level, exporter); err != nil {
		log.Fatalf("alert: Proxy stopped: %v", err)
	}
}

func startExplicitProxyOnly(level colog.Level, e *transproxy.Exporter) {
	startExplicitProxy()

	// serve until exit
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Printf("info: Proxy servers stopping.")
	log.Printf("info: go-transproxy exited.")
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

func startAllProxy(level colog.Level, exporter *transproxy.Exporter) error {
	listeners := transproxy.NewListenerGroup()
	defer listeners.Close()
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

	startExplicitProxy()

	log.Printf("info: All proxy servers started.")

	dnsToPort := toPort(*dnsProxyListenAddress)
	httpToPort := toPort(*httpProxyListenAddress)
	httpsToPort := toPort(*httpsProxyListenAddress)
	tcpToPort := toPort(*tcpProxyListenAddress)
	tcpDPorts := toPorts(*tcpProxyDestPorts)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)

	var t *transproxy.IPTables
	var releaseCleanupFDs func()
	if !*disableIPTables {
		var err error
		releaseCleanupFDs, err = reserveIPTablesCleanupFDs()
		if err != nil {
			return fmt.Errorf("reserve file descriptors for iptables cleanup: %v", err)
		}
		defer releaseCleanupFDs()

		outgoingPublicDNS := dnsProxy.PublicDNS
		if *dnsOverTCPDisabled || dnsProxy.DNSOverHTTPSEnabled {
			outgoingPublicDNS = ""
		}
		t, err = transproxy.NewIPTables(&transproxy.IPTablesConfig{
			DNSToPort:               dnsToPort,
			DNSUDPEnabled:           dnsProxy.Enabled && dnsProxy.EnableUDP,
			DNSTCPEnabled:           dnsProxy.Enabled && dnsProxy.EnableTCP,
			DNSInterceptDestination: *dnsInterceptDestination,
			HTTPToPort:              httpToPort,
			HTTPSToPort:             httpsToPort,
			TCPToPort:               tcpToPort,
			TCPDPorts:               tcpDPorts,
			PublicDNS:               outgoingPublicDNS,
		})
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

	return waitForProxyShutdown(sig, listeners.Failures(), func() error {
		listeners.Close()
		dnsProxy.Stop()
		if t != nil {
			releaseCleanupFDs()
			if err := stopIPTables(t.Stop, 5*time.Second); err != nil {
				return fmt.Errorf("remove iptables rules: %v", err)
			}
			log.Printf("info: iptables rules deleted.")
		}
		return nil
	})
}

func waitForProxyShutdown(sig <-chan os.Signal, failures <-chan error, shutdown func() error) error {
	var failure error
	select {
	case <-sig:
	case failure = <-failures:
		log.Printf("error: %v", failure)
	}
	log.Printf("info: Proxy servers stopping.")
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

func stopIPTables(stop func() error, limit time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- stop() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return fmt.Errorf("cleanup timed out after %s; iptables rules may remain", limit)
	}
}

func startExplicitProxy() {
	explicitProxyWithAuth := transproxy.NewExplicitProxy(
		transproxy.ExplicitProxyConfig{
			ListenAddress:         *explicitProxyWithAuthListenAddress,
			UseProxyAuthorization: true,
		},
	)
	if err := explicitProxyWithAuth.Start(); err != nil {
		log.Fatalf("alert: %s", err.Error())
	}

	explicitProxy := transproxy.NewExplicitProxy(
		transproxy.ExplicitProxyConfig{
			ListenAddress:         *explicitProxyListenAddress,
			UseProxyAuthorization: false,
		},
	)
	if err := explicitProxy.Start(); err != nil {
		log.Fatalf("alert: %s", err.Error())
	}
}

func useDNSProxy() bool {
	if *privateDNS == "" && *publicDNS == "" && *dnsOverHTTPSEnabled == false {
		return false
	}
	return true
}

func toPort(addr string) int {
	array := strings.Split(addr, ":")
	if len(array) != 2 {
		log.Printf("alert: Invalid address, no port: %s", addr)
	}

	i, err := strconv.Atoi(array[1])
	if err != nil {
		log.Printf("alert: Invalid address, the port isn't number: %s", addr)
	}

	if i > 65535 || i < 0 {
		log.Printf("alert: Invalid address, the port must be an integer value in the range 0-65535: %s", addr)
	}

	return i
}

func toPorts(ports string) []int {
	array := strings.Split(ports, ",")

	var p []int

	for _, v := range array {
		i, err := strconv.Atoi(v)
		if err != nil {
			log.Printf("alert: Invalid port, It's not number: %s", ports)
		}

		if i > 65535 || i < 0 {
			log.Printf("alert: Invalid port, It must be an integer value in the range 0-65535: %s", ports)
		}

		p = append(p, i)
	}

	return p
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
