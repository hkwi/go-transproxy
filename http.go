package transproxy

import (
	"fmt"
	"log"
	"net"
	"net/http"

	"github.com/elazarl/goproxy"
)

type HTTPProxy struct {
	HTTPProxyConfig
	exporter *Exporter
}

type HTTPProxyConfig struct {
	Listeners     *ListenerGroup
	ListenAddress string
	NoProxy       NoProxy
	Verbose       bool
}

func NewHTTPProxy(c HTTPProxyConfig, e *Exporter) *HTTPProxy {
	return &HTTPProxy{
		HTTPProxyConfig: c,
		exporter:        e,
	}
}

func (s HTTPProxy) Start() error {
	proxy := goproxy.NewProxyHttpServer()
	proxy.Tr.Proxy = httpProxyFromRule(s.NoProxy)
	proxy.Verbose = s.Verbose

	proxy.NonproxyHandler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		log.Printf("debug: Accept: %s, %s", req.Host, req.URL)
		if req.Host == "" {
			// TODO use origAddr from TCPCon
			fmt.Fprintln(w, "Cannot handle requests without Host header, e.g., HTTP 1.0")
			return
		}

		// Convert to proxy request (abs URL request) for passing goproxy handler
		req.URL.Scheme = "http"
		req.URL.Host = req.Host

		// access logging
		host, _, _ := net.SplitHostPort(req.RemoteAddr)
		log.Printf("info: category='HTTP-Proxy' remoteAddr='%s' method='%s' url='%s'", host, req.Method, req.URL)

		// proxy to real target
		proxy.ServeHTTP(w, req)

		s.exporter.ProxyHttpTotal.With(s.exporter.Nodename).Inc()
	})

	return s.Listeners.start(s.ListenAddress, "HTTP-Proxy", func(l *TCPListener) error {
		return http.Serve(l, proxy)
	})
}
