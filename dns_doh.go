package transproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type dnsHTTPUpstream struct {
	endpoint *url.URL
	client   *http.Client
}

func newDNSHTTPUpstream(endpoint string, timeout time.Duration, forwarding *dnsForwarding) (*dnsHTTPUpstream, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint URL")
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, fmt.Errorf("expected an HTTP(S) URL with a host")
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return forwarding.dial(network, addr, timeout)
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &dnsHTTPUpstream{endpoint: u, client: &http.Client{Timeout: timeout, Transport: transport}}, nil
}

func (u *dnsHTTPUpstream) serve(ctx context.Context, w *dnsObservation, req *dns.Msg) {
	w.upstream, w.upstreamTransport = u.endpoint.Host, u.endpoint.Scheme
	q := req.Question[0]
	if req.Opcode != dns.OpcodeQuery || q.Qclass != dns.ClassINET {
		w.failure = "unsupported_doh_question"
		w.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeNotImplemented))
		return
	}

	body, err := u.query(ctx, q)
	if err != nil {
		w.failure, w.upstreamError = upstreamFailure(ctx, err), err
		dns.HandleFailed(w, req)
		return
	}
	resp, err := decodeDoHResponse(body, req)
	if err != nil {
		w.failure, w.upstreamError = "invalid_response", err
		dns.HandleFailed(w, req)
		return
	}
	w.WriteMsg(resp)
}

func (u *dnsHTTPUpstream) query(ctx context.Context, q dns.Question) ([]byte, error) {
	endpoint := *u.endpoint
	params := endpoint.Query()
	qtype := strconv.Itoa(int(q.Qtype))
	params.Set("name", q.Name)
	params.Set("type", qtype)
	params.Set("edns_client_subnet", "0.0.0.0/0")
	// Preserve Google's JSON request padding and client subnet settings.
	const padTarget = 259
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var pad strings.Builder
	for n := len(q.Name) + len(qtype); n < padTarget; n++ {
		pad.WriteByte(alphabet[rand.Intn(len(alphabet))])
	}
	params.Set("random_padding", pad.String())
	endpoint.RawQuery = params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client.Do(req)
	if e, ok := err.(*url.Error); ok {
		err = e.Err
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP status %d", resp.StatusCode)
	}
	const maxDoHBody = 1 << 20
	body, err := ioutil.ReadAll(io.LimitReader(resp.Body, maxDoHBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDoHBody {
		return nil, fmt.Errorf("DoH response exceeds %d bytes", maxDoHBody)
	}
	return body, nil
}

type dohRecord struct {
	Name string
	Type uint16
	TTL  uint32
	Data string
}

func decodeDoHResponse(body []byte, req *dns.Msg) (*dns.Msg, error) {
	var reply struct {
		Status   *int
		TC       bool
		RA       bool
		AD       bool
		CD       bool
		Question []struct {
			Name string
			Type uint16
		}
		Answer     []dohRecord
		Authority  []dohRecord
		Additional []dohRecord
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, fmt.Errorf("decode DoH response: %v", err)
	}
	if reply.Status == nil || *reply.Status < 0 || *reply.Status > 15 {
		return nil, fmt.Errorf("invalid DoH response status")
	}
	q := req.Question[0]
	if len(reply.Question) != 1 || reply.Question[0].Name == "" ||
		!strings.EqualFold(dns.Fqdn(reply.Question[0].Name), q.Name) || reply.Question[0].Type != q.Qtype {
		return nil, fmt.Errorf("DoH response question does not match request")
	}
	resp := new(dns.Msg).SetRcode(req, *reply.Status)
	resp.Truncated = reply.TC
	resp.RecursionAvailable = reply.RA
	resp.AuthenticatedData = reply.AD
	resp.CheckingDisabled = reply.CD
	resp.Compress = req.Compress
	for _, section := range []struct {
		records []dohRecord
		target  *[]dns.RR
	}{{reply.Answer, &resp.Answer}, {reply.Authority, &resp.Ns}, {reply.Additional, &resp.Extra}} {
		for _, r := range section.records {
			if _, ok := dns.IsDomainName(r.Name); !ok || r.Type == 0 {
				return nil, fmt.Errorf("invalid DoH record header")
			}
			hdr := dns.RR_Header{Name: dns.Fqdn(r.Name), Rrtype: r.Type, Class: dns.ClassINET, Ttl: r.TTL}
			rr, err := dns.NewRR(hdr.String() + r.Data)
			if err != nil || rr == nil {
				return nil, fmt.Errorf("invalid DoH resource record")
			}
			*section.target = append(*section.target, rr)
		}
	}
	return resp, nil
}
