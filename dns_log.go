package transproxy

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type dnsObservation struct {
	dns.ResponseWriter
	requestID         uint16
	requestFields     string
	started           time.Time
	upstream          string
	upstreamTransport string
	upstreamID        string
	failure           string
	upstreamError     error
	response          *dns.Msg
	writeError        error
}

func newDNSObservation(w dns.ResponseWriter, req *dns.Msg) *dnsObservation {
	started := time.Now()
	remote := w.RemoteAddr()
	host, port, _ := net.SplitHostPort(remote.String())
	name, qtype := "", "none"
	if len(req.Question) != 0 {
		q := req.Question[0]
		name = q.Name
		qtype = dns.Type(q.Qtype).String()
	}
	opcode := dns.OpcodeToString[req.Opcode]
	if opcode == "" {
		opcode = strconv.Itoa(req.Opcode)
	}
	fields := fmt.Sprintf("remoteAddr=%s remotePort=%s transport=%s questionName=%s questionType=%s opcode=%s requestID=%d",
		dnsLogValue(host), dnsLogValue(port), dnsLogValue(remote.Network()), dnsLogValue(name), dnsLogValue(qtype), opcode, req.Id)
	log.Printf("info: category='DNS-Proxy' event=dns_request %s", fields)
	return &dnsObservation{
		ResponseWriter: w, requestID: req.Id, requestFields: fields,
		started: started, upstream: "none", upstreamTransport: "none", upstreamID: "none",
	}
}

func (o *dnsObservation) WriteMsg(resp *dns.Msg) error {
	o.response = resp
	o.writeError = o.ResponseWriter.WriteMsg(resp)
	return o.writeError
}

func upstreamFailure(ctx context.Context, err error) string {
	if ctx.Err() == context.Canceled {
		return "proxy_stopping"
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return "upstream_timeout"
	}
	return "upstream_error"
}

func dnsLogValue(value string) string {
	return strings.ReplaceAll(strconv.Quote(value), `\"`, `\x22`)
}

func dnsID(id uint16) string {
	return strconv.FormatUint(uint64(id), 10)
}

func (o *dnsObservation) result() string {
	switch {
	case o.writeError != nil:
		return "write_error"
	case o.response == nil:
		return "no_response"
	case o.response.Id != o.requestID:
		return "response_id_mismatch"
	case !o.response.Response:
		return "invalid_response"
	case o.failure != "":
		return o.failure
	case o.response.Rcode != dns.RcodeSuccess && o.response.Rcode != dns.RcodeNameError:
		return "upstream_rcode"
	case o.response.Truncated:
		return "truncated"
	case o.response.Rcode == dns.RcodeNameError:
		return "nxdomain"
	case len(o.response.Answer) == 0:
		return "empty_answer"
	default:
		return "ok"
	}
}

func (o *dnsObservation) logResponse() {
	result := o.result()
	level := "warn"
	switch result {
	case "ok", "empty_answer", "nxdomain", "truncated", "proxy_stopping":
		level = "info"
	}

	rcode, responseID, answers := "none", "none", 0
	if o.response != nil {
		rcode = dns.RcodeToString[o.response.Rcode]
		if rcode == "" {
			rcode = strconv.Itoa(o.response.Rcode)
		}
		responseID, answers = dnsID(o.response.Id), len(o.response.Answer)
	}
	detail := ""
	if o.failure != "" && o.failure != result {
		detail += " cause=" + o.failure
	}
	if o.writeError != nil {
		detail += " writeError=" + dnsLogValue(o.writeError.Error())
	}
	if o.upstreamError != nil {
		detail += " upstreamError=" + dnsLogValue(o.upstreamError.Error())
	}
	log.Printf("%s: category='DNS-Proxy' event=dns_response %s result=%s rcode=%s responseID=%s upstreamID=%s upstream=%s upstreamTransport=%s answers=%d elapsedMs=%d%s",
		level, o.requestFields, result, rcode, responseID, o.upstreamID, dnsLogValue(o.upstream), dnsLogValue(o.upstreamTransport), answers,
		int64(time.Since(o.started)/time.Millisecond), detail)
}
