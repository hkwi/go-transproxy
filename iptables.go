package transproxy

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/coreos/go-iptables/iptables"
)

const (
	NAT        = "nat"
	PREROUTING = "PREROUTING"
	OUTPUT     = "OUTPUT"
)

type iptablesBackend interface {
	Exists(table, chain string, args ...string) (bool, error)
	Insert(table, chain string, pos int, args ...string) error
	Delete(table, chain string, args ...string) error
}

type IPTables struct {
	iptables iptablesBackend
	rules    [][]string
	applied  [][]string
}

type IPTablesConfig struct {
	DNSToPort               int
	DNSUDPEnabled           bool
	DNSTCPEnabled           bool
	DNSInterceptDestination string
	HTTPToPort              int
	HTTPSToPort             int
	TCPToPort               int
	TCPDPorts               []int
	PublicDNS               string
}

func NewIPTables(c *IPTablesConfig) (*IPTables, error) {
	rules, err := iptablesRules(c)
	if err != nil {
		return nil, err
	}
	backend, err := iptables.New()
	if err != nil {
		return nil, err
	}
	return &IPTables{iptables: backend, rules: rules}, nil
}

func iptablesRules(c *IPTablesConfig) ([][]string, error) {
	rules := [][]string{
		redirect(PREROUTING, "tcp", c.HTTPToPort, "--dport", "80"),
		redirect(PREROUTING, "tcp", c.HTTPSToPort, "--dport", "443"),
	}
	if len(c.TCPDPorts) != 0 {
		var ports []string
		for _, port := range c.TCPDPorts {
			ports = append(ports, strconv.Itoa(port))
		}
		rules = append(rules, redirect(PREROUTING, "tcp", c.TCPToPort, "-m", "multiport", "--dport", strings.Join(ports, ",")))
	}
	if !c.DNSUDPEnabled && !c.DNSTCPEnabled {
		return rules, nil
	}

	match := []string{"--dport", "53"}
	if dest := c.DNSInterceptDestination; dest != "" {
		ip := net.ParseIP(dest)
		if ip == nil {
			var err error
			ip, _, err = net.ParseCIDR(dest)
			if err != nil {
				return nil, fmt.Errorf("invalid DNS interception destination %q", dest)
			}
		}
		if ip.To4() == nil || strings.Contains(dest, ":") {
			return nil, fmt.Errorf("DNS interception requires an IPv4 destination: %q", dest)
		}
		match = append(match, "-d", dest)
	}
	if c.DNSUDPEnabled {
		rules = append(rules, redirect(PREROUTING, "udp", c.DNSToPort, match...))
	}
	if c.DNSTCPEnabled {
		rules = append(rules, redirect(PREROUTING, "tcp", c.DNSToPort, match...))
	}
	if c.PublicDNS != "" {
		host, port, err := net.SplitHostPort(withDNSPort(c.PublicDNS))
		if err != nil {
			return nil, fmt.Errorf("invalid public DNS address: %v", err)
		}
		rules = append(rules, redirect(OUTPUT, "tcp", c.TCPToPort, "-d", host, "--dport", port))
	}
	return rules, nil
}

func redirect(chain, protocol string, toPort int, match ...string) []string {
	rule := append([]string{NAT, chain, "-p", protocol}, match...)
	return append(rule, "-j", "REDIRECT", "--to-ports", strconv.Itoa(toPort))
}

func (t *IPTables) Start() error {
	for _, rule := range t.rules {
		exists, err := t.iptables.Exists(rule[0], rule[1], rule[2:]...)
		if err != nil {
			return fmt.Errorf("check iptables rule %s: %v", formatRule(rule), err)
		}
		if exists {
			return fmt.Errorf("iptables rule already exists: %s", formatRule(rule))
		}
	}
	for _, rule := range t.rules {
		if err := t.iptables.Insert(rule[0], rule[1], 1, rule[2:]...); err != nil {
			if rollback := t.Stop(); rollback != nil {
				return fmt.Errorf("insert iptables rule %s: %v; rollback: %v", formatRule(rule), err, rollback)
			}
			return fmt.Errorf("insert iptables rule %s: %v", formatRule(rule), err)
		}
		t.applied = append(t.applied, rule)
	}
	return nil
}

func (t *IPTables) Stop() error {
	var failures []string
	for i := len(t.applied) - 1; i >= 0; i-- {
		rule := t.applied[i]
		if err := t.iptables.Delete(rule[0], rule[1], rule[2:]...); err != nil {
			failures = append(failures, fmt.Sprintf("delete %s: %v", formatRule(rule), err))
		} else {
			t.applied = append(t.applied[:i], t.applied[i+1:]...)
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func (t *IPTables) Show() string {
	var commands []string
	for _, rule := range t.rules {
		commands = append(commands, formatRule(rule))
	}
	return strings.Join(commands, "\n")
}

func formatRule(rule []string) string {
	return fmt.Sprintf("iptables -t %s -I %s", rule[0], strings.Join(rule[1:], " "))
}
