package transproxy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestIPTablesDNSRulesMatchEnabledTransports(t *testing.T) {
	for _, tc := range []struct {
		name     string
		udp, tcp bool
		want     []string
	}{
		{name: "disabled"},
		{name: "udp-only", udp: true, want: []string{
			"nat PREROUTING -p udp --dport 53 -d 192.0.2.0/24 -j REDIRECT --to-ports 3131",
			"nat OUTPUT -p tcp -d 192.0.2.53 --dport 53 -j REDIRECT --to-ports 3128",
		}},
		{name: "tcp-only", tcp: true, want: []string{
			"nat PREROUTING -p tcp --dport 53 -d 192.0.2.0/24 -j REDIRECT --to-ports 3131",
			"nat OUTPUT -p tcp -d 192.0.2.53 --dport 53 -j REDIRECT --to-ports 3128",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := iptablesRules(&IPTablesConfig{
				DNSToPort: 3131, TCPToPort: 3128, HTTPToPort: 3129, HTTPSToPort: 3130,
				DNSUDPEnabled: tc.udp, DNSTCPEnabled: tc.tcp,
				DNSInterceptDestination: "192.0.2.0/24", PublicDNS: "192.0.2.53",
			})
			if err != nil {
				t.Fatal(err)
			}
			var dnsRules []string
			for _, rule := range rules {
				if strings.Contains(strings.Join(rule, " "), "--dport 53") {
					dnsRules = append(dnsRules, strings.Join(rule, " "))
				}
			}
			if !reflect.DeepEqual(dnsRules, tc.want) {
				t.Fatalf("DNS rules: got %v, want %v", dnsRules, tc.want)
			}
		})
	}
}

type fakeIPTables struct {
	existing, failOnInsert, failOnDelete string
	inserted, deleted                    []string
}

func (*fakeIPTables) ruleKey(table, chain string, args []string) string {
	return strings.Join(append([]string{table, chain}, args...), " ")
}

func (f *fakeIPTables) Exists(table, chain string, args ...string) (bool, error) {
	return f.ruleKey(table, chain, args) == f.existing, nil
}

func (f *fakeIPTables) Insert(table, chain string, pos int, args ...string) error {
	key := f.ruleKey(table, chain, args)
	if key == f.failOnInsert {
		return errors.New("test insert failure")
	}
	f.inserted = append(f.inserted, key)
	return nil
}

func (f *fakeIPTables) Delete(table, chain string, args ...string) error {
	key := f.ruleKey(table, chain, args)
	if key == f.failOnDelete {
		return errors.New("test delete failure")
	}
	f.deleted = append(f.deleted, key)
	return nil
}

func TestIPTablesRollsBackOnlyInsertedRules(t *testing.T) {
	first := redirect(PREROUTING, "udp", 3131, "--dport", "53")
	second := redirect(PREROUTING, "tcp", 3131, "--dport", "53")
	third := redirect(OUTPUT, "tcp", 3128, "-d", "192.0.2.53", "--dport", "53")
	backend := &fakeIPTables{failOnInsert: strings.Join(third, " ")}
	rules := &IPTables{iptables: backend, rules: [][]string{first, second, third}}
	if err := rules.Start(); err == nil || !strings.Contains(err.Error(), "test insert failure") {
		t.Fatalf("expected install failure, got %v", err)
	}
	if err := rules.Stop(); err != nil {
		t.Fatal(err)
	}
	wantDeleted := []string{strings.Join(second, " "), strings.Join(first, " ")}
	if !reflect.DeepEqual(backend.deleted, wantDeleted) {
		t.Fatalf("rollback deleted %v, wanted %v", backend.deleted, wantDeleted)
	}
}

func TestIPTablesDoesNotDeletePreexistingRules(t *testing.T) {
	rule := redirect(PREROUTING, "udp", 3131, "--dport", "53")
	backend := &fakeIPTables{existing: strings.Join(rule, " ")}
	rules := &IPTables{iptables: backend, rules: [][]string{rule}}
	if err := rules.Start(); err == nil {
		t.Fatal("expected preexisting rule error")
	}
	if err := rules.Stop(); err != nil {
		t.Fatal(err)
	}
	if len(backend.inserted) != 0 || len(backend.deleted) != 0 {
		t.Fatalf("modified preexisting rules: inserted=%v deleted=%v", backend.inserted, backend.deleted)
	}
}

func TestIPTablesReportsFailedRollback(t *testing.T) {
	first := redirect(PREROUTING, "udp", 3131, "--dport", "53")
	second := redirect(PREROUTING, "tcp", 3131, "--dport", "53")
	backend := &fakeIPTables{
		failOnInsert: strings.Join(second, " "),
		failOnDelete: strings.Join(first, " "),
	}
	rules := &IPTables{iptables: backend, rules: [][]string{first, second}}
	err := rules.Start()
	if err == nil || !strings.Contains(err.Error(), "test insert failure") ||
		!strings.Contains(err.Error(), "test delete failure") {
		t.Fatalf("expected both install and rollback errors, got %v", err)
	}
	backend.failOnDelete = ""
	if err := rules.Stop(); err != nil {
		t.Fatal(err)
	}
	if want := []string{strings.Join(first, " ")}; !reflect.DeepEqual(backend.deleted, want) {
		t.Fatalf("deleted %v, wanted %v", backend.deleted, want)
	}
}
