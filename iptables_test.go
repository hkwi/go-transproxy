package transproxy

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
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

func TestIPTablesValidatesDNSInterceptDestination(t *testing.T) {
	for _, dest := range []string{"", "192.0.2.53", "192.0.2.0/24", "0.0.0.0/0"} {
		rules, err := iptablesRules(&IPTablesConfig{DNSUDPEnabled: true, DNSToPort: 3131, DNSInterceptDestination: dest})
		if err != nil {
			t.Fatalf("rejected IPv4 destination %q: %v", dest, err)
		}
		dnsRule := strings.Join(rules[len(rules)-1], " ")
		if dest == "" && strings.Contains(dnsRule, " -d ") || dest != "" && !strings.Contains(dnsRule, " -d "+dest+" ") {
			t.Errorf("unexpected destination match for %q: %s", dest, dnsRule)
		}
	}
	for _, dest := range []string{"resolver.test", "192.0.2.53:53", "192.0.2.0/33", "2001:db8::53", "2001:db8::/32", "::ffff:192.0.2.53"} {
		if _, err := iptablesRules(&IPTablesConfig{DNSTCPEnabled: true, DNSToPort: 3131, DNSInterceptDestination: dest}); err == nil {
			t.Errorf("accepted invalid interception destination %q", dest)
		}
	}
}

type fakeIPTables struct {
	rules, inserted, deleted                 []string
	failOnExists, failOnInsert, failOnDelete string
	deleteError                              func(string) error
}

func (f *fakeIPTables) Exists(table, chain string, args ...string) (bool, error) {
	key := strings.Join(append([]string{table, chain}, args...), " ")
	if key == f.failOnExists {
		return false, errors.New("test check failure")
	}
	for _, existing := range f.rules {
		if existing == key {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeIPTables) Insert(table, chain string, pos int, args ...string) error {
	key := strings.Join(append([]string{table, chain}, args...), " ")
	if key == f.failOnInsert {
		return errors.New("test insert failure")
	}
	if pos != 1 {
		return errors.New("test backend expects insertion at the head of the chain")
	}
	f.rules = append([]string{key}, f.rules...)
	f.inserted = append(f.inserted, key)
	return nil
}

func (f *fakeIPTables) Delete(table, chain string, args ...string) error {
	key := strings.Join(append([]string{table, chain}, args...), " ")
	if f.deleteError != nil {
		if err := f.deleteError(key); err != nil {
			return err
		}
	}
	if key == f.failOnDelete {
		return errors.New("test delete failure")
	}
	for i, existing := range f.rules {
		if existing == key {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			f.deleted = append(f.deleted, key)
			return nil
		}
	}
	return errors.New("test rule does not exist")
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

func TestIPTablesReplacesMatchingRulesAndRestoresPriority(t *testing.T) {
	http := redirect(PREROUTING, "tcp", 3129, "--dport", "80")
	tcp := redirect(PREROUTING, "tcp", 3128, "-m", "multiport", "--dport", "53,80")
	dns := redirect(PREROUTING, "tcp", 3131, "--dport", "53")
	h, p, d := strings.Join(http, " "), strings.Join(tcp, " "), strings.Join(dns, " ")
	foreign := strings.Join(redirect(PREROUTING, "tcp", 3131, "--dport", "53", "-d", "192.0.2.53"), " ")

	for _, tc := range []struct {
		name     string
		leftover []string
	}{
		{"all rules remain", []string{h, p, d, foreign}},
		{"partial install and duplicate", []string{d, foreign, d}},
		{"only unrelated rule", []string{foreign}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &fakeIPTables{rules: append([]string(nil), tc.leftover...)}
			tables := &IPTables{iptables: backend, rules: [][]string{http, tcp, dns}}
			if err := tables.Start(); err != nil {
				t.Fatal(err)
			}
			if want := []string{d, p, h, foreign}; !reflect.DeepEqual(backend.rules, want) {
				t.Fatalf("rules after restart = %q, want %q", backend.rules, want)
			}
			if err := tables.Stop(); err != nil {
				t.Fatal(err)
			}
			if want := []string{foreign}; !reflect.DeepEqual(backend.rules, want) {
				t.Fatalf("rules after shutdown = %q, want %q", backend.rules, want)
			}
		})
	}
}

func TestIPTablesDoesNotInsertWhenStaleRuleCheckOrDeleteFails(t *testing.T) {
	first := redirect(PREROUTING, "udp", 3131, "--dport", "53")
	second := redirect(PREROUTING, "tcp", 3131, "--dport", "53")
	existing := strings.Join(first, " ")
	for _, tc := range []struct {
		name, failOnExists, failOnDelete, wantErr string
	}{
		{"preflight", strings.Join(second, " "), "", "test check failure"},
		{"stale removal", "", existing, "test delete failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &fakeIPTables{
				rules: []string{existing}, failOnExists: tc.failOnExists, failOnDelete: tc.failOnDelete,
			}
			rules := &IPTables{iptables: backend, rules: [][]string{first, second}}
			if err := rules.Start(); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %q, got %v", tc.wantErr, err)
			}
			if len(backend.inserted) != 0 || len(backend.deleted) != 0 {
				t.Fatalf("unexpected rule mutations: inserted=%v deleted=%v", backend.inserted, backend.deleted)
			}
		})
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

func TestIPTablesNewInstanceRecoversAfterFailedRollback(t *testing.T) {
	first := redirect(PREROUTING, "udp", 3131, "--dport", "53")
	second := redirect(PREROUTING, "tcp", 3131, "--dport", "53")
	firstKey, secondKey := strings.Join(first, " "), strings.Join(second, " ")
	foreign := strings.Join(redirect(PREROUTING, "tcp", 3153, "--dport", "53"), " ")
	backend := &fakeIPTables{
		rules: []string{foreign}, failOnInsert: secondKey, failOnDelete: firstKey,
	}
	plan := [][]string{first, second}
	previous := &IPTables{iptables: backend, rules: plan}
	if err := previous.Start(); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("expected incomplete rollback, got %v", err)
	}
	if want := []string{firstKey, foreign}; !reflect.DeepEqual(backend.rules, want) {
		t.Fatalf("rules after failed rollback = %q, want %q", backend.rules, want)
	}

	backend.failOnInsert, backend.failOnDelete = "", ""
	restarted := &IPTables{iptables: backend, rules: plan}
	if err := restarted.Start(); err != nil {
		t.Fatalf("restart after failed rollback: %v", err)
	}
	if want := []string{secondKey, firstKey, foreign}; !reflect.DeepEqual(backend.rules, want) {
		t.Fatalf("rules after restart = %q, want %q", backend.rules, want)
	}
	if err := restarted.Stop(); err != nil {
		t.Fatal(err)
	}
	if want := []string{foreign}; !reflect.DeepEqual(backend.rules, want) {
		t.Fatalf("rules after eventual shutdown = %q, want %q", backend.rules, want)
	}
}

func TestIPTablesStopAttemptsRemainingRulesAfterLockFailure(t *testing.T) {
	first := redirect(PREROUTING, "udp", 3131, "--dport", "53")
	second := redirect(PREROUTING, "tcp", 3131, "--dport", "53")
	firstKey, secondKey := strings.Join(first, " "), strings.Join(second, " ")
	backend := &fakeIPTables{}
	tables := &IPTables{iptables: backend, rules: [][]string{first, second}}
	if err := tables.Start(); err != nil {
		t.Fatal(err)
	}
	backend.failOnDelete = secondKey
	if err := tables.StopWithFDRecovery(func() {
		t.Error("non-FD deletion error released the FD reserve")
	}); err == nil || !strings.Contains(err.Error(), "test delete failure") {
		t.Fatalf("expected a reported deletion failure, got %v", err)
	}
	if !reflect.DeepEqual(backend.deleted, []string{firstKey}) || !reflect.DeepEqual(backend.rules, []string{secondKey}) {
		t.Fatalf("expected remaining deletions to run: deleted=%v, remaining=%v", backend.deleted, backend.rules)
	}
}

func TestIPTablesStopRecoversOnceFromFDPressure(t *testing.T) {
	first := redirect(PREROUTING, "tcp", 3129, "--dport", "80")
	second := redirect(PREROUTING, "tcp", 3130, "--dport", "443")
	third := redirect(PREROUTING, "udp", 3131, "--dport", "53")
	a, b, c := strings.Join(first, " "), strings.Join(second, " "), strings.Join(third, " ")
	for _, tc := range []struct {
		name       string
		errno      syscall.Errno
		persistent bool
	}{
		{"recovers", syscall.EMFILE, false},
		{"continues after retry fails", syscall.ENFILE, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &fakeIPTables{}
			tables := &IPTables{iptables: backend, rules: [][]string{first, second, third}}
			if err := tables.Start(); err != nil {
				t.Fatal(err)
			}
			var attempts []string
			released := false
			backend.deleteError = func(rule string) error {
				attempts = append(attempts, rule)
				if rule == b && (!released || tc.persistent) {
					return &os.SyscallError{Syscall: "pipe2", Err: tc.errno}
				}
				return nil
			}
			err := tables.StopWithFDRecovery(func() {
				if released || !reflect.DeepEqual(attempts, []string{c, b}) {
					t.Errorf("unexpected FD recovery at %v (already released: %t)", attempts, released)
				}
				released = true
			})
			if !released || !reflect.DeepEqual(attempts, []string{c, b, b, a}) {
				t.Fatalf("unexpected deletion attempts: %v (released: %t)", attempts, released)
			}
			if tc.persistent {
				if err == nil || !strings.Contains(err.Error(), "pipe2") || !reflect.DeepEqual(backend.rules, []string{b}) {
					t.Fatalf("unexpected remaining rules or error: %v, %v", backend.rules, err)
				}
			} else if err != nil || len(backend.rules) != 0 {
				t.Fatalf("unexpected remaining rules or error: %v, %v", backend.rules, err)
			}
		})
	}
}
