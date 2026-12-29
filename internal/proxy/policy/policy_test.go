package policy

import (
	"net/netip"
	"testing"
)

func testPolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := New([]Rule{
		{Pattern: "*.ubuntu.com", Ports: []int{443, 80}},
		{Pattern: "pypi.org"},
		{Pattern: "Download.Ceph.com."},
	}, []string{"203.0.113.0/24", "10.9.9.9/32"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckTarget(t *testing.T) {
	p := testPolicy(t)
	tests := []struct {
		host   string
		port   int
		reason string // "" = allowed
	}{
		{"archive.ubuntu.com", 443, ""},
		{"archive.ubuntu.com", 80, ""},
		{"a.b.ubuntu.com", 443, ""},
		{"ARCHIVE.UBUNTU.COM.", 443, ""},
		{"ubuntu.com", 443, "not_allowlisted"},
		{"evilubuntu.com", 443, "not_allowlisted"},
		{"ubuntu.com.evil.net", 443, "not_allowlisted"},
		{"archive.ubuntu.com", 22, "port"},
		{"pypi.org", 443, ""},
		{"pypi.org", 80, "port"},
		{"www.pypi.org", 443, "not_allowlisted"},
		{"download.ceph.com", 443, ""},
		{"example.com", 443, "not_allowlisted"},
		{"93.184.216.34", 443, "ip_literal"},
		{"[::1]", 443, "ip_literal"},
		{"203.0.113.7", 443, ""},
		{"203.0.113.7", 22, "port"},
		{"bad host", 443, "bad_host"},
		{"", 443, "bad_host"},
		{"pypi.org", 0, "bad_port"},
		{"pypi.org", 70000, "bad_port"},
	}
	for _, tt := range tests {
		_, err := p.CheckTarget(tt.host, tt.port)
		got := ""
		if err != nil {
			d, ok := err.(*Denial)
			if !ok {
				t.Fatalf("%s:%d: non-denial error %v", tt.host, tt.port, err)
			}
			got = d.Reason
		}
		if got != tt.reason {
			t.Errorf("CheckTarget(%q, %d) = %q, want %q", tt.host, tt.port, got, tt.reason)
		}
	}
}

func TestCheckTargetReturnsLiteral(t *testing.T) {
	p := testPolicy(t)
	ip, err := p.CheckTarget("203.0.113.7", 443)
	if err != nil || ip != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("got %v, %v", ip, err)
	}
	ip, err = p.CheckTarget("pypi.org", 443)
	if err != nil || ip.IsValid() {
		t.Fatalf("got %v, %v", ip, err)
	}
}

func TestCheckIP(t *testing.T) {
	p := testPolicy(t)
	tests := []struct {
		ip      string
		allowed bool
	}{
		{"93.184.216.34", true},
		{"2606:2800:220:1::1", true},
		{"0.0.0.0", false},
		{"10.1.2.3", false},
		{"10.9.9.9", true}, // allow_cidrs overrides the block list
		{"100.64.0.1", false},
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"172.32.0.1", true},
		{"192.168.1.1", false},
		{"224.0.0.1", false},
		{"255.255.255.255", false},
		{"::", false},
		{"::1", false},
		{"fd00::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:93.184.216.34", false}, // mapped addresses are blocked outright
		{"::ffff:203.0.113.7", true},    // unless the IPv4 form is in allow_cidrs
	}
	for _, tt := range tests {
		err := p.CheckIP(netip.MustParseAddr(tt.ip))
		if (err == nil) != tt.allowed {
			t.Errorf("CheckIP(%s) err=%v, want allowed=%v", tt.ip, err, tt.allowed)
		}
		if err != nil && !IsDenial(err) {
			t.Errorf("CheckIP(%s) returned non-denial %v", tt.ip, err)
		}
	}
	if p.CheckIP(netip.Addr{}) == nil {
		t.Error("zero Addr allowed")
	}
}

func TestNewRejectsBadInput(t *testing.T) {
	bad := []struct {
		rules []Rule
		cidrs []string
	}{
		{rules: []Rule{{Pattern: "*.com"}}},
		{rules: []Rule{{Pattern: "*"}}},
		{rules: []Rule{{Pattern: "a..b"}}},
		{rules: []Rule{{Pattern: "foo bar.com"}}},
		{rules: []Rule{{Pattern: "ok.com", Ports: []int{0}}}},
		{cidrs: []string{"not-a-cidr"}},
	}
	for i, b := range bad {
		if _, err := New(b.rules, b.cidrs); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestEmptyPolicyDeniesEverything(t *testing.T) {
	p, err := New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CheckTarget("example.com", 443); err == nil {
		t.Fatal("empty policy allowed a target")
	}
}

// The "Proxy internet" policy: any host on 80 and 443, the blocked ranges
// still blocked.
func TestOpenPolicy(t *testing.T) {
	p, err := NewOpen([]string{"10.9.9.9/32"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Open() {
		t.Fatal("Open() = false")
	}
	targets := []struct {
		host   string
		port   int
		reason string
	}{
		{"example.com", 443, ""},
		{"github.com", 80, ""},
		{"a.b.c.example.org.", 443, ""},
		{"93.184.216.34", 443, ""},
		{"[2606:2800:220:1::1]", 80, ""},
		{"example.com", 22, "port"},
		{"example.com", 8443, "port"},
		{"93.184.216.34", 25, "port"},
		{"bad host", 443, "bad_host"},
		{"", 443, "bad_host"},
		{"example.com", 0, "bad_port"},
	}
	for _, tt := range targets {
		_, err := p.CheckTarget(tt.host, tt.port)
		got := ""
		if d, ok := err.(*Denial); ok {
			got = d.Reason
		} else if err != nil {
			t.Fatalf("%s:%d: non-denial error %v", tt.host, tt.port, err)
		}
		if got != tt.reason {
			t.Errorf("CheckTarget(%q, %d) = %q, want %q", tt.host, tt.port, got, tt.reason)
		}
	}
	// An IP literal comes back for the caller to check and dial.
	if ip, _ := p.CheckTarget("[::ffff:93.184.216.34]", 443); ip != netip.MustParseAddr("93.184.216.34") {
		t.Errorf("literal = %v", ip)
	}
	ips := []struct {
		ip      string
		blocked bool
	}{
		{"93.184.216.34", false},
		{"2606:2800:220:1::1", false},
		{"10.9.9.9", false}, // allow_cidrs
		{"10.1.2.3", true},
		{"192.168.1.10", true},
		{"172.16.0.1", true},
		{"127.0.0.1", true},
		{"169.254.169.254", true},
		{"100.64.0.1", true},
		{"::1", true},
		{"fe80::1", true},
		{"fd00::1", true},
		{"::ffff:192.168.1.1", true},
		{"224.0.0.1", true},
	}
	for _, tt := range ips {
		err := p.CheckIP(netip.MustParseAddr(tt.ip))
		if (err != nil) != tt.blocked {
			t.Errorf("CheckIP(%s) = %v, want blocked=%v", tt.ip, err, tt.blocked)
		}
	}
	if _, err := NewOpen([]string{"nope"}); err == nil {
		t.Error("bad allow_cidrs accepted")
	}
}

func TestAllowlistPolicyIsNotOpen(t *testing.T) {
	if testPolicy(t).Open() {
		t.Error("allowlist policy reports Open")
	}
}
