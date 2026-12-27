package dnscheck

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestChecker(t *testing.T) {
	// This test uses a mock DNS client to test the logic of Checker.
	c := &Checker{
		DNS: &Client{
			Lookup: func(ctx context.Context, name string, typ uint16) ([]RR, error) {
				switch typ {
				case TypeA:
					if name == "mail.example.org" {
						return []RR{{Data: "1.2.3.4"}}, nil
					}
				case TypePTR:
					if name == "4.3.2.1.in-addr.arpa." {
						return []RR{{Data: "mail.example.org."}}, nil
					}
				case TypeMX:
					if name == "example.org" {
						return []RR{{Pref: 10, Data: "mail.example.org."}}, nil
					}
				case TypeTXT:
					if name == "example.org" {
						return []RR{{Data: "v=spf1 mx ~all"}}, nil
					}
				}
				return nil, nil
			},
		},
		HTTP: http.DefaultClient,
	}

	in := Input{
		Hostname: "mail.example.org",
		Domain:   "example.org",
		IPs:      []netip.Addr{netip.MustParseAddr("1.2.3.4")},
	}

	ctx := context.Background()
	
	// Test Server checks
	items := c.Server(ctx, in)
	foundA := false
	for _, it := range items {
		if it.ID == "a" {
			foundA = true
			if it.State != OK {
				t.Errorf("A record check failed: %s (%s)", it.State, it.Code)
			}
		}
	}
	if !foundA {
		t.Error("A record check not found in results")
	}

	// Test MX check
	mx := c.mx(ctx, in)
	if mx.State != OK {
		t.Errorf("MX check failed: %s (%s)", mx.State, mx.Code)
	}

	// Test SPF check
	spf := c.spf(ctx, in)
	if spf.State != OK {
		t.Errorf("SPF check failed: %s (%s) Detail: %s", spf.State, spf.Code, spf.Detail)
	}
}

func TestTagValue(t *testing.T) {
	rec := "v=DMARC1; p=quarantine; rua=mailto:admin@example.org"
	if got := tagValue(rec, "p"); got != "quarantine" {
		t.Errorf("tagValue(p) = %q, want %q", got, "quarantine")
	}
	if got := tagValue(rec, "v"); got != "DMARC1" {
		t.Errorf("tagValue(v) = %q, want %q", got, "DMARC1")
	}
	if got := tagValue(rec, "none"); got != "" {
		t.Errorf("tagValue(none) = %q, want %q", got, "")
	}
}

func TestCertItem(t *testing.T) {
	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	in := Input{Hostname: "example.org"}
	// Missing cert
	it := certItem(in, now)
	if it.State != Warn || it.Code != "cert_missing" {
		t.Errorf("missing cert: got %s/%s", it.State, it.Code)
	}
}
