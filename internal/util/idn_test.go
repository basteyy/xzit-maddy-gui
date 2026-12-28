package util

import "testing"

func TestIDN(t *testing.T) {
	for u, a := range map[string]string{
		"müller.de": "xn--mller-kva.de", "straße.de": "xn--strae-oqa.de", "bücher.example.org": "xn--bcher-kva.example.org",
		"münchen.köln": "xn--mnchen-3ya.xn--kln-sna", "пример.рф": "xn--e1afmkfd.xn--p1ai", "例え.jp": "xn--r8jz45g.jp",
		"info@müller.de": "info@xn--mller-kva.de", "a+b@müller.de": "a+b@xn--mller-kva.de", "example.org": "example.org", "*": "*", "": "",
	} {
		if got := ASCIIAddr(u); got != a {
			t.Errorf("ASCIIAddr(%q) = %q, want %q", u, got, a)
		}
		if got := MaddyName(a); got != u {
			t.Errorf("MaddyName(%q) = %q, want %q", a, got, u)
		}
	}
	if d := NormDomain(" MÜLLER.de. "); d != "xn--mller-kva.de" || !ValidDomain(d) {
		t.Error("NormDomain", d)
	}
	if a := NormAddr(" Info@MÜLLER.de "); a != "info@xn--mller-kva.de" || !ValidAddr(a) {
		t.Error("NormAddr", a)
	}
	// The part before the @ is never touched.
	for _, a := range []string{"xn--mller-kva@example.org", "käse@example.org"} {
		if ASCIIAddr(a) != a || MaddyName(a) != a {
			t.Errorf("%q changed", a)
		}
	}
	// Nothing broken may get into the files of maddy.
	for _, d := range []string{"xn--", "xn--a", "xn--mller-kva!.de", "xn---.de", "xn--99999999999.de", "xn--abc-.de"} {
		if got := MaddyName(d); got != d {
			t.Errorf("MaddyName(%q) = %q", d, got)
		}
	}
	for _, d := range []string{"mü ller.de", "mü\nller.de", "mü:ller.de", "mu\u0308ller.de", "m\xfcller.de", "mü_ller.de"} {
		if ValidDomain(NormDomain(d)) {
			t.Errorf("accepted: %q", d)
		}
	}
}
