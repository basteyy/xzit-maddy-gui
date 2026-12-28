package util

import (
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A domain with umlauts has two forms. DNS, certificates and the interface use
// xn--mller-kva.de. maddy converts every address to müller.de before it looks
// for a mailbox, a password or an entry of a table, and never finds anything
// that is stored as xn--…. So names change their form exactly where they are
// handed to maddy (MaddyName) or come from it (ASCIIAddr).

const acePrefix = "xn--"

// ASCIIDomain converts müller.de to xn--mller-kva.de. A name that cannot be
// converted is returned as it is and then fails in ValidDomain.
func ASCIIDomain(d string) string {
	if isASCII(d) {
		return d
	}
	ls := strings.Split(strings.ToLower(d), ".")
	for i, l := range ls {
		if isASCII(l) {
			continue
		}
		if len(l) > 255 || strings.ContainsFunc(l, func(r rune) bool { return !idnRune(r) }) {
			return d
		}
		ls[i] = acePrefix + punyEncode([]rune(l))
	}
	return strings.Join(ls, ".")
}

// ASCIIAddr does the same with the domain of an address. Text without an @ is
// taken for a domain.
func ASCIIAddr(a string) string {
	i := strings.LastIndexByte(a, '@') + 1
	return a[:i] + ASCIIDomain(a[i:])
}

// MaddyName returns an address or domain the way maddy looks it up:
// info@xn--mller-kva.de becomes info@müller.de.
func MaddyName(s string) string {
	i := strings.LastIndexByte(s, '@') + 1
	if !strings.Contains(s[i:], acePrefix) {
		return s
	}
	ls := strings.Split(s[i:], ".")
	for j, l := range ls {
		if rest, ok := strings.CutPrefix(l, acePrefix); ok {
			// Only names that lead back to the same xn--… are safe to use.
			if u, ok := punyDecode(rest); ok && ASCIIDomain(u) == l {
				ls[j] = u
			}
		}
	}
	return s[:i] + strings.Join(ls, ".")
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= utf8.RuneSelf })
}

func idnRune(r rune) bool {
	if r < utf8.RuneSelf {
		return r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
	}
	// A separate accent (u + ¨) would give another domain than ü. Browsers
	// join both before they send anything.
	accent := r >= 0x300 && r <= 0x36f
	return r != utf8.RuneError && !accent && unicode.IsGraphic(r) && !unicode.IsSpace(r)
}

// Punycode, RFC 3492.
const (
	punyBase   = 36
	punyDigits = "abcdefghijklmnopqrstuvwxyz0123456789"
)

func punyThreshold(k, bias int) int { return min(max(k-bias, 1), 26) }

func punyAdapt(delta, n int, first bool) int {
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / n
	k := 0
	for ; delta > 455; k += punyBase {
		delta /= punyBase - 1
	}
	return k + punyBase*delta/(delta+38)
}

func punyEncode(in []rune) string {
	var out []byte
	for _, r := range in {
		if r < utf8.RuneSelf {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	if basic > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(utf8.RuneSelf), 0, 72
	for done := basic; done < len(in); n++ {
		next := rune(math.MaxInt32)
		for _, r := range in {
			if r >= n {
				next = min(next, r)
			}
		}
		delta += int(next-n) * (done + 1)
		n = next
		for _, r := range in {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := punyBase; ; k += punyBase {
				t := punyThreshold(k, bias)
				if q < t {
					break
				}
				out = append(out, punyDigits[t+(q-t)%(punyBase-t)])
				q = (q - t) / (punyBase - t)
			}
			out = append(out, punyDigits[q])
			bias = punyAdapt(delta, done+1, done == basic)
			delta = 0
			done++
		}
		delta++
	}
	return string(out)
}

func punyDecode(s string) (string, bool) {
	var out []rune
	if len(s) > 63 {
		return "", false
	}
	if i := strings.LastIndexByte(s, '-'); i > 0 {
		out, s = []rune(s[:i]), s[i+1:]
	}
	n, at, bias := utf8.RuneSelf, 0, 72
	for first := true; s != ""; first = false {
		old, w := at, 1
		for k := punyBase; ; k += punyBase {
			if s == "" {
				return "", false
			}
			d := strings.IndexByte(punyDigits, s[0])
			s = s[1:]
			if d < 0 {
				return "", false
			}
			at += d * w
			t := punyThreshold(k, bias)
			if d < t {
				break
			}
			if w *= punyBase - t; w > math.MaxInt32 {
				return "", false
			}
		}
		size := len(out) + 1
		bias = punyAdapt(at-old, size, first)
		n += at / size
		at %= size
		if n > unicode.MaxRune {
			return "", false
		}
		out = slices.Insert(out, at, rune(n))
		at++
	}
	return string(out), true
}
