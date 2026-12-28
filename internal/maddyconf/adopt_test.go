package maddyconf

import (
	"os"
	"strings"
	"testing"
)

// first-release.conf was written by the first release, first-release-mixed.conf
// is what a later version made of it before it knew about that.
func TestAdoptFirstRelease(t *testing.T) {
	var results []string
	for _, n := range []string{"first-release.conf", "first-release-mixed.conf"} {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		f, err := Parse(string(b))
		if err != nil {
			t.Fatal(err)
		}
		if FirstDir(f) != "/etc/maddy/xzit-maddy-gui" || IsIntegrated(f) || Missing(f)[0] != PartRules {
			t.Errorf("%s: not recognised", n)
		}
		out, err := Integrate(f, Dir)
		if err != nil {
			t.Fatal(n, err)
		}
		if strings.Contains(out, "xzit-maddy-gui") || strings.Contains(out, "xzit maddy gui") {
			t.Errorf("%s: old paths are left", n)
		}
		f, err = Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		if l := Missing(f); len(l) > 0 || FirstDir(f) != "" {
			t.Errorf("%s: missing %v", n, l)
		}
		s := f.Top("table.chain", "xzit_senders")
		if x := out[s.Start:s.End]; strings.Contains(x, "xzitgui/aliases") || strings.Count(x, Dir+"/senders") != 1 {
			t.Errorf("%s: senders\n%s", n, x)
		}
		if again, err := Integrate(f, Dir); err != nil || again != out {
			t.Errorf("%s: not stable", n)
		}
		results = append(results, out)
	}
	if results[0] != results[1] {
		t.Error("both ways should end with the same file")
	}
}
