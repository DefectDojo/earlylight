package knowledge

import (
	"strings"
	"testing"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe"
)

func TestCheck(t *testing.T) {
	if err := Check(); err != nil {
		t.Fatal(err)
	}
}

func TestLineOf(t *testing.T) {
	for s, want := range map[string]Line{
		"2.0.50727.9192": CLR2, "4.0.30319.42000": Legacy4, "4.6.1590.0": Net47, "4.6.1586.0": Net47, "4.6.1585.0": Legacy4,
		"4.7.4152.0": Net47, "4.7.3062.0": Net47, "4.8.3761.0": Net48, "4.8.4813.0": Net48, "4.8.8999.0": Net48,
		"4.8.9000.0": Net481, "4.8.9366.0": Net481, "4.8.10011.0": Net481,
	} {
		v, _ := pe.ParseVersion(s)
		if got, ok := LineOf(v); !ok || got != want {
			t.Errorf("%s: %v %v", s, got, ok)
		}
	}
	for _, s := range []string{"4.8.3000.0", "5.0.0.0", "8.0.1124.51707", "2.0.40000.0", "4.9.0.0"} {
		v, _ := pe.ParseVersion(s)
		if _, ok := LineOf(v); ok {
			t.Errorf("%s has a line", s)
		}
	}
}

func TestJudgeBoundaries(t *testing.T) {
	for b, os := range Builds {
		for l, f := range os.Fixes {
			below := f.Build
			if below[3] > 0 {
				below[3]--
			} else {
				below[2]--
				below[3] = 65535
			}
			if j := Judge(below, b, false); j.Status != Vulnerable || j.Line != l {
				t.Errorf("%d %s %s: %+v", b, l, below, j)
			}
			want := Fixed
			if !f.Confirmed {
				want = Unknown
			}
			if j := Judge(f.Build, b, false); j.Status != want {
				t.Errorf("%d %s %s: %+v", b, l, f.Build, j)
			}
			if j := Judge(f.Build, b, true); j.Status != Unknown {
				t.Errorf("pre-release %d %s: %+v", b, l, j)
			}
		}
	}
}

func TestOSBuild(t *testing.T) {
	for s, want := range map[string]int{"10.0.17763.9623": 17763, "10.0.20348.1": 20348, "6.3.9600.20000": 9600, "10.0.26100": 26100} {
		if got, ok := OSBuild(s); !ok || got != want {
			t.Errorf("%s: %d", s, got)
		}
	}
	for _, s := range []string{"", "10.0", "5.1.2600.0", "10.0.x.1", "10.0.0.1", "10.0.99999999999.1"} {
		if _, ok := OSBuild(s); ok {
			t.Errorf("%q parsed", s)
		}
	}
}

func TestImageTag(t *testing.T) {
	for _, c := range []struct {
		l     Line
		build int
		tag   string
		line  Line
	}{
		{Net48, 17763, "4.8-20261208-windowsservercore-ltsc2019", Net48},
		{Net47, 17763, "4.8-20261208-windowsservercore-ltsc2019", Net48},
		{Net47, 14393, "4.8-20261208-windowsservercore-ltsc2016", Net48},
		{Net48, 20348, "4.8.1-20261208-windowsservercore-ltsc2022", Net481},
		{Net481, 26100, "4.8.1-20261208-windowsservercore-ltsc2025", Net481},
		{CLR2, 17763, "", ""},
	} {
		if tag, l := ImageTag(c.l, c.build); tag != c.tag || l != c.line {
			t.Errorf("%s on %d: %q %q", c.l, c.build, tag, l)
		}
	}
}

// Review follow-up F2: the 4.6.2 that Windows 10 1607 / Server 2016 ship
// inbox (4.6.1586) is the 4.6.2-4.7.2 line, judged on KB5134786, not the
// out-of-support 4.0-4.6.1 line.
func TestInbox462(t *testing.T) {
	for s, want := range map[string]Line{"4.6.1055.0": Legacy4, "4.6.1087.0": Legacy4, "4.6.1585.0": Legacy4, "4.6.1586.0": Net47, "4.6.1590.0": Net47, "4.7.4152.0": Net47} {
		if got, ok := LineOf(v(s)); !ok || got != want {
			t.Errorf("%s: %q", s, got)
		}
	}
	j := Judge(v("4.6.1586.0"), 14393, false)
	if j.Status != Vulnerable || j.Line != Net47 || !strings.Contains(j.Fix, "KB5134786") {
		t.Errorf("%+v", j)
	}
}

// Review follow-up F3: a row whose fixed build no read binary of that KB
// carries never clears a file, even when the same build number was read on
// another Windows build.
func TestInferredRowsDoNotClear(t *testing.T) {
	for _, c := range []struct {
		build int
		ver   string
	}{
		{19044, "4.8.4813.0"}, {19045, "4.8.4813.0"}, {19044, "4.8.9366.0"}, {19045, "4.8.9366.0"},
		{28000, "4.8.9366.0"}, {28000, "4.8.9400.0"},
	} {
		if j := Judge(v(c.ver), c.build, false); j.Status != Unknown || !strings.Contains(j.Reason, "not confirmed") {
			t.Errorf("%d %s: %+v", c.build, c.ver, j)
		}
	}
	// The rows an image of the same KB confirmed still clear.
	for _, c := range []struct {
		build int
		ver   string
	}{{14393, "4.7.4152.0"}, {14393, "4.8.4813.0"}, {17763, "4.8.4813.0"}, {20348, "4.8.4813.0"}, {20348, "4.8.9366.0"}, {26100, "4.8.9366.0"}} {
		if j := Judge(v(c.ver), c.build, false); j.Status != Fixed {
			t.Errorf("%d %s: %+v", c.build, c.ver, j)
		}
	}
}
