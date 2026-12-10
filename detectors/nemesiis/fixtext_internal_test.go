package nemesiis

import (
	"strings"
	"testing"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe/petest"
	"github.com/DefectDojo/earlylight/internal/engine"
)

// imageCtx is the context of a Windows image with an os.version.
type imageCtx struct{ osVersion string }

func (imageCtx) Kind() engine.TargetKind                       { return engine.Image }
func (imageCtx) Exists(string) bool                            { return false }
func (imageCtx) Env() []string                                 { return nil }
func (imageCtx) Command() []string                             { return nil }
func (imageCtx) Aliases(p string) []string                     { return []string{p} }
func (imageCtx) Links() (map[string]string, map[string]string) { return nil, nil }
func (imageCtx) SystemRoot() string                            { return "" }
func (imageCtx) Problem(string)                                {}
func (imageCtx) Annotate(string, any)                          {}
func (c imageCtx) OSVersion() string                           { return c.osVersion }

func imageScan(t *testing.T, systemWeb, osVersion string) engine.Finding {
	t.Helper()
	v, ok := pe.ParseVersion(systemWeb)
	if !ok {
		t.Fatal(systemWeb)
	}
	dll := petest.Build(petest.Spec{File: v, Product: v, Flags: pe.FlagPrivateBuild, FileVersion: systemWeb, Managed: true})
	s := (&Detector{}).NewScan(engine.Image).(*scan)
	for _, g := range []string{"GAC_32", "GAC_64"} {
		s.Visit(engine.File{Path: "/Files/Windows/Microsoft.NET/assembly/" + g + "/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll", Data: dll})
	}
	fs := s.Finish(imageCtx{osVersion})
	if len(fs) != 1 {
		t.Fatalf("want one finding, got %+v", fs)
	}
	return fs[0]
}

// Review follow-up F1: an image scan proposes a tag of another .NET
// Framework line only as a labelled, unapplied proposal.
func TestImageFixTextLine(t *testing.T) {
	for _, c := range []struct {
		name, sw, os, tag, from, to string
	}{
		{"2019 4.7.2", "4.7.4144.0", "10.0.17763.9487", "4.8-20261208-windowsservercore-ltsc2019", "4.6.2-4.7.2", "4.8"},
		{"2016 4.7.2", "4.7.4144.0", "10.0.14393.9688", "4.8-20261208-windowsservercore-ltsc2016", "4.6.2-4.7.2", "4.8"},
		{"2022 4.8", "4.8.4805.0", "10.0.20348.5870", "4.8.1-20261208-windowsservercore-ltsc2022", "4.8", "4.8.1"},
	} {
		f := imageScan(t, c.sw, c.os)
		if f.Verdict != engine.Vulnerable || !strings.Contains(f.Fix, "Proposal (not applied): "+c.tag) ||
			!strings.Contains(f.Fix, "upgrades the framework in place ("+c.from+" to "+c.to+")") || strings.Contains(f.Fix, "rebuild on the") {
			t.Errorf("%s: %s %q", c.name, f.Verdict, f.Fix)
		}
	}
	for _, c := range []struct{ sw, os, tag string }{
		{"4.8.4805.0", "10.0.17763.9487", "4.8-20261208-windowsservercore-ltsc2019"},
		{"4.8.9344.0", "10.0.26100.33822", "4.8.1-20261208-windowsservercore-ltsc2025"},
		{"4.8.9344.0", "10.0.20348.5870", "4.8.1-20261208-windowsservercore-ltsc2022"},
	} {
		f := imageScan(t, c.sw, c.os)
		if f.Verdict != engine.Vulnerable || !strings.Contains(f.Fix, "rebuild on the "+c.tag+" tag") || strings.Contains(f.Fix, "Proposal") {
			t.Errorf("%s on %s: %s %q", c.sw, c.os, f.Verdict, f.Fix)
		}
	}
}
