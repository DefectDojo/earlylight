package nemesiis_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DefectDojo/earlylight/detectors/nemesiis"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe/petest"
	"github.com/DefectDojo/earlylight/internal/engine"
)

func ver(s string) [4]uint16 {
	v, ok := pe.ParseVersion(s)
	if !ok {
		panic(s)
	}
	return v
}

// systemWeb is a System.Web.dll as Microsoft builds it: a managed
// assembly with VS_FF_PRIVATEBUILD set.
func systemWeb(v string) []byte {
	return petest.Build(petest.Spec{File: ver(v), Product: ver(v), Flags: pe.FlagPrivateBuild, FileVersion: v, Managed: true, PE32Plus: false})
}

func kernel32(v string) []byte {
	return petest.Build(petest.Spec{File: ver(v), Product: ver(v), FileVersion: v, PE32Plus: true})
}

const (
	gac64 = "Windows/Microsoft.NET/assembly/GAC_64/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll"
	gac32 = "Windows/Microsoft.NET/assembly/GAC_32/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll"
	gac2  = "Windows/assembly/GAC_64/System.Web/2.0.0.0__b03f5f7f11d50a3a/System.Web.dll"
	k32   = "Windows/System32/kernel32.dll"
	ahc   = "Windows/System32/inetsrv/config/applicationHost.config"
	fw64  = "Windows/Microsoft.NET/Framework64/v4.0.30319/"
)

// appHost is applicationHost.config as the official aspnet image writes
// it, cut to what the detector reads.
const appHost = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" />
      <add name="Classic" managedRuntimeVersion="v2.0" />
      <add name="NoManaged" managedRuntimeVersion="" />
      <applicationPoolDefaults managedRuntimeVersion="v4.0"><processModel identityType="ApplicationPoolIdentity" /></applicationPoolDefaults>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" /></application>
        <bindings><binding protocol="http" bindingInformation="*:80:" /></bindings>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <globalModules>
      <add name="ManagedEngineV4.0_64bit" image="%windir%\Microsoft.NET\Framework64\v4.0.30319\webengine4.dll" />
    </globalModules>
    <isapiFilters>
      <filter name="ASP.Net_4.0_64bit" path="%windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll" enableCache="true" />
    </isapiFilters>
  </system.webServer>
</configuration>`

func write(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for p, b := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scanFS(t *testing.T, files map[string][]byte) *engine.Target {
	t.Helper()
	tg := engine.ScanFS([]engine.Detector{&nemesiis.Detector{}}, write(t, files), engine.Options{AsRoot: true})
	if tg.Error != "" {
		t.Fatal(tg.Error)
	}
	return tg
}

func base(sw, k string) map[string][]byte {
	m := map[string][]byte{gac64: systemWeb(sw), gac32: systemWeb(sw), ahc: []byte(appHost)}
	if k != "" {
		m[k32] = kernel32(k)
	}
	return m
}

func only(t *testing.T, tg *engine.Target) engine.Finding {
	t.Helper()
	if len(tg.Findings) != 1 {
		t.Fatalf("want one finding, got %d: %+v", len(tg.Findings), tg.Findings)
	}
	if testing.Verbose() {
		f := tg.Findings[0]
		t.Logf("%s %s\n  reason: %s\n  message: %s\n  fix: %s\n  facts: %v", f.Verdict, f.Path, f.Reason, f.Message, f.Fix, f.Facts)
	}
	return tg.Findings[0]
}

func TestVerdicts(t *testing.T) {
	cases := []struct {
		name, sw, k string
		want        engine.Verdict
		reason      string
	}{
		{"2019 4.8 before", "4.8.4805.0", "10.0.17763.8000", engine.Vulnerable, "older than 4.8.4813.0"},
		{"2019 4.8 fixed", "4.8.4813.0", "10.0.17763.8000", engine.Fixed, "KB5137289"},
		{"2019 4.8 newer", "4.8.4900.0", "10.0.17763.8000", engine.Fixed, "at or past"},
		{"2019 4.7.2 before", "4.7.4144.0", "10.0.17763.8000", engine.Vulnerable, "4.7.4152.0"},
		{"2019 4.7.2 fixed", "4.7.4152.0", "10.0.17763.8000", engine.Fixed, "KB5137290"},
		{"2016 4.8 boundary", "4.8.4812.65535", "10.0.14393.9000", engine.Vulnerable, "older"},
		{"2022 4.8.1 before", "4.8.9344.0", "10.0.20348.4000", engine.Vulnerable, "4.8.9366.0"},
		{"2022 4.8.1 fixed", "4.8.9366.0", "10.0.20348.4000", engine.Fixed, "KB5137284"},
		{"2022 4.8 fixed", "4.8.4813.0", "10.0.20348.4000", engine.Fixed, "KB5137287"},
		{"2025 4.8.1 before", "4.8.9365.0", "10.0.26100.1", engine.Vulnerable, "older"},
		{"2025 4.8.1 fixed", "4.8.9366.0", "10.0.26100.1", engine.Fixed, "KB5137282"},
		{"2025 other branch", "4.8.10011.0", "10.0.26100.1", engine.Unknown, "another servicing branch"},
		{"2012 R2 no public fix", "4.8.4805.0", "6.3.9600.20000", engine.Vulnerable, "not in the December 2026 CVRF"},
		{"2012 R2 past the fixes", "4.8.4813.0", "6.3.9600.20000", engine.Unknown, "not in the December 2026 CVRF"},
		{"4.5 out of support", "4.0.30319.42000", "10.0.17763.1", engine.Vulnerable, "out of support"},
		{"no kernel32, old", "4.8.4805.0", "", engine.Vulnerable, "older than every fixed build"},
		{"no kernel32, fixed number", "4.8.4813.0", "", engine.Unknown, "Windows build was not read"},
		{"unknown build", "4.8.4813.0", "10.0.30000.1", engine.Unknown, "not one this detector knows"},
		{"2022 line without a row", "4.7.4152.0", "10.0.20348.4000", engine.Unknown, "lists no .NET Framework 4.6.2-4.7.2 update"},
		{"Windows 10 22H2 files", "4.8.4813.0", "10.0.19041.6000", engine.Unknown, "not confirmed"},
		{"Windows 10 22H2 files, unpatched", "4.8.4805.0", "10.0.19041.6000", engine.Vulnerable, "KB5137288"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := only(t, scanFS(t, base(c.sw, c.k)))
			if f.Verdict != c.want || !strings.Contains(f.Reason, c.reason) {
				t.Fatalf("got %s %q", f.Verdict, f.Reason)
			}
			if f.Verdict.Cleared() && f.Fix != "" {
				t.Fatalf("fixed with a fix text: %q", f.Fix)
			}
			if f.Verdict == engine.Vulnerable && f.Fix == "" {
				t.Fatal("vulnerable without a fix text")
			}
			if strings.Contains(f.Message+f.Reason+f.Fix, "—") {
				t.Fatal("em dash")
			}
		})
	}
}

func TestPrereleaseNeverClears(t *testing.T) {
	m := base("4.8.4813.0", "10.0.17763.1")
	b := petest.Build(petest.Spec{File: ver("4.8.4813.0"), Flags: pe.FlagPrerelease, Managed: true})
	m[gac64], m[gac32] = b, b
	if f := only(t, scanFS(t, m)); f.Verdict != engine.Unknown {
		t.Fatalf("pre-release: %s", f.Verdict)
	}
}

func TestIdentity(t *testing.T) {
	for name, b := range map[string][]byte{
		"native":      petest.Build(petest.Spec{File: ver("4.8.4813.0")}),
		"no resource": petest.Build(petest.Spec{Managed: true, NoVersion: true}),
		"garbage":     []byte("MZ not really"),
		"wrong line":  systemWeb("2.0.50727.9192"),
	} {
		t.Run(name, func(t *testing.T) {
			m := base("4.8.4813.0", "10.0.17763.1")
			m[gac64] = b
			if f := only(t, scanFS(t, m)); f.Verdict != engine.Unknown {
				t.Fatalf("got %s %q", f.Verdict, f.Reason)
			}
		})
	}
}

func TestOneVulnerableCopy(t *testing.T) {
	m := base("4.8.4813.0", "10.0.17763.1")
	m[gac32] = systemWeb("4.8.4805.0")
	if f := only(t, scanFS(t, m)); f.Verdict != engine.Vulnerable || !strings.Contains(f.Path, "GAC_32") {
		t.Fatalf("got %s at %s", f.Verdict, f.Path)
	}
}

func TestNoGACCopy(t *testing.T) {
	m := map[string][]byte{fw64 + "System.Web.dll": systemWeb("4.8.4813.0"), k32: kernel32("10.0.17763.1")}
	if f := only(t, scanFS(t, m)); f.Verdict != engine.Unknown || !strings.Contains(f.Reason, "GAC") {
		t.Fatalf("got %s %q", f.Verdict, f.Reason)
	}
}

func TestCaseDuplicates(t *testing.T) {
	m := base("4.8.4813.0", "10.0.17763.1")
	m[strings.Replace(gac64, "System.Web.dll", "system.web.dll", 1)] = systemWeb("4.8.4805.0")
	f := only(t, scanFS(t, m))
	if f.Verdict == engine.Fixed {
		t.Fatalf("case duplicate cleared: %q", f.Reason)
	}
}

func TestCLR2AndCLR4(t *testing.T) {
	m := base("4.8.4805.0", "10.0.17763.1")
	m[gac2] = systemWeb("2.0.50727.9000")
	tg := scanFS(t, m)
	if len(tg.Findings) != 2 {
		t.Fatalf("%d findings", len(tg.Findings))
	}
	for _, f := range tg.Findings {
		if f.Verdict != engine.Vulnerable {
			t.Fatalf("%s: %s %q", f.Facts["runtime"], f.Verdict, f.Reason)
		}
	}
	// 3.5 at the CVRF number is not confirmed against an updated image.
	m[gac2] = systemWeb("2.0.50727.9077")
	for _, f := range scanFS(t, m).Findings {
		if f.Facts["runtime"] == "v2.0.50727" && f.Verdict != engine.Unknown {
			t.Fatalf("3.5 at the CVRF build: %s", f.Verdict)
		}
	}
}

func TestNotWindows(t *testing.T) {
	tg := scanFS(t, map[string][]byte{"etc/os-release": []byte("ID=debian\n"), "srv/web.config": []byte("<configuration/>")})
	if len(tg.Findings) != 0 {
		t.Fatalf("%+v", tg.Findings)
	}
}

func TestUnderDriveRoot(t *testing.T) {
	m := map[string][]byte{}
	for p, b := range base("4.8.4805.0", "10.0.17763.1") {
		m["mnt/c/"+p] = b
		m["mnt/c/Windows.old/"+p] = b
	}
	tg := scanFS(t, m)
	f := only(t, tg)
	if !strings.Contains(f.Message, "under /mnt/c") || f.Verdict != engine.Vulnerable {
		t.Fatalf("%s %q", f.Verdict, f.Message)
	}
}

func TestUnreadGAC(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	dir := write(t, base("4.8.4813.0", "10.0.17763.1"))
	extra := filepath.Join(dir, "Windows/Microsoft.NET/assembly/GAC_64/System.Web/v4.0_4.0.0.0__other")
	if err := os.MkdirAll(extra, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(extra, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(extra, 0o755)
	tg := engine.ScanFS([]engine.Detector{&nemesiis.Detector{}}, dir, engine.Options{AsRoot: true})
	f := only(t, tg)
	if f.Verdict != engine.Unknown || !strings.Contains(f.Reason, "rescan") {
		t.Fatalf("%s %q", f.Verdict, f.Reason)
	}
}

func TestUnreadNeighbour(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	for name, c := range map[string]struct {
		file string
		want engine.Verdict
	}{
		"unrelated file beside System.Web.dll": {fw64 + "Accessibility.dll", engine.Fixed},
		"the Framework copy of System.Web.dll": {fw64 + "System.Web.dll", engine.Unknown},
	} {
		t.Run(name, func(t *testing.T) {
			m := base("4.8.4813.0", "10.0.17763.1")
			m[c.file] = []byte("MZ")
			dir := write(t, m)
			p := filepath.Join(dir, filepath.FromSlash(c.file))
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(p, 0o644)
			f := only(t, engine.ScanFS([]engine.Detector{&nemesiis.Detector{}}, dir, engine.Options{AsRoot: true}))
			if f.Verdict != c.want {
				t.Fatalf("%s %q", f.Verdict, f.Reason)
			}
		})
	}
}
