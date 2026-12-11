package iisconf

import (
	"strings"
	"testing"
	"unicode/utf16"
)

const host = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" />
      <add name="Legacy" managedRuntimeVersion="v2.0" enable32BitAppOnWin64="true" />
      <applicationPoolDefaults managedRuntimeVersion="v4.0" />
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" /></application>
        <application path="/old" applicationPool="Legacy"><virtualDirectory path="/" physicalPath="D:\old" /></application>
        <bindings><binding protocol="https" bindingInformation="*:443:" /></bindings>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <globalModules><add name="ManagedEngineV4.0_64bit" image="%windir%\Microsoft.NET\Framework64\v4.0.30319\webengine4.dll" /></globalModules>
    <isapiFilters>
      <filter name="ASP.Net_4.0_64bit" path="%windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll" enableCache="true" />
      <filter name="ASP.Net_2.0.50727-64" path="%windir%\Microsoft.NET\Framework64\v2.0.50727\aspnet_filter.dll" enabled="false" />
    </isapiFilters>
  </system.webServer>
</configuration>`

func TestParseHost(t *testing.T) {
	h, err := ParseHost([]byte(host))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Apps) != 2 || h.Apps[0].PhysicalPath != `%SystemDrive%\inetpub\wwwroot` || h.Apps[1].Pool != "Legacy" {
		t.Fatalf("%+v", h.Apps)
	}
	if !h.FilterFor("v4.0.30319") || h.FilterFor("v2.0.50727") || !h.Registered("v4.0.30319") || h.Registered("v2.0.50727") {
		t.Fatalf("%+v", h.Filters)
	}
	if p := h.Pools["legacy"]; p.Runtime != "v2.0" || !p.Bit32 {
		t.Fatalf("%+v", p)
	}
	if p := h.Pools["defaultapppool"]; p.Runtime != "v4.0" {
		t.Fatalf("%+v", p)
	}
}

func utf16le(s string) []byte {
	out := []byte{0xff, 0xfe}
	for _, c := range utf16.Encode([]rune(s)) {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

func TestEncodings(t *testing.T) {
	doc := `<?xml version="1.0" encoding="utf-16"?><configuration><system.web><httpRuntime targetFramework="4.5"/></system.web></configuration>`
	w, err := ParseWebConfig(utf16le(doc))
	if err != nil || w.TargetFramework != "4.5" {
		t.Fatalf("%+v %v", w, err)
	}
	w, err = ParseWebConfig(append([]byte{0xef, 0xbb, 0xbf}, `<configuration><system.web><httpRuntime targetFramework="4.8"/></system.web></configuration>`...))
	if err != nil || w.TargetFramework != "4.8" {
		t.Fatalf("%+v %v", w, err)
	}
}

func TestRefused(t *testing.T) {
	for name, doc := range map[string]string{
		"entity":     `<!DOCTYPE c [<!ENTITY a "aaaa">]><configuration a="&a;"/>`,
		"external":   `<!DOCTYPE c SYSTEM "http://example.invalid/x.dtd"><configuration/>`,
		"deep":       "<configuration>" + strings.Repeat("<a>", MaxDepth+1) + strings.Repeat("</a>", MaxDepth+1) + "</configuration>",
		"two roots":  `<configuration/><configuration/>`,
		"unclosed":   `<configuration><appSettings>`,
		"charset":    `<?xml version="1.0" encoding="shift_jis"?><configuration/>`,
		"not config": `<root/>`,
	} {
		if _, err := ParseWebConfig([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestSwitchMerge(t *testing.T) {
	key := SwitchKey
	parse := func(s string) *WebConfig {
		w, err := ParseWebConfig([]byte(`<configuration><appSettings>` + s + `</appSettings></configuration>`))
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	off := parse(`<add key="` + key + `" value="false"/>`)
	if Merge(Unset, off) != Off {
		t.Fatal("off")
	}
	if Merge(Off, parse(`<clear/>`)) != Unset {
		t.Fatal("clear keeps the parent's value")
	}
	if Merge(Off, parse(`<remove key="`+key+`"/>`)) != Unset {
		t.Fatal("remove keeps the parent's value")
	}
	if Merge(Off, parse(`<add key="other" value="x"/>`)) != Off {
		t.Fatal("an unrelated key drops the parent's value")
	}
	if Merge(Off, parse(`<clear/><add key="`+key+`" value="TRUE"/>`)) != On {
		t.Fatal("clear then add")
	}
	if w := parse(`<add key="` + key + `" value="1"/>`); w.Bad != "1" || w.Switch != Unset {
		t.Fatalf("%+v", w)
	}
	// A location for the root applies; one for a subpath does not.
	w, _ := ParseWebConfig([]byte(`<configuration><location path="." inheritInChildApplications="false"><system.web><httpRuntime targetFramework="4.8"/></system.web></location><location path="sub"><appSettings><add key="` + key + `" value="true"/></appSettings></location></configuration>`))
	if w.TargetFramework != "4.8" || w.Switch != Unset || !w.NoInherit || len(w.Located) != 1 || w.Located[0] != "sub" {
		t.Fatalf("%+v", w)
	}
}

// Review follow-up F5: the readers keep what a nested application's
// configuration chain needs: other virtual directories, and <location>
// elements that set appSettings or httpRuntime.
func TestLocationsAndVirtualDirs(t *testing.T) {
	h, err := ParseHost([]byte(`<configuration><system.applicationHost><sites><site name="s"><application path="/"><virtualDirectory path="/" physicalPath="C:\s"/><virtualDirectory path="/v" physicalPath="C:\v"/></application></site></sites></system.applicationHost>` +
		`<location path="s/a"><appSettings/></location><location path="s/b"><system.web><httpRuntime/></system.web></location><location path=""><system.webServer/></location></configuration>`))
	if err != nil || len(h.Apps) != 1 || h.Apps[0].PhysicalPath != `C:\s` || len(h.Apps[0].VirtualDirs) != 1 || h.Apps[0].VirtualDirs[0] != (VirtualDir{"/v", `C:\v`}) {
		t.Fatalf("%v %+v", err, h)
	}
	if strings.Join(h.Locations, ",") != "s/a,s/b" || h.MoreLocations {
		t.Fatalf("%q", h.Locations)
	}
	many := func(n int, f func(int) string) string {
		var b strings.Builder
		for i := 0; i <= n; i++ {
			b.WriteString(f(i))
		}
		return b.String()
	}
	vd := func(i int) string {
		return `<virtualDirectory path="/v` + strings.Repeat("x", i%7) + `" physicalPath="C:\v"/>`
	}
	loc := func(int) string { return `<location path="s/a"><appSettings/></location>` }
	h, err = ParseHost([]byte(`<configuration><system.applicationHost><sites><site name="s"><application path="/">` + many(MaxVirtualDirs, vd) + `</application></site></sites></system.applicationHost>` + many(MaxLocations, loc) + `</configuration>`))
	if err != nil || !h.Apps[0].MoreVirtualDirs || len(h.Apps[0].VirtualDirs) != MaxVirtualDirs || !h.MoreLocations || len(h.Locations) != MaxLocations {
		t.Fatalf("caps: %v %d %d", err, len(h.Apps[0].VirtualDirs), len(h.Locations))
	}
	w, err := ParseWebConfig([]byte(`<configuration>` + many(MaxLocations, loc) + `</configuration>`))
	if err != nil || !w.MoreLocated || len(w.Located) != MaxLocations {
		t.Fatalf("web.config cap: %v %d", err, len(w.Located))
	}
}

func TestTargetsLegacy(t *testing.T) {
	for tf, want := range map[string]bool{"": true, "4.0": true, "4.5": true, "4.5.2": true, "4.6": true, "4.6.1": true, "4.6.2": false, "4.7": false, "4.7.2": false, "4.8": false, "4.8.1": false, "v4.5": true, "4.6.1.0": true, "4.6.2.0": false} {
		got, ok := TargetsLegacy(tf)
		if !ok || got != want {
			t.Errorf("%q: %v %v", tf, got, ok)
		}
	}
	for _, tf := range []string{"four", "4", "4.x", "4.8.1.0.0", "-1.0", "400.0"} {
		if _, ok := TargetsLegacy(tf); ok {
			t.Errorf("%q parsed", tf)
		}
	}
}

func TestSwitchOverride(t *testing.T) {
	for doc, want := range map[string]Tri{
		`<configuration><runtime><AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" /></runtime></configuration>`:                  Off,
		`<configuration><runtime><AppContextSwitchOverrides value="A=true; Switch.System.IO.UseLegacyPathHandling = true;B=false" /></runtime></configuration>`: On,
		`<configuration><runtime><legacyUnhandledExceptionPolicy enabled="false" /></runtime></configuration>`:                                                  Unset,
		`<configuration><runtime><AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=maybe" /></runtime></configuration>`:                  Unset,
	} {
		got, err := SwitchOverride([]byte(doc))
		if err != nil || got != want {
			t.Errorf("%s: %v %v", doc, got, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(host))
	f.Add(utf16le(`<configuration><appSettings/></configuration>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseHost(b)
		_, _ = ParseWebConfig(b)
		_, _ = SwitchOverride(b)
	})
}
