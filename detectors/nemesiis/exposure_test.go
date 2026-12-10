package nemesiis_test

import (
	"strings"
	"testing"

	"github.com/DefectDojo/earlylight/internal/engine"
)

const (
	siteCfg = "inetpub/wwwroot/web.config"
	switchK = "AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling"
)

func cfg(body string) []byte { return []byte("<configuration>" + body + "</configuration>") }

func TestExposure(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string][]byte
		exposure string
		status   string
	}{
		{"default site, no web.config", nil, "exposed", "vulnerable"},
		{"targetFramework 4.5", map[string][]byte{siteCfg: cfg(`<system.web><httpRuntime targetFramework="4.5"/></system.web>`)}, "exposed", "vulnerable"},
		{"compilation 4.8 only", map[string][]byte{siteCfg: cfg(`<system.web><compilation targetFramework="4.8"/><httpRuntime targetFramework="4.5"/></system.web>`)}, "exposed", "vulnerable"},
		{"targetFramework 4.6.2", map[string][]byte{siteCfg: cfg(`<system.web><httpRuntime targetFramework="4.6.2"/></system.web>`)}, "mitigated", "mitigated"},
		{"targetFramework 4.8", map[string][]byte{siteCfg: cfg(`<system.web><httpRuntime targetFramework="4.8"/></system.web>`)}, "mitigated", "mitigated"},
		{"switch off", map[string][]byte{siteCfg: cfg(`<appSettings><add key="` + switchK + `" value="false"/></appSettings>`)}, "mitigated", "mitigated"},
		{"switch on beats 4.8", map[string][]byte{siteCfg: cfg(`<appSettings><add key="` + switchK + `" value="true"/></appSettings><system.web><httpRuntime targetFramework="4.8"/></system.web>`)}, "exposed", "vulnerable"},
		{"Aspnet.config override", map[string][]byte{fw64 + "Aspnet.config": cfg(`<runtime><AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false"/></runtime>`)}, "mitigated", "mitigated"},
		{"root web.config off, site clears", map[string][]byte{
			fw64 + "Config/web.config": cfg(`<appSettings><add key="` + switchK + `" value="false"/></appSettings>`),
			siteCfg:                    cfg(`<appSettings><clear/></appSettings>`)}, "exposed", "vulnerable"},
		{"root web.config off", map[string][]byte{fw64 + "Config/web.config": cfg(`<appSettings><add key="` + switchK + `" value="false"/></appSettings>`)}, "mitigated", "mitigated"},
		{"DTD in web.config", map[string][]byte{siteCfg: []byte(`<!DOCTYPE c [<!ENTITY a "a">]><configuration/>`)}, "unknown", "vulnerable"},
		{"appSettings file", map[string][]byte{siteCfg: cfg(`<appSettings file="x.config"/>`)}, "unknown", "vulnerable"},
		{"no IIS", map[string][]byte{ahc: nil}, "no-iis", "vulnerable"},
		{"filter not registered", map[string][]byte{ahc: []byte(`<configuration><system.applicationHost><sites><site name="s"><application path="/"><virtualDirectory path="/" physicalPath="C:\s"/></application></site></sites></system.applicationHost></configuration>`)}, "not-registered", "vulnerable"},
		{"site on D:", map[string][]byte{ahc: []byte(strings.Replace(appHost, `%SystemDrive%\inetpub\wwwroot`, `D:\sites\www`, 1))}, "unknown", "vulnerable"},
		{"unparsable applicationHost.config", map[string][]byte{ahc: []byte("<configuration>")}, "unknown", "vulnerable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := base("4.8.4805.0", "10.0.17763.1")
			for p, b := range c.files {
				if b == nil {
					delete(m, p)
					continue
				}
				m[p] = b
			}
			f := only(t, scanFS(t, m))
			if f.Verdict != engine.Vulnerable || f.Facts["exposure"] != c.exposure || f.Facts["status"] != c.status {
				t.Fatalf("verdict %s exposure %q status %q: %v", f.Verdict, f.Facts["exposure"], f.Facts["status"], f.Facts)
			}
		})
	}
}

func TestProducts(t *testing.T) {
	m := base("4.8.4805.0", "10.0.17763.1")
	m[ahc] = []byte(strings.Replace(appHost, `<bindings>`, `<application path="/ClientWebService" applicationPool="DefaultAppPool"><virtualDirectory path="/" physicalPath="C:\Program Files\Update Services\WebServices\ClientWebService"/></application><bindings>`, 1))
	f := only(t, scanFS(t, m))
	if f.Facts["products"] != "WSUS" {
		t.Fatalf("%v", f.Facts)
	}
}
