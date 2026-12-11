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

// hostWith is appHost with more applications in the default site, and
// more elements at the end of the configuration.
func hostWith(apps, tail string) []byte {
	h := strings.Replace(appHost, `<bindings>`, apps+`<bindings>`, 1)
	return []byte(strings.Replace(h, `</configuration>`, tail+`</configuration>`, 1))
}

func sw(v string) string {
	return `<appSettings><add key="` + switchK + `" value="` + v + `"/></appSettings>`
}

// Review follow-up F5: a nested application inherits the web.config of
// every URL level above it (intermediate applications, virtual
// directories and plain directories), and a <location> that applies to it
// is not silently left out.
func TestNestedExposure(t *testing.T) {
	app := func(path, pool, dir, vdirs string) string {
		return `<application path="` + path + `" applicationPool="` + pool + `"><virtualDirectory path="/" physicalPath="` + dir + `"/>` + vdirs + `</application>`
	}
	rootOff := cfg(sw("false"))
	cases := []struct {
		name     string
		apps     string
		tail     string
		files    map[string][]byte
		exposure string
	}{
		{"intermediate application turns it on", app("/a", "Classic", `C:\apps\a`, "") + app("/a/b", "DefaultAppPool", `C:\apps\b`, ""),
			"", map[string][]byte{siteCfg: rootOff, "apps/a/web.config": cfg(sw("true"))}, "exposed"},
		{"intermediate application, nothing set", app("/a", "Classic", `C:\apps\a`, "") + app("/a/b", "DefaultAppPool", `C:\apps\b`, ""),
			"", map[string][]byte{siteCfg: rootOff}, "mitigated"},
		{"plain directory below the site root", app("/x/b", "DefaultAppPool", `C:\apps\b`, ""),
			"", map[string][]byte{siteCfg: rootOff, "inetpub/wwwroot/x/web.config": cfg(sw("true"))}, "exposed"},
		{"virtual directory of the root application", app("/v/b", "DefaultAppPool", `C:\apps\b`, ""),
			"", map[string][]byte{siteCfg: rootOff, "vd/web.config": cfg(sw("true")), "inetpub/wwwroot/v/web.config": cfg(sw("false"))}, "exposed"},
		{"intermediate application on D:", app("/a", "Classic", `D:\apps\a`, "") + app("/a/b", "DefaultAppPool", `C:\apps\b`, ""),
			"", map[string][]byte{siteCfg: rootOff}, "unknown"},
		{"location in the site root's web.config", app("/a", "DefaultAppPool", `C:\apps\a`, ""),
			"", map[string][]byte{siteCfg: cfg(sw("false") + `<location path="a">` + sw("true") + `</location>`)}, "unknown"},
		{"location for another path", app("/a", "DefaultAppPool", `C:\apps\a`, ""),
			"", map[string][]byte{siteCfg: cfg(sw("false") + `<location path="other">` + sw("true") + `</location>`)}, "mitigated"},
		{"location in the root web.config", app("/a", "DefaultAppPool", `C:\apps\a`, ""),
			"", map[string][]byte{siteCfg: rootOff, fw64 + "Config/web.config": cfg(`<location path="Default Web Site/a">` + sw("true") + `</location>`)}, "unknown"},
		{"location in applicationHost.config", app("/a", "DefaultAppPool", `C:\apps\a`, ""),
			`<location path="Default Web Site/a">` + sw("true") + `</location>`, map[string][]byte{siteCfg: rootOff}, "unknown"},
		{"applicationHost.config location without appSettings", app("/a", "DefaultAppPool", `C:\apps\a`, ""),
			`<location path="Default Web Site/a"><system.webServer/></location>`, map[string][]byte{siteCfg: rootOff}, "mitigated"},
		{"site root setting not inherited", app("/a", "DefaultAppPool", `C:\apps\a`, ""),
			"", map[string][]byte{siteCfg: cfg(`<location path="." inheritInChildApplications="false">` + sw("false") + `</location>`)}, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := base("4.8.4805.0", "10.0.17763.1")
			h := hostWith(c.apps, c.tail)
			if strings.Contains(c.name, "virtual directory") {
				h = []byte(strings.Replace(string(h), `physicalPath="%SystemDrive%\inetpub\wwwroot" />`, `physicalPath="%SystemDrive%\inetpub\wwwroot" /><virtualDirectory path="/v" physicalPath="C:\vd"/>`, 1))
			}
			m[ahc] = h
			for p, b := range c.files {
				m[p] = b
			}
			f := only(t, scanFS(t, m))
			if f.Verdict != engine.Vulnerable || f.Facts["exposure"] != c.exposure {
				t.Fatalf("verdict %s exposure %q: %s", f.Verdict, f.Facts["exposure"], f.Facts["applications"])
			}
		})
	}
}
