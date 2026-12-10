package iisconf

import (
	"sort"
	"strconv"
	"strings"
)

// Host is what applicationHost.config says about ASP.NET.
type Host struct {
	// Filters lists the ISAPI filters whose DLL is aspnet_filter.dll, by
	// runtime directory ("v4.0.30319", "v2.0.50727") and bitness.
	Filters []Filter
	// ManagedEngines lists the webengine4.dll / webengine.dll modules
	// registered in globalModules.
	ManagedEngines []string
	// ISAPIAllowed lists aspnet_isapi.dll paths allowed in
	// isapiCgiRestriction.
	ISAPIAllowed []string
	Pools        map[string]Pool
	Apps         []App
	// Truncated is set when the file lists more sites than are kept.
	Truncated bool
	// Locations lists the path of every <location> that sets appSettings
	// or system.web's httpRuntime ("" for one with no path, or for those
	// set outside any <location>). MoreLocations is set when there were
	// more than MaxLocations.
	Locations     []string
	MoreLocations bool
}

// Filter is one ASP.NET ISAPI filter.
type Filter struct {
	Name, Path, Runtime string
	Enabled             bool
}

// Pool is an application pool.
type Pool struct {
	// Runtime is managedRuntimeVersion: "v4.0", "v2.0" or "" (no managed
	// code).
	Runtime string
	// Bit32 is enable32BitAppOnWin64.
	Bit32 bool
}

// App is one application of one site.
type App struct {
	Site, Path, Pool string
	// PhysicalPath is the root virtual directory's path as written.
	PhysicalPath string
	// VirtualDirs are the application's other virtual directories.
	// MoreVirtualDirs is set when it lists more than MaxVirtualDirs.
	VirtualDirs     []VirtualDir
	MoreVirtualDirs bool
	Bindings        []string
}

// VirtualDir is a virtual directory below an application's root: Path is
// relative to the application ("/images"), PhysicalPath as written.
type VirtualDir struct {
	Path, PhysicalPath string
}

// Limits.
const (
	MaxApps        = 512
	MaxVirtualDirs = 64
	MaxLocations   = 512
)

// setsLegacyInputs reports whether a configuration scope sets appSettings
// or system.web's httpRuntime, which decide legacy path handling.
func setsLegacyInputs(e *Element) bool {
	return e.Child("appsettings") != nil || e.Path("system.web", "httpruntime") != nil
}

// ParseHost reads applicationHost.config.
func ParseHost(data []byte) (*Host, error) {
	root, err := Parse(data)
	if err != nil {
		return nil, err
	}
	h := &Host{Pools: map[string]Pool{}}
	ah := root.Child("system.applicationhost")
	ws := root.Child("system.webserver")
	if ah != nil {
		defRuntime, def32 := "v4.0", false
		if pools := ah.Child("applicationpools"); pools != nil {
			if d := pools.Child("applicationpooldefaults"); d != nil {
				if v, ok := d.Attr("managedruntimeversion"); ok {
					defRuntime = v
				}
				def32 = boolAttr(d, "enable32bitapponwin64", false)
			}
			for _, a := range pools.Children {
				if a.Name != "add" {
					continue
				}
				p := Pool{Runtime: defRuntime, Bit32: def32}
				if v, ok := a.Attr("managedruntimeversion"); ok {
					p.Runtime = v
				}
				p.Bit32 = boolAttr(a, "enable32bitapponwin64", p.Bit32)
				h.Pools[strings.ToLower(a.Attrs["name"])] = p
			}
		}
		if sites := ah.Child("sites"); sites != nil {
			defPool := "DefaultAppPool"
			if d := sites.Child("applicationdefaults"); d != nil {
				if v, ok := d.Attr("applicationpool"); ok {
					defPool = v
				}
			}
			for _, s := range sites.Children {
				if s.Name != "site" {
					continue
				}
				sitePool := defPool
				if d := s.Child("applicationdefaults"); d != nil {
					if v, ok := d.Attr("applicationpool"); ok {
						sitePool = v
					}
				}
				var binds []string
				if b := s.Child("bindings"); b != nil {
					for _, x := range b.Children {
						if x.Name == "binding" && len(binds) < 16 {
							binds = append(binds, x.Attrs["protocol"]+" "+x.Attrs["bindinginformation"])
						}
					}
				}
				for _, a := range s.Children {
					if a.Name != "application" {
						continue
					}
					if len(h.Apps) >= MaxApps {
						h.Truncated = true
						break
					}
					app := App{Site: s.Attrs["name"], Path: a.Attrs["path"], Pool: sitePool, Bindings: binds}
					if v, ok := a.Attr("applicationpool"); ok {
						app.Pool = v
					}
					for _, vd := range a.Children {
						switch {
						case vd.Name != "virtualdirectory":
						case vd.Attrs["path"] == "/":
							app.PhysicalPath = vd.Attrs["physicalpath"]
						case len(app.VirtualDirs) >= MaxVirtualDirs:
							app.MoreVirtualDirs = true
						default:
							app.VirtualDirs = append(app.VirtualDirs, VirtualDir{Path: vd.Attrs["path"], PhysicalPath: vd.Attrs["physicalpath"]})
						}
					}
					h.Apps = append(h.Apps, app)
				}
			}
		}
	}
	if setsLegacyInputs(root) {
		h.Locations = append(h.Locations, "")
	}
	for _, loc := range root.Children {
		if loc.Name != "location" || !setsLegacyInputs(loc) {
			continue
		}
		if len(h.Locations) >= MaxLocations {
			h.MoreLocations = true
			break
		}
		h.Locations = append(h.Locations, strings.TrimSpace(loc.Attrs["path"]))
	}
	if ws != nil {
		if f := ws.Child("isapifilters"); f != nil {
			for _, x := range f.Children {
				if x.Name != "filter" {
					continue
				}
				p := x.Attrs["path"]
				if !strings.EqualFold(baseName(p), "aspnet_filter.dll") {
					continue
				}
				h.Filters = append(h.Filters, Filter{Name: x.Attrs["name"], Path: p, Runtime: runtimeDir(p), Enabled: boolAttr(x, "enabled", true)})
			}
		}
		if g := ws.Child("globalmodules"); g != nil {
			for _, x := range g.Children {
				img := baseName(x.Attrs["image"])
				if x.Name == "add" && (strings.EqualFold(img, "webengine4.dll") || strings.EqualFold(img, "webengine.dll")) {
					h.ManagedEngines = append(h.ManagedEngines, x.Attrs["name"])
				}
			}
		}
		if sec := ws.Path("security", "isapicgirestriction"); sec != nil {
			for _, x := range sec.Children {
				if x.Name == "add" && strings.EqualFold(baseName(x.Attrs["path"]), "aspnet_isapi.dll") && boolAttr(x, "allowed", false) {
					h.ISAPIAllowed = append(h.ISAPIAllowed, x.Attrs["path"])
				}
			}
		}
	}
	sort.SliceStable(h.Apps, func(i, j int) bool { return h.Apps[i].Site < h.Apps[j].Site })
	return h, nil
}

// FilterFor reports whether an enabled aspnet_filter.dll of the runtime
// directory is registered.
func (h *Host) FilterFor(runtime string) bool {
	for _, f := range h.Filters {
		if f.Enabled && strings.EqualFold(f.Runtime, runtime) {
			return true
		}
	}
	return false
}

// Registered reports whether ASP.NET of the runtime directory is
// registered with IIS: its filter, its managed engine module or its ISAPI
// extension.
func (h *Host) Registered(runtime string) bool {
	if h.FilterFor(runtime) {
		return true
	}
	want := "v4.0"
	if runtime == "v2.0.50727" {
		want = "v2.0"
	}
	for _, m := range h.ManagedEngines {
		if strings.Contains(strings.ToLower(m), strings.ToLower("V4.0")) == (want == "v4.0") {
			return true
		}
	}
	for _, p := range h.ISAPIAllowed {
		if strings.EqualFold(runtimeDir(p), runtime) {
			return true
		}
	}
	return false
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func runtimeDir(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, "\\", "/"), "/")
	for _, s := range parts {
		if strings.HasPrefix(strings.ToLower(s), "v2.0.") || strings.HasPrefix(strings.ToLower(s), "v4.0.") {
			return strings.ToLower(s)
		}
	}
	return ""
}

func boolAttr(e *Element, name string, def bool) bool {
	v, ok := e.Attrs[name]
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return b
}
