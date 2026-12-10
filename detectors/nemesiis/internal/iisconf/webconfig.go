package iisconf

import (
	"strconv"
	"strings"
)

// Switch is the AppContext switch whose legacy behaviour NemesIIS needs.
const Switch = "Switch.System.IO.UseLegacyPathHandling"

// SwitchKey is the appSettings key ASP.NET reads the switch from.
const SwitchKey = "AppContext.SetSwitch:" + Switch

// Tri is a yes / no / not said value.
type Tri int

const (
	Unset Tri = iota
	On
	Off
)

// WebConfig is what a web.config says about legacy path handling.
type WebConfig struct {
	// TargetFramework is httpRuntime's targetFramework as written ("" when
	// absent).
	TargetFramework string
	// HasHTTPRuntime is set when an httpRuntime element applies to the
	// application root.
	HasHTTPRuntime bool
	// Switch is the appSettings value of the switch.
	Switch Tri
	// External names an appSettings file or configSource the switch may be
	// set in, which was not read.
	External string
	// Cleared is set when appSettings has <clear/>, which drops what a
	// parent configuration set.
	Cleared bool
	// Reset is set when a <clear/> or a <remove> of the switch's key
	// drops a parent's value and nothing in this file sets it after.
	Reset bool
	// Bad is a switch value that is neither true nor false.
	Bad string
	// Located lists the path of every <location> below this file's
	// directory ("sub", or "Site/app" in machine.config and the root
	// web.config) that sets appSettings or httpRuntime; they are not merged
	// in. MoreLocated is set when there were more than MaxLocations.
	Located     []string
	MoreLocated bool
	// NoInherit is set when appSettings or httpRuntime of this file sit in
	// a <location> with inheritInChildApplications="false": they apply to
	// this directory's application, not to applications below it.
	NoInherit bool
}

// Merge applies a child configuration's switch over its parent's value:
// machine.config, then the root web.config, then the site's, then the
// application's.
func Merge(parent Tri, child *WebConfig) Tri {
	switch {
	case child == nil:
		return parent
	case child.Switch != Unset:
		return child.Switch
	case child.Reset:
		return Unset
	}
	return parent
}

// ParseWebConfig reads a web.config (or the framework's root web.config).
func ParseWebConfig(data []byte) (*WebConfig, error) {
	root, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if root.Name != "configuration" {
		return nil, ErrUnparsable
	}
	w := &WebConfig{}
	apply := func(scope *Element) {
		if hr := scope.Path("system.web", "httpruntime"); hr != nil {
			w.HasHTTPRuntime = true
			if v, ok := hr.Attr("targetframework"); ok {
				w.TargetFramework = strings.TrimSpace(v)
			}
		}
		if as := scope.Child("appsettings"); as != nil {
			for _, k := range []string{"configsource", "file"} {
				if v, ok := as.Attr(k); ok && v != "" {
					w.External = v
				}
			}
			for _, x := range as.Children {
				switch x.Name {
				case "clear":
					w.Switch, w.Cleared, w.Reset = Unset, true, true
				case "remove":
					if strings.EqualFold(strings.TrimSpace(x.Attrs["key"]), SwitchKey) {
						w.Switch, w.Reset = Unset, true
					}
				case "add":
					if strings.EqualFold(strings.TrimSpace(x.Attrs["key"]), SwitchKey) {
						switch strings.ToLower(strings.TrimSpace(x.Attrs["value"])) {
						case "true":
							w.Switch = On
						case "false":
							w.Switch = Off
						default:
							// Neither true nor false: what the
							// runtime makes of it is not decided
							// here.
							w.Switch, w.Bad = Unset, x.Attrs["value"]
						}
					}
				}
			}
		}
	}
	apply(root)
	for _, loc := range root.Children {
		if loc.Name != "location" {
			continue
		}
		p := strings.TrimSpace(loc.Attrs["path"])
		switch {
		case p == "" || p == ".":
			apply(loc)
			if v, _ := loc.Attr("inheritinchildapplications"); strings.EqualFold(strings.TrimSpace(v), "false") && setsLegacyInputs(loc) {
				w.NoInherit = true
			}
		case !setsLegacyInputs(loc):
		case len(w.Located) >= MaxLocations:
			w.MoreLocated = true
		default:
			w.Located = append(w.Located, p)
		}
	}
	return w, nil
}

// TargetsLegacy reports whether a targetFramework value keeps legacy path
// handling on (absent, or below 4.6.2). ok is false for a value that does
// not parse.
func TargetsLegacy(tf string) (legacy bool, ok bool) {
	if tf == "" {
		return true, true
	}
	s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(tf), "v"), "V")
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return false, false
	}
	n := [3]int{}
	for i, p := range parts {
		x, err := strconv.Atoi(p)
		if err != nil || x < 0 || x > 99 {
			return false, false
		}
		if i < 3 {
			n[i] = x
		}
	}
	ver := n[0]*10000 + n[1]*100 + n[2]
	return ver < 40602, true
}

// SwitchOverride reads Aspnet.config's AppContextSwitchOverrides for the
// switch.
func SwitchOverride(data []byte) (Tri, error) {
	root, err := Parse(data)
	if err != nil {
		return Unset, err
	}
	o := root.Path("runtime", "appcontextswitchoverrides")
	if o == nil {
		return Unset, nil
	}
	out := Unset
	for _, kv := range strings.Split(o.Attrs["value"], ";") {
		k, val, ok := strings.Cut(kv, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), Switch) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "true":
			out = On
		case "false":
			out = Off
		}
	}
	return out, nil
}
