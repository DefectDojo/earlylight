package nemesiis

import (
	"regexp"
	"strings"
)

// role is what a file is to the detector.
type role int

const (
	roleNone role = iota
	roleSystemWeb
	roleFilter    // aspnet_filter.dll, the cookieless-session ISAPI filter
	roleISAPI     // aspnet_isapi.dll
	roleEngine    // webengine4.dll / webengine.dll, the integrated-pipeline module
	roleAspnetCfg // Aspnet.config, AppContextSwitchOverrides
	roleMachine   // Config/machine.config
	roleRootWeb   // Config/web.config, the root web.config
	roleKernel    // System32/kernel32.dll, the Windows build on a filesystem
	roleAppHost   // System32/inetsrv/config/applicationHost.config
	roleWebConfig // a web.config anywhere else (a site or application)
)

// place is where a file sits: the drive root it belongs to (the
// directory holding Windows, lowercased, "" for the scan's root), the
// role, the runtime directory ("v4.0.30319", "v2.0.50727") and whether it
// is a GAC copy (the one ASP.NET loads) or a Framework64 one.
type place struct {
	root  string
	role  role
	clr   string
	gac   bool
	bit64 bool
}

const (
	clr2 = "v2.0.50727"
	clr4 = "v4.0.30319"
)

var (
	frameworkFile = regexp.MustCompile(`^(.*?)/windows/microsoft\.net/(framework|framework64)/(v2\.0\.50727|v4\.0\.30319)/(system\.web\.dll|aspnet_filter\.dll|aspnet_isapi\.dll|webengine4\.dll|webengine\.dll|aspnet\.config|config/web\.config|config/machine\.config)$`)
	gac4          = regexp.MustCompile(`^(.*?)/windows/microsoft\.net/assembly/gac_(32|64)/system\.web/[^/]+/system\.web\.dll$`)
	gac2          = regexp.MustCompile(`^(.*?)/windows/assembly/gac_(32|64)/system\.web/[^/]+/system\.web\.dll$`)
	systemFile    = regexp.MustCompile(`^(.*?)/windows/system32/(kernel32\.dll|inetsrv/config/applicationhost\.config)$`)
)

// lower lowercases ASCII letters only, so a lowered path has the
// original's byte offsets: Windows compares names case-insensitively.
func lower(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

// classify places a path (already lowered, slash separated).
func classify(lp string) place {
	if m := frameworkFile.FindStringSubmatch(lp); m != nil {
		p := place{root: m[1], clr: m[3], bit64: m[2] == "framework64"}
		switch m[4] {
		case "system.web.dll":
			p.role = roleSystemWeb
		case "aspnet_filter.dll":
			p.role = roleFilter
		case "aspnet_isapi.dll":
			p.role = roleISAPI
		case "webengine4.dll":
			if p.clr != clr4 {
				return place{}
			}
			p.role = roleEngine
		case "webengine.dll":
			if p.clr != clr2 {
				return place{}
			}
			p.role = roleEngine
		case "aspnet.config":
			p.role = roleAspnetCfg
		case "config/web.config":
			p.role = roleRootWeb
		case "config/machine.config":
			p.role = roleMachine
		}
		return p
	}
	if m := gac4.FindStringSubmatch(lp); m != nil {
		return place{root: m[1], role: roleSystemWeb, clr: clr4, gac: true, bit64: m[2] == "64"}
	}
	if m := gac2.FindStringSubmatch(lp); m != nil {
		return place{root: m[1], role: roleSystemWeb, clr: clr2, gac: true, bit64: m[2] == "64"}
	}
	if m := systemFile.FindStringSubmatch(lp); m != nil {
		if m[2] == "kernel32.dll" {
			return place{root: m[1], role: roleKernel}
		}
		return place{root: m[1], role: roleAppHost}
	}
	if strings.HasSuffix(lp, "/web.config") && !strings.Contains(lp, "/windows/winsxs/") && !strings.Contains(lp, "/windows/microsoft.net/") {
		return place{role: roleWebConfig}
	}
	return place{}
}

// isPE reports a role read as a PE file.
func (r role) isPE() bool {
	return r == roleSystemWeb || r == roleFilter || r == roleISAPI || r == roleEngine || r == roleKernel
}

// skippedRoot reports a Windows directory that is not the running system:
// the Hyper-V utility VM a Windows base layer carries, and a previous
// installation kept by an upgrade.
func skippedRoot(root string, image bool) bool {
	if image && (root == "/utilityvm" || strings.HasPrefix(root, "/utilityvm/")) {
		return true
	}
	return strings.HasSuffix(root, "/windows.old")
}
