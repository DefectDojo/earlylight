package nemesiis

import (
	"fmt"
	"sort"
	"strings"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/iisconf"
)

// exposed is what the configuration says about one runtime: facts for
// the finding, never a verdict.
type exposed struct {
	status  string // exposed, mitigated, unknown, no-iis, not-registered, no-applications
	summary string
	facts   map[string]string
}

// readConf returns a kept configuration file by its lowered path. state
// is "read", "absent", "case" (two entries differ only in case) or the
// reason it was not read.
func (s *scan) readConf(lp string) ([]byte, string) {
	if s.confIdx == nil {
		s.confIdx = map[string][]string{}
		for p := range s.confs {
			s.confIdx[lower(p)] = append(s.confIdx[lower(p)], p)
		}
	}
	var found [][]byte
	for _, p := range s.confIdx[lp] {
		found = append(found, s.confs[p])
	}
	switch {
	case len(found) > 1:
		return nil, "two entries for " + lp + " differ only in letter case"
	case len(found) == 1:
		return found[0], "read"
	}
	if why, ok := s.gapAt(lp); ok {
		return nil, "not read (" + why + ")"
	}
	if s.full {
		return nil, "not kept: the detector's limits on configuration files were reached"
	}
	return nil, "absent"
}

// appVerdict is one IIS application's legacy path handling.
type appVerdict struct {
	status string // exposed, mitigated, unknown
	text   string
}

func (s *scan) exposure(w *system, clr string) exposed {
	e := exposed{facts: map[string]string{}}
	hostPath := w.root + "/windows/system32/inetsrv/config/applicationhost.config"
	data, state := s.readConf(hostPath)
	switch state {
	case "read":
	case "absent":
		e.status, e.summary = "no-iis", "no IIS configuration (applicationHost.config) was found, so no IIS site runs it here"
		e.facts["iis"] = "applicationHost.config not found"
		e.facts["exposure"] = e.status
		return e
	default:
		e.status, e.summary = "unknown", "whether IIS runs it is not known: applicationHost.config "+state
		e.facts["iis"] = "applicationHost.config " + state
		e.facts["exposure"] = e.status
		return e
	}
	h, err := iisconf.ParseHost(data)
	if err != nil {
		e.status, e.summary = "unknown", "applicationHost.config could not be parsed, so whether IIS runs it is not known"
		e.facts["iis"] = "applicationHost.config unparsable"
		e.facts["exposure"] = e.status
		return e
	}
	e.facts["iis"] = fmt.Sprintf("applicationHost.config lists %d applications", len(h.Apps))
	if h.Truncated {
		e.facts["iis"] += " (more not read)"
	}
	if h.FilterFor(clr) {
		e.facts["aspnet_filter"] = "registered and enabled (the cookieless-session ISAPI filter the published path uses)"
	} else {
		e.facts["aspnet_filter"] = "not registered for " + clr
	}
	if !h.Registered(clr) {
		e.status = "not-registered"
		e.summary = "ASP.NET " + clr + " is not registered with IIS (no aspnet_filter.dll, managed engine module or ASP.NET ISAPI extension in applicationHost.config)"
		e.facts["exposure"] = e.status
		return e
	}
	want := "v4.0"
	if clr == clr2 {
		want = "v2.0"
	}
	var apps []iisconf.App
	for _, a := range h.Apps {
		p, ok := h.Pools[strings.ToLower(a.Pool)]
		if !ok || strings.EqualFold(p.Runtime, want) {
			apps = append(apps, a)
		}
	}
	if len(apps) == 0 {
		e.status = "no-applications"
		e.summary = "ASP.NET " + clr + " is registered with IIS, but no application pool in applicationHost.config runs it"
		if h.Truncated {
			e.status, e.summary = "unknown", "ASP.NET "+clr+" is registered with IIS; applicationHost.config lists more applications than were read"
		}
		e.facts["exposure"] = e.status
		return e
	}
	var lines []string
	counts := map[string]int{}
	var products []string
	for _, a := range apps {
		av := s.app(w, h, a, clr)
		counts[av.status]++
		lines = append(lines, av.text)
		if p := product(a); p != "" {
			products = append(products, p)
		}
	}
	sort.Strings(lines)
	if len(lines) > 16 {
		lines = append(lines[:16], fmt.Sprintf("and %d more", len(lines)-16))
	}
	e.facts["applications"] = strings.Join(lines, "; ")
	if len(products) > 0 {
		sort.Strings(products)
		e.facts["products"] = strings.Join(dedup(products), ", ")
	}
	switch {
	case counts["exposed"] > 0:
		e.status = "exposed"
		e.summary = fmt.Sprintf("IIS runs it with the ASP.NET filter registered; %d of %d applications keep legacy path handling on, which the published path needs", counts["exposed"], len(apps))
	case counts["unknown"] > 0 || h.Truncated:
		e.status = "unknown"
		e.summary = "IIS runs it; whether legacy path handling is off in every application is not known"
	default:
		e.status = "mitigated"
		e.summary = "IIS runs it; every application read turns legacy path handling off, which removes the published path until the update (not a fix)"
		e.facts["mitigation"] = "legacy path handling off in every application"
	}
	e.facts["exposure"] = e.status
	return e
}

// product names a product with a known default exposure, from the
// application's path and directory as applicationHost.config writes them.
func product(a iisconf.App) string {
	p, dir := strings.ToLower(a.Path), strings.ToLower(a.PhysicalPath)
	switch {
	case strings.Contains(dir, `update services\webservices`) || p == "/clientwebservice":
		return "WSUS"
	case p == "/rdweb" || strings.Contains(dir, `\rdweb\`) || strings.HasSuffix(dir, `\rdweb`):
		return "RD Web Access"
	case p == "/owa" && strings.Contains(dir, "exchange server"):
		return "Exchange OWA"
	case strings.Contains(dir, `\wss\virtualdirectories`) || strings.Contains(dir, "web server extensions"):
		return "SharePoint"
	}
	return ""
}

func dedup(xs []string) []string {
	var out []string
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// sysPath maps a Windows path as IIS writes it to a lowered path in the
// scan: %SystemDrive% and C: are the drive root holding Windows. ok is
// false for a path on another drive or through another variable.
func sysPath(root, p string) (string, bool) {
	q := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	lq := lower(q)
	switch {
	case strings.HasPrefix(lq, "%systemdrive%"):
		q = q[len("%systemdrive%"):]
	case strings.HasPrefix(lq, "%systemroot%"), strings.HasPrefix(lq, "%windir%"):
		q = "/windows" + q[strings.IndexByte(q[1:], '%')+2:]
	case len(lq) >= 2 && lq[0] == 'c' && lq[1] == ':':
		q = q[2:]
	default:
		return "", false
	}
	if strings.Contains(q, "%") || strings.Contains(q, "/../") || strings.HasSuffix(q, "/..") {
		return "", false
	}
	q = strings.TrimRight(q, "/")
	if !strings.HasPrefix(q, "/") {
		q = "/" + q
	}
	return root + lower(q), true
}

// webConfig reads one web.config on the system drive. state "absent" is a
// file that is not there (the defaults apply).
func (s *scan) webConfig(lp string) (*iisconf.WebConfig, string) {
	data, state := s.readConf(lp)
	if state != "read" {
		return nil, state
	}
	wc, err := iisconf.ParseWebConfig(data)
	if err != nil {
		return nil, "unparsable"
	}
	return wc, "read"
}

// app decides one application's legacy path handling: an appSettings
// switch (machine.config, root web.config, then the web.config of every
// URL level from the site root down to the application, in that order)
// wins over Aspnet.config's
// AppContextSwitchOverrides, which wins over the default the httpRuntime
// targetFramework sets (on below 4.6.2 and when absent).
func (s *scan) app(w *system, h *iisconf.Host, a iisconf.App, clr string) appVerdict {
	name := a.Site + a.Path
	pool := h.Pools[strings.ToLower(a.Pool)]
	label := fmt.Sprintf("%s (pool %s, %s)", name, a.Pool, a.PhysicalPath)
	appDir, onDrive := sysPath(w.root, a.PhysicalPath)
	if !onDrive {
		return appVerdict{"unknown", label + ": the directory is not on the drive scanned, so its web.config was not read (the published path needs a site on the system drive)"}
	}
	if clr == clr2 {
		return appVerdict{"exposed", label + ": on the system drive; .NET 3.5 has no switch for legacy path handling"}
	}
	fw := "framework64"
	if pool.Bit32 || !s.hasDir(w.root+"/windows/microsoft.net/framework64/"+clr) {
		fw = "framework"
	}
	cfgDir := w.root + "/windows/microsoft.net/" + fw + "/" + clr
	chain, why := configChain(w, h, a, cfgDir, appDir)
	if why != "" {
		return appVerdict{"unknown", label + ": " + why}
	}
	self := a.Site + "/" + a.Path
	for _, lp := range h.Locations {
		if covers(lp, self) {
			return appVerdict{"unknown", label + ": applicationHost.config sets appSettings or httpRuntime in " + locName(lp) + ", which applies to this application and is not evaluated"}
		}
	}
	if h.MoreLocations {
		return appVerdict{"unknown", label + ": applicationHost.config has more <location> elements setting appSettings or httpRuntime than were read"}
	}
	sw, tf := iisconf.Unset, ""
	for i, c := range chain {
		p := c.path
		wc, state := s.webConfig(p)
		switch {
		case state == "absent":
			continue // nothing set there: the defaults or the parent's
		case state != "read":
			return appVerdict{"unknown", label + ": " + p + " " + state}
		case wc.External != "":
			return appVerdict{"unknown", label + ": " + p + " takes appSettings from " + quote(wc.External) + ", which was not read"}
		case wc.Bad != "":
			return appVerdict{"unknown", label + ": " + p + " sets the switch to " + quote(wc.Bad)}
		case wc.MoreLocated:
			return appVerdict{"unknown", label + ": " + p + " has more <location> elements setting appSettings or httpRuntime than were read"}
		case wc.NoInherit && i < len(chain)-1:
			return appVerdict{"unknown", label + ": " + p + " sets appSettings or httpRuntime with inheritInChildApplications=\"false\", which is not evaluated for an application below it"}
		}
		for _, lp := range wc.Located {
			full := lp
			if c.url != "" {
				full = c.url + "/" + lp
			}
			if covers(full, self) {
				return appVerdict{"unknown", label + ": " + p + " sets appSettings or httpRuntime in " + locName(lp) + ", which applies to this application and is not evaluated"}
			}
		}
		sw = iisconf.Merge(sw, wc)
		if wc.TargetFramework != "" && i >= 1 {
			tf = wc.TargetFramework
		}
	}
	switch sw {
	case iisconf.On:
		return appVerdict{"exposed", label + ": appSettings set " + iisconf.Switch + " true (legacy path handling on)"}
	case iisconf.Off:
		return appVerdict{"mitigated", label + ": appSettings set " + iisconf.Switch + " false (legacy path handling off)"}
	}
	acPath := cfgDir + "/aspnet.config"
	data, state := s.readConf(acPath)
	switch state {
	case "read":
		o, err := iisconf.SwitchOverride(data)
		if err != nil {
			return appVerdict{"unknown", label + ": Aspnet.config could not be parsed"}
		}
		switch o {
		case iisconf.On:
			return appVerdict{"exposed", label + ": Aspnet.config's AppContextSwitchOverrides sets legacy path handling on"}
		case iisconf.Off:
			return appVerdict{"mitigated", label + ": Aspnet.config's AppContextSwitchOverrides sets legacy path handling off"}
		}
	case "absent":
	default:
		return appVerdict{"unknown", label + ": Aspnet.config " + state}
	}
	legacy, ok := iisconf.TargetsLegacy(tf)
	switch {
	case !ok:
		return appVerdict{"unknown", label + ": httpRuntime targetFramework " + quote(tf) + " does not parse"}
	case legacy && tf == "":
		return appVerdict{"exposed", label + ": no httpRuntime targetFramework, so legacy path handling is on by default"}
	case legacy:
		return appVerdict{"exposed", label + ": httpRuntime targetFramework " + tf + " (below 4.6.2) keeps legacy path handling on"}
	}
	return appVerdict{"mitigated", label + ": httpRuntime targetFramework " + tf + " (4.6.2 or later) turns legacy path handling off"}
}

// hasDir reports whether any kept file lies under a lowered directory.
func (s *scan) hasDir(lp string) bool {
	for p := range s.pes {
		if strings.HasPrefix(lower(p), lp+"/") {
			return true
		}
	}
	for p := range s.confs {
		if strings.HasPrefix(lower(p), lp+"/") {
			return true
		}
	}
	return false
}

// confLevel is one configuration file an application inherits from. url
// is the site and URL path of its directory ("Default Web Site//app"),
// which a <location path> in it is relative to; "" for machine.config and
// the root web.config, whose location paths name the site.
type confLevel struct{ path, url string }

// configChain lists the configuration files an application's settings
// come from, parent first: machine.config, the root web.config, then the
// web.config of each URL level from the site root down to the
// application. A level is the directory IIS maps that URL to: the
// deepest application, then virtual directory, at or above it, plus the
// rest of the path. why is set when a level cannot be placed.
func configChain(w *system, h *iisconf.Host, a iisconf.App, cfgDir, appDir string) ([]confLevel, string) {
	chain := []confLevel{{cfgDir + "/config/machine.config", ""}, {cfgDir + "/config/web.config", ""}}
	segs := splitURL(a.Path)
	for i := 0; i < len(segs); i++ {
		u := "/" + strings.Join(segs[:i], "/")
		if h.Truncated {
			return nil, "applicationHost.config lists more applications than were read, so the configuration of " + u + " above it is not known"
		}
		dir, why := urlDir(h, a.Site, u)
		if why != "" {
			return nil, why
		}
		d, ok := sysPath(w.root, dir)
		if !ok {
			return nil, "the directory of " + u + " (" + dir + "), whose web.config it inherits, is not on the drive scanned"
		}
		chain = append(chain, confLevel{d + "/web.config", a.Site + "/" + u})
	}
	return append(chain, confLevel{appDir + "/web.config", a.Site + "/" + a.Path}), ""
}

// urlDir maps a URL path of a site to its directory as written.
func urlDir(h *iisconf.Host, site, u string) (string, string) {
	var best *iisconf.App
	for i := range h.Apps {
		b := &h.Apps[i]
		if strings.EqualFold(b.Site, site) && under(u, b.Path) && (best == nil || len(splitURL(b.Path)) > len(splitURL(best.Path))) {
			best = b
		}
	}
	if best == nil {
		return "", "no application of the site holds " + u + ", whose web.config it inherits"
	}
	if best.MoreVirtualDirs {
		return "", "application " + best.Site + best.Path + " lists more virtual directories than were read"
	}
	dir, at := best.PhysicalPath, splitURL(best.Path)
	for _, vd := range best.VirtualDirs {
		full := append(append([]string{}, splitURL(best.Path)...), splitURL(vd.Path)...)
		if under(u, "/"+strings.Join(full, "/")) && len(full) > len(at) {
			dir, at = vd.PhysicalPath, full
		}
	}
	if rest := splitURL(u)[len(at):]; len(rest) > 0 {
		dir = strings.TrimRight(dir, `\/`) + `\` + strings.Join(rest, `\`)
	}
	return dir, ""
}

// splitURL splits a URL path into lowered segments ("/" is none).
func splitURL(p string) []string {
	p = strings.Trim(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")), "/")
	if p == "" {
		return nil
	}
	var out []string
	for _, x := range strings.Split(p, "/") {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

// under reports whether URL path u is p or below it.
func under(u, p string) bool {
	us, ps := splitURL(u), splitURL(p)
	if len(ps) > len(us) {
		return false
	}
	for i := range ps {
		if us[i] != ps[i] {
			return false
		}
	}
	return true
}

// covers reports whether a <location path> ("Site/url", "" for every
// site) applies at an application's root: it names the application or a
// URL level above it.
func covers(loc, app string) bool {
	return under(app, loc)
}

func locName(p string) string {
	if p == "" {
		return "a <location> without a path"
	}
	return "<location path=" + quote(p) + ">"
}
