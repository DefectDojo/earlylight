package nemesiis

import (
	"fmt"
	"sort"
	"strings"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/knowledge"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe"
	"github.com/DefectDojo/earlylight/internal/engine"
)

// system is one Windows installation: the directory holding Windows.
type system struct {
	root      string // lowered; "" is the scan's root
	shown     string // as walked
	osVersion string
	runtimes  map[string][]*peFile // clr -> its ASP.NET files
}

// systems groups the runtime files by the drive root they belong to.
func (s *scan) systems() []*system {
	by := map[string]*system{}
	for p, f := range s.pes {
		lp := lower(p)
		pl := classify(lp)
		if pl.role == roleNone || pl.role == roleKernel || skippedRoot(pl.root, s.kind == engine.Image) {
			continue
		}
		w := by[pl.root]
		if w == nil {
			w = &system{root: pl.root, shown: p[:len(pl.root)], runtimes: map[string][]*peFile{}}
			by[pl.root] = w
		}
		w.runtimes[pl.clr] = append(w.runtimes[pl.clr], f)
	}
	out := make([]*system, 0, len(by))
	for _, w := range by {
		for _, fs := range w.runtimes {
			sort.Slice(fs, func(i, j int) bool { return fs[i].path < fs[j].path })
		}
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].root < out[j].root })
	return out
}

func (w *system) name() string {
	if w.shown == "" {
		return "/"
	}
	return w.shown
}

// windowsBuild reads the Windows build: the image configuration's
// os.version for an image's system, else kernel32.dll's file version.
func (s *scan) windowsBuild(w *system) (build int, label, from, why string) {
	if s.kind == engine.Image && w.root == "/files" && w.osVersion != "" {
		if b, ok := knowledge.OSBuild(w.osVersion); ok {
			return b, fmt.Sprintf("%s (build %d)", knowledge.OSName(b), b), "the image's os.version " + w.osVersion, ""
		}
		return 0, "", "", "the image's os.version " + quote(w.osVersion) + " names no Windows build"
	}
	k := w.root + "/windows/system32/kernel32.dll"
	var found []*peFile
	for p, f := range s.pes {
		if lower(p) == k {
			found = append(found, f)
		}
	}
	if why, gap := s.gapAt(k); gap && len(found) == 0 {
		return 0, "", "", "kernel32.dll, which tells the Windows build, was not read (" + why + ")"
	}
	switch {
	case len(found) == 0:
		return 0, "", "", "kernel32.dll, which tells the Windows build, was not found"
	case len(found) > 1:
		return 0, "", "", "two kernel32.dll entries differ only in letter case"
	case found[0].err != nil:
		return 0, "", "", "kernel32.dll's version resource could not be read (" + found[0].err.Error() + ")"
	}
	v := found[0].info.File
	b, ok := knowledge.OSBuild(v.String())
	if !ok {
		return 0, "", "", "kernel32.dll's version " + v.String() + " names no Windows build"
	}
	mapped, name := knowledge.FileBuild(b)
	return mapped, name, "kernel32.dll " + v.String(), ""
}

// copyVerdict is the judgement on one System.Web.dll copy.
type copyVerdict struct {
	f   *peFile
	pl  place
	j   knowledge.Judgement
	ver string
}

// identify checks a file is .NET Framework's System.Web.dll of the
// runtime directory it sits in, by its version resource.
func identify(f *peFile, pl place) string {
	if f.err != nil {
		return "its version resource could not be read (" + f.err.Error() + ")"
	}
	if !f.info.Managed {
		return "it is not a .NET assembly"
	}
	if n := f.info.Strings["OriginalFilename"]; n != "" && !strings.EqualFold(n, "System.Web.dll") {
		return "its version resource names it " + quote(n)
	}
	line, ok := knowledge.LineOf(f.info.File)
	if ok && line.CLR() != pl.clr {
		return "its version " + f.info.File.String() + " does not belong to the runtime directory " + pl.clr
	}
	return ""
}

// unstable is the version-resource flags of a build no update is
// published as. Not VS_FF_PRIVATEBUILD: Microsoft's released .NET
// Framework files set it (FACTS.md).
const unstable = pe.FlagPrerelease | pe.FlagDebug

// judge decides each runtime on one system.
func (s *scan) judge(w *system) []engine.Finding {
	build, label, buildFrom, buildWhy := s.windowsBuild(w)
	var out []engine.Finding
	for _, clr := range []string{clr2, clr4} {
		files := w.runtimes[clr]
		if len(files) == 0 {
			continue
		}
		out = append(out, s.judgeRuntime(w, clr, files, build, label, buildFrom, buildWhy))
	}
	return out
}

func (s *scan) judgeRuntime(w *system, clr string, files []*peFile, build int, label, buildFrom, buildWhy string) engine.Finding {
	facts := map[string]string{"runtime": clr}
	if build != 0 {
		facts["windows_build"] = fmt.Sprint(build)
		facts["windows"] = label
		facts["windows_build_from"] = buildFrom
	} else {
		facts["windows_build"] = "unknown: " + buildWhy
	}
	// Two entries for one name in different letter case: Windows sees
	// one of them, and which one is not known.
	byLower := map[string][]*peFile{}
	for _, f := range files {
		byLower[lower(f.path)] = append(byLower[lower(f.path)], f)
	}
	var copies []copyVerdict
	var markers []string
	gacRead := false
	for _, f := range files {
		lp := lower(f.path)
		pl := classify(lp)
		if pl.role != roleSystemWeb {
			v := "version unreadable"
			if f.err == nil {
				v = f.info.File.String()
			}
			markers = append(markers, f.path+" "+v)
			continue
		}
		c := copyVerdict{f: f, pl: pl}
		if f.err == nil {
			c.ver = f.info.File.String()
		}
		switch why := identify(f, pl); {
		case why != "":
			c.j = knowledge.Judgement{Status: knowledge.Unknown, Reason: f.path + ": " + why}
		case len(byLower[lp]) > 1 && !sameVersions(byLower[lp]):
			c.j = knowledge.Judgement{Status: knowledge.Unknown, Reason: f.path + " has another entry whose name differs only in letter case, with another version; which one Windows loads is not known"}
		default:
			c.j = knowledge.Judge(f.info.File, build, f.info.Flags&unstable != 0)
			if pl.gac {
				gacRead = true
			}
		}
		copies = append(copies, c)
	}
	sort.Strings(markers)
	if len(markers) > 0 {
		facts["aspnet_files"] = strings.Join(markers, "; ")
	}
	path, verdict, reason, fix, line := s.aggregate(w, clr, copies, gacRead)
	if path == "" {
		path = files[0].path
	}
	var vers []string
	for _, c := range copies {
		v := c.ver
		if v == "" {
			v = "unreadable"
		}
		vers = append(vers, c.f.path+" "+v)
	}
	if len(vers) > 0 {
		facts["system_web"] = strings.Join(vers, "; ")
	}
	if line != "" {
		facts["line"] = string(line)
	}
	facts["status"] = string(verdict)
	exp := s.exposure(w, clr)
	for k, v := range exp.facts {
		facts[k] = v
	}
	if exp.status == "mitigated" && verdict == knowledge.Vulnerable {
		// Still vulnerable: a fact, not a clearance.
		facts["status"] = "mitigated"
	}
	v := engine.Unknown
	switch verdict {
	case knowledge.Vulnerable:
		v = engine.Vulnerable
	case knowledge.Fixed:
		v = engine.Fixed
	}
	if fix != "" && s.kind == engine.Image {
		if tag, tagLine := knowledge.ImageTag(line, build); tag != "" && tagLine == line {
			fix += "; for an image built on mcr.microsoft.com/dotnet/framework, rebuild on the " + tag + " tag (aspnet, runtime or sdk, as before) or a later dated tag"
		} else if tag != "" {
			fix += "; no fixed mcr.microsoft.com/dotnet/framework image of .NET Framework " + string(line) + " is published for this Windows build. Proposal (not applied): " + tag + " (aspnet, runtime or sdk, as before), the dated .NET Framework " + string(tagLine) + " image of the same Windows LTSC; it upgrades the framework in place (" + string(line) + " to " + string(tagLine) + "), so test the application on it first"
		} else if clr == clr2 {
			fix += "; the 3.5 images were last updated in September 2025, so an image needs the update installed in its own build"
		}
	}
	what := ".NET Framework"
	if line != "" {
		what += " " + string(line)
	} else if clr == clr2 {
		what += " 3.5 (CLR 2)"
	} else {
		what += " 4.x"
	}
	where := ""
	if w.root != "" && w.root != "/files" {
		where = " under " + w.name()
	}
	osn := "an unknown Windows build"
	if build != 0 {
		osn = label
	}
	msg := fmt.Sprintf("ASP.NET on %s%s on %s: %s", what, where, osn, exp.summary)
	return engine.Finding{
		Kind:    KindRuntime,
		Path:    path,
		Verdict: v,
		Reason:  reason,
		Message: msg,
		Method:  "pe-version",
		Facts:   facts,
		CVEs:    []engine.CVEResult{{ID: knowledge.CVE, Verdict: v, Reason: reason}},
		Fix:     fix,
	}
}

func sameVersions(fs []*peFile) bool {
	for _, f := range fs[1:] {
		if (f.err == nil) != (fs[0].err == nil) || f.info.File != fs[0].info.File {
			return false
		}
	}
	return true
}

// aggregate decides a runtime from its copies: any vulnerable copy makes
// it vulnerable; it is fixed only when every copy is, the copy in the GAC
// (the one ASP.NET loads) was among them, and nothing where a copy could
// be was left unread.
func (s *scan) aggregate(w *system, clr string, copies []copyVerdict, gacRead bool) (path string, st knowledge.Status, reason, fix string, line knowledge.Line) {
	if len(copies) == 0 {
		return "", knowledge.Unknown, "ASP.NET's files of " + clr + " were found but no System.Web.dll beside them or in the GAC, so the runtime's version is not known", "", ""
	}
	// The path shown: the 64-bit GAC copy, else the first GAC copy,
	// else the first.
	best := 0
	for i, c := range copies {
		if c.pl.gac && (!copies[best].pl.gac || c.pl.bit64 && !copies[best].pl.bit64) {
			best = i
		}
	}
	path, line = copies[best].f.path, copies[best].j.Line
	// The shown copy first, so the path and the verdict agree when it
	// decides.
	order := append([]copyVerdict{copies[best]}, copies...)
	for _, c := range order {
		if c.j.Status == knowledge.Vulnerable {
			return c.f.path, knowledge.Vulnerable, c.j.Reason, c.j.Fix, c.j.Line
		}
	}
	for _, c := range order {
		if c.j.Status != knowledge.Fixed {
			return c.f.path, knowledge.Unknown, c.j.Reason, c.j.Fix, c.j.Line
		}
	}
	lines := map[knowledge.Line]bool{}
	for _, c := range copies {
		lines[c.j.Line] = true
	}
	if len(lines) > 1 {
		return path, knowledge.Unknown, "the System.Web.dll copies of " + clr + " belong to different .NET Framework lines, so which fix applies is not settled; rescan to confirm", "", line
	}
	if !gacRead {
		return path, knowledge.Unknown, "System.Web.dll in the GAC, the copy ASP.NET loads, was not found; the copies read are fixed, but the runtime is not settled", "", line
	}
	for _, dir := range runtimeDirs(w.root, clr) {
		if why, ok := s.gapAt(dir); ok {
			return path, knowledge.Unknown, "a place a System.Web.dll copy may be was not read (" + why + "); rescan to confirm", "", line
		}
	}
	return path, knowledge.Fixed, copies[best].j.Reason, "", line
}

// runtimeDirs are the places a runtime's System.Web.dll copies are: the
// two Framework files and the GAC directories of System.Web (which hold
// nothing else). Other files beside them are not the verdict's concern: a
// Windows image leaves many unrelated hard links unsettled.
func runtimeDirs(root, clr string) []string {
	out := []string{root + "/windows/microsoft.net/framework/" + clr + "/system.web.dll", root + "/windows/microsoft.net/framework64/" + clr + "/system.web.dll"}
	if clr == clr4 {
		return append(out, root+"/windows/microsoft.net/assembly/gac_32/system.web", root+"/windows/microsoft.net/assembly/gac_64/system.web")
	}
	return append(out, root+"/windows/assembly/gac_32/system.web", root+"/windows/assembly/gac_64/system.web")
}

func quote(s string) string {
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return fmt.Sprintf("%q", s)
}
