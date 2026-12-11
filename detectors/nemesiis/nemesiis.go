// Package nemesiis is the detector for NemesIIS, CVE-2026-142748: remote
// code execution without authentication in ASP.NET on .NET Framework,
// through the runtime compilation of a page whose request path reaches the
// generated code unescaped. Microsoft fixed it in the .NET Framework
// security updates of 2026-12-08.
//
// It finds .NET Framework's System.Web.dll in a Windows filesystem (a
// mounted system drive) or a Windows container image by the file's own
// version resource, judges each runtime (CLR 2 for .NET 3.5, CLR 4 for
// 4.x) against the fixed build the December 2026 CVRF lists for the
// Windows build, and reads IIS's applicationHost.config, each
// application's web.config, the machine's Aspnet.config and root
// configuration to report whether ASP.NET is registered with IIS and
// whether legacy path handling, which the published path needs, is on.
// Exposure is a fact on the finding; it never clears one. In a source tree
// it finds the .NET Framework images, Windows feature installs and
// web.config settings a project uses, and fix moves dated image tags to
// the first fixed release after reading the new image.
//
// internal/knowledge, internal/pe and internal/iisconf know nothing about
// the engine; this package adapts them.
package nemesiis

import (
	"sort"
	"strings"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/knowledge"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe"
	"github.com/DefectDojo/earlylight/internal/engine"
)

// ID is the detector's ID.
const ID = "nemesiis"

// KindRuntime is a .NET Framework ASP.NET runtime found on a Windows
// system.
const KindRuntime = "aspnet-runtime"

// Detector implements engine.Detector, engine.Reader, engine.Limiter,
// engine.RepoScanner and engine.Fixer.
type Detector struct{}

func init() { engine.Register(&Detector{}) }

const about = " Fixed by the .NET Framework security updates of 2026-12-08 (System.Web.dll 4.8.4813 for 4.8, 4.8.9366 for 4.8.1, 4.7.4152 for 4.6.2 to 4.7.2," +
	" 2.0.50727.8990, .9077 or .9192 for 3.5 by Windows build); the official mcr.microsoft.com/dotnet/framework images are fixed from the 20261208 tags." +
	" Windows Server 2012 and 2012 R2 and other releases out of support received no public update. Turning legacy path handling off" +
	" (the AppContext switch Switch.System.IO.UseLegacyPathHandling=false, or httpRuntime targetFramework 4.6.2 or later) removes the published path until the update; it is not a fix."

// Manifest describes the detector.
func (d *Detector) Manifest() engine.Manifest {
	return engine.Manifest{
		ID:    ID,
		Title: "ASP.NET on .NET Framework remote code execution, NemesIIS (" + knowledge.CVE + ")",
		CVEs:  []string{knowledge.CVE},
		Advisories: []string{
			"https://msrc.microsoft.com/update-guide/vulnerability/" + knowledge.CVE,
			"https://www.slcyber.io/research/nemesiis",
			"https://www.vulncheck.com/blog/cve-2026-142748-nemesiis",
			"https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/mitigation-path-normalization",
		},
		Disclosed: knowledge.Disclosed,
		Targets:   []engine.TargetKind{engine.Filesystem, engine.Image, engine.Repository},
		Kinds: append([]engine.Kind{
			{ID: KindRuntime, Title: "ASP.NET on .NET Framework vulnerable to " + knowledge.CVE + " (NemesIIS)", Level: "error", SecuritySeverity: knowledge.CVSS, CWEs: []string{"CWE-94"},
				Description: "System.Web.dll of a .NET Framework runtime on a Windows system or image, read from its version resource, is older than the fixed build for its line and Windows build." +
					" An unauthenticated request can inject code into the page ASP.NET compiles, when legacy path handling is on (the default for an application without httpRuntime targetFramework 4.6.2 or later) and the ASP.NET ISAPI filter is registered with IIS." +
					" The finding reports what applicationHost.config, web.config and Aspnet.config say." + about},
		}, repoKinds()...),
		Tags: []string{"security", "windows", "aspnet", "dotnet-framework", "iis"},
		Data: "December 2026 CVRF fixed builds per Windows build and .NET Framework line, System.Web.dll versions read from the 20261013 and 20261208 mcr.microsoft.com/dotnet/framework images, checked " + knowledge.Checked,
	}
}

// Load checks the release data.
func (d *Detector) Load() error { return knowledge.Check() }

// Wants reads the files whose role the detector knows.
func (d *Detector) Wants(p string, _ []byte, _ bool) bool {
	return classify(lower(p)).role != roleNone
}

// Limits on what one target keeps.
const (
	maxPE        = 64 << 20
	maxConf      = 4 << 20
	maxConfTotal = 64 << 20
	maxConfFiles = 8192
	maxPEFiles   = 4096
	maxGaps      = 1 << 16
)

// Limit bounds each file by its role.
func (d *Detector) Limit(p string, _ []byte, _ bool) int64 {
	switch r := classify(lower(p)).role; {
	case r == roleNone:
		return 0
	case r.isPE():
		return maxPE
	}
	return maxConf
}

// NewScan starts a scan.
func (d *Detector) NewScan(kind engine.TargetKind) engine.Scan {
	return &scan{kind: kind, pes: map[string]*peFile{}, confs: map[string][]byte{}, gaps: map[string]string{}}
}

type peFile struct {
	path string
	info pe.Info
	err  error
}

type scan struct {
	kind      engine.TargetKind
	pes       map[string]*peFile // by path as walked
	confs     map[string][]byte  // by path as walked
	confBytes int
	full      bool              // a limit on kept files was reached
	gaps      map[string]string // lowered path -> why it was not read
	gapsAll   bool
	confIdx   map[string][]string // lowered path -> paths as walked, built at Finish
}

func (s *scan) Visit(f engine.File) []engine.Skip {
	if f.Member {
		return nil
	}
	pl := classify(lower(f.Path))
	switch {
	case pl.role == roleNone:
		return nil
	case pl.role.isPE():
		if len(s.pes) >= maxPEFiles {
			s.full = true
			s.gap(f.Path, "past the detector's limit on files kept")
			return []engine.Skip{{Path: f.Path, Reason: "past the detector's limit of 4096 runtime files per target; not checked"}}
		}
		info, err := pe.Read(f.Data)
		s.pes[f.Path] = &peFile{path: f.Path, info: info, err: err}
	default:
		if len(f.Data) > maxConf || s.confBytes+len(f.Data) > maxConfTotal || len(s.confs) >= maxConfFiles {
			s.full = true
			s.gap(f.Path, "over the detector's size limits")
			return []engine.Skip{{Path: f.Path, Reason: "over the detector's limits on configuration files; not checked"}}
		}
		s.confs[f.Path] = f.Data
		s.confBytes += len(f.Data)
	}
	return nil
}

// Forget drops what was kept for a path that comes round again.
func (s *scan) Forget(p string) {
	if c, ok := s.confs[p]; ok {
		s.confBytes -= len(c)
		delete(s.confs, p)
	}
	delete(s.pes, p)
}

func (s *scan) gap(p, why string) {
	if len(s.gaps) >= maxGaps {
		s.gapsAll = true
		return
	}
	s.gaps[lower(p)] = why
}

// VisitSkips records what the walk did not read: a verdict never rests on
// a file's absence.
func (s *scan) VisitSkips(skips []engine.Skip) {
	for _, sk := range skips {
		s.gap(sk.Path, sk.Reason)
	}
}

// VisitUnread records files and directories that could not be read.
func (s *scan) VisitUnread(p string, dir bool) {
	why := "could not be read"
	if dir {
		why = "the directory could not be listed"
	}
	s.gap(p, why)
}

// VisitOverLimit records a file of interest over a size limit.
func (s *scan) VisitOverLimit(p string, size int64) []engine.Skip {
	if classify(lower(p)).role == roleNone {
		return nil
	}
	s.gap(p, "over the size limit")
	return []engine.Skip{{Path: p, Reason: "larger than the detector reads for this file; not checked"}}
}

// gapAt returns why something at or around a lowered path was not read:
// the path itself, a directory above it, or (for a directory) anything
// below it.
func (s *scan) gapAt(lp string) (string, bool) {
	if s.gapsAll {
		return "the walk left more paths unread than the detector records", true
	}
	if why, ok := s.gaps[lp]; ok {
		return lp + ": " + why, true
	}
	for p := lp; ; {
		i := strings.LastIndexByte(p, '/')
		if i <= 0 {
			break
		}
		p = p[:i]
		if why, ok := s.gaps[p]; ok {
			return p + ": " + why, true
		}
	}
	keys := make([]string, 0)
	for g := range s.gaps {
		if strings.HasPrefix(g, lp+"/") {
			keys = append(keys, g)
		}
	}
	if len(keys) > 0 {
		sort.Strings(keys)
		return keys[0] + ": " + s.gaps[keys[0]], true
	}
	return "", false
}

func (s *scan) Finish(ctx engine.TargetContext) []engine.Finding {
	sys := s.systems()
	if len(sys) == 0 {
		return nil
	}
	osVersion := ""
	if ov, ok := ctx.(engine.OSVersioner); ok {
		osVersion = ov.OSVersion()
	}
	var out []engine.Finding
	for _, w := range sys {
		w.osVersion = osVersion
		out = append(out, s.judge(w)...)
	}
	return out
}
