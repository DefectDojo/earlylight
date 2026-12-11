// Package repo finds what a source tree says about NemesIIS: the official
// .NET Framework images its Dockerfiles, Compose, Kubernetes, Helm and CI
// files use, ASP.NET feature installs on Windows base images and hosts,
// web.config settings for legacy path handling, and web projects' target
// framework. A file in a tree never clears anything: a fixed tag is read
// from the registry to be confirmed, and configuration is a fact.
package repo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/iisconf"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/knowledge"
	"github.com/DefectDojo/earlylight/internal/refs"
)

// Rules.
const (
	RuleImage      = "image-pin"
	RuleFeature    = "aspnet-feature"
	RuleWebConfig  = "web-config"
	RuleProject    = "web-project"
	RuleNotChecked = "not-checked"
)

// Finding is one thing found in the tree.
type Finding struct {
	Rule    string            `json:"rule"`
	File    string            `json:"file"`
	Line    int               `json:"line"`
	Level   string            `json:"level"` // error, warning, note
	Status  knowledge.Status  `json:"status"`
	Reason  string            `json:"reason,omitempty"`
	Message string            `json:"message"`
	Fix     string            `json:"fix,omitempty"`
	Fixable bool              `json:"fixable"`
	Props   map[string]string `json:"props,omitempty"`
	// Pull is set for an image only reading it can decide.
	Pull string `json:"pull,omitempty"`
	// Platform is the FROM --platform the reference is built for.
	Platform string `json:"platform,omitempty"`
	// Interim is an optional edit fix prints and never applies.
	Interim string `json:"interim,omitempty"`
	ref     *refs.Ref
	target  string // the tag to move to
}

// Skip is something the scan could not read.
type Skip struct {
	File   string `json:"file"`
	Line   int    `json:"line,omitempty"`
	Reason string `json:"reason"`
}

// Result is a scan's outcome.
type Result struct {
	Findings  []Finding
	Skips     []Skip
	Files     int
	Truncated bool
	// judged holds the lines (file, then line) where the scan resolved an
	// image reference and judged it; unjudged every image reference it
	// could not resolve, reported or not. Find reads them: a finding gone
	// from a line the scan could not judge is not known to be fixed.
	judged   map[string]map[int]bool
	unjudged []Skip
}

// Options for a scan.
type Options struct {
	// Overlay replaces repository-relative files (a fix's edit, checked
	// in memory).
	Overlay map[string][]byte
}

// Limits.
const (
	maxFiles    = 200_000
	maxFileSize = 4 << 20
)

type scanner struct {
	root  string
	opts  Options
	res   *Result
	bases map[string]map[int]baseRef // Dockerfile -> FROM line -> base
}

// baseRef is a Dockerfile stage's base image.
type baseRef struct {
	image   string
	windows bool // a Windows base an ASP.NET install can sit on
	fw      bool // an official .NET Framework image
}

// Scan checks a source tree.
func Scan(ctx context.Context, root string, opts Options) (*Result, error) {
	fi, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	s := &scanner{root: root, opts: opts, res: &Result{judged: map[string]map[int]bool{}}, bases: map[string]map[int]baseRef{}}
	s.images()
	if err := s.walk(ctx); err != nil {
		return nil, err
	}
	sort.SliceStable(s.res.Findings, func(i, j int) bool {
		a, b := s.res.Findings[i], s.res.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return s.res, nil
}

func (s *scanner) add(f Finding) {
	f.Reason = refs.CleanText(f.Reason, 1500)
	f.Message = refs.CleanText(f.Message, 1500)
	f.Fix = refs.CleanText(f.Fix, 1500)
	s.res.Findings = append(s.res.Findings, f)
}

func (s *scanner) skip(file string, line int, why string) {
	s.res.Skips = append(s.res.Skips, Skip{File: file, Line: line, Reason: refs.CleanText(why, 500)})
}

// couldBeWindows reports an unresolved reference that may name a
// .NET Framework or Windows image.
func couldBeWindows(text string) bool {
	t := strings.ToLower(text)
	for _, w := range []string{"framework", "servercore", "windows", "aspnet", "iis", "dotnet"} {
		if strings.Contains(t, w) {
			return true
		}
	}
	return false
}

// windowsHint reports a file that builds or deploys something Windows: an
// unresolved image reference in it may be a .NET Framework image.
var windowsHint = regexp.MustCompile("(?i)servercore|nanoserver|windows|powershell|dotnet/framework|aspnet|# *escape *= *`")

// images judges every image reference refs finds.
//
// An image reference the scan cannot resolve (FROM ${BASE} with no default,
// a Compose image: ${WEB_IMAGE}) is reported as not checked: it could be a
// .NET Framework image. It is left out only when nothing in it or its file
// points to Windows and the file names a concrete image that is not
// Windows, so a Linux-only Dockerfile, Compose or CI file stays quiet. A
// file-level skip (a file that does not parse, a Helm template) is reported
// only when it or its file points to Windows.
func (s *scanner) images() {
	rs, skips, err := refs.Scan(s.root, refs.Options{Overlay: s.opts.Overlay, MaxFileSize: maxFileSize})
	if err != nil {
		s.skip(".", 0, "image references could not be listed: "+err.Error())
		return
	}
	// linux holds the files that name a resolved image with no Windows
	// word in it.
	linux := map[string]bool{}
	for _, r := range rs {
		if s.res.judged[r.File] == nil {
			s.res.judged[r.File] = map[int]bool{}
		}
		s.res.judged[r.File][r.Line] = true
		if !couldBeWindows(r.Image) {
			linux[r.File] = true
		}
	}
	hinted := map[string]bool{}
	for _, sk := range skips {
		s.res.unjudged = append(s.res.unjudged, Skip{File: sk.File, Line: sk.Line, Reason: refs.CleanText(sk.Reason, 500)})
		if !couldBeWindows(sk.Text) {
			b, seen := hinted[sk.File]
			if !seen {
				data, err := s.read(sk.File)
				b = err == nil && windowsHint.Match(data)
				hinted[sk.File] = b
			}
			if !b && (sk.Line == 0 || linux[sk.File]) {
				continue
			}
		}
		s.add(Finding{Rule: RuleNotChecked, File: sk.File, Line: sk.Line, Level: "note", Status: knowledge.Unknown,
			Reason:  "the image reference could not be resolved: " + sk.Reason,
			Message: "image reference " + refs.CleanText(sk.Text, 200) + " not checked: " + sk.Reason})
	}
	for i := range rs {
		r := rs[i]
		lowImg := strings.ToLower(r.Image)
		name := lowImg
		if at := strings.IndexByte(name, '@'); at >= 0 {
			name = name[:at]
		}
		if c := strings.LastIndexByte(name, ':'); c > strings.LastIndexByte(name, '/') {
			name = name[:c]
		}
		name = strings.TrimPrefix(name, "docker.io/")
		if r.Kind == refs.KindDockerfile && r.Context == "FROM" {
			if s.bases[r.File] == nil {
				s.bases[r.File] = map[int]baseRef{}
			}
			_, _, _, fw := parseFramework(r.Image)
			s.bases[r.File][r.Line] = baseRef{image: r.Image, windows: windowsBases[name], fw: fw}
		}
		s.judgeRef(&rs[i])
	}
}

func (s *scanner) judgeRef(r *refs.Ref) {
	repo, tag, digest, ok := parseFramework(r.Image)
	if !ok {
		return
	}
	props := map[string]string{"image": r.Image, "repository": frameworkPrefix + repo}
	f := Finding{Rule: RuleImage, File: r.File, Line: r.Line, Level: "error", Props: props, ref: r, Platform: r.Platform}
	if digest != "" {
		f.Status, f.Pull = knowledge.Unknown, r.Image
		f.Reason = "pinned by digest: only reading the image decides it"
		f.Message = "uses " + r.Image + ", pinned by digest"
		f.Fix = "Move to a dated " + knowledge.FixedTagDate + " tag of the same line and LTSC (or its digest), then rebuild"
		s.add(f)
		return
	}
	t, ok := parseTag(repo, tag)
	if !ok {
		f.Rule, f.Level, f.Status = RuleNotChecked, "note", knowledge.Unknown
		f.Reason = "the tag " + quote(tag) + " is not one this detector knows how to read"
		f.Message = "uses " + r.Image + ", a tag not checked"
		f.Pull = r.Image
		s.add(f)
		return
	}
	j := judgeTag(t)
	props["tag_kind"] = t.kind
	if t.line != "" {
		props["line"] = t.line
	}
	if t.os != "" {
		props["windows"] = t.os
	}
	f.Status, f.Reason, f.Fix = j.status, j.reason, j.fix
	if j.pull {
		f.Pull = r.Image
	}
	if j.target != "" && t.kind == tagDated {
		f.Fixable, f.target = true, j.target
	}
	if j.target != "" && t.kind == tagFloating {
		f.Fixable, f.target = true, j.target
	}
	if j.propose != "" {
		props["proposal"] = j.propose
	}
	switch j.status {
	case knowledge.Vulnerable:
		f.Message = "uses " + r.Image + ", a .NET Framework image without the fix for " + knowledge.CVE
	default:
		f.Message = "uses " + r.Image + "; whether it has the fix for " + knowledge.CVE + " is decided by reading it"
	}
	s.add(f)
}

func quote(s string) string { return fmt.Sprintf("%q", refs.CleanText(s, 120)) }

// skipDirs are directories a source tree's own files are not in.
var skipDirs = map[string]bool{".git": true, ".hg": true, ".svn": true, "node_modules": true, "bower_components": true, ".vs": true, "packages": true}

// The files the walk reads.
func wanted(name string) string {
	low := strings.ToLower(name)
	switch {
	case low == "web.config":
		return "web.config"
	case strings.HasSuffix(low, ".csproj") || strings.HasSuffix(low, ".vbproj"):
		return "project"
	case isDockerfile(low):
		return "dockerfile"
	case strings.HasSuffix(low, ".ps1") || strings.HasSuffix(low, ".psm1") || strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") ||
		strings.HasSuffix(low, ".pkr.hcl") || strings.HasSuffix(low, ".pkr.json") || strings.HasSuffix(low, ".cmd") || strings.HasSuffix(low, ".bat"):
		return "script"
	}
	return ""
}

func isDockerfile(low string) bool {
	return low == "dockerfile" || low == "containerfile" || strings.HasPrefix(low, "dockerfile.") || strings.HasSuffix(low, ".dockerfile") || strings.HasPrefix(low, "containerfile.")
}

func (s *scanner) walk(ctx context.Context) error {
	n := 0
	err := filepath.WalkDir(s.root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(s.root, p)
		rel = filepath.ToSlash(rel)
		if err != nil {
			s.skip(rel, 0, "could not be read: "+err.Error())
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != s.root && skipDirs[strings.ToLower(d.Name())] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		n++
		if n > maxFiles {
			s.res.Truncated = true
			return fs.SkipAll
		}
		kind := wanted(d.Name())
		if kind == "" {
			return nil
		}
		b, err := s.read(rel)
		if err != nil {
			if kind != "script" || errors.Is(err, errTooLarge) && relevantName(d.Name()) {
				s.skip(rel, 0, err.Error())
			}
			return nil
		}
		s.res.Files++
		switch kind {
		case "web.config":
			s.webConfig(rel, b)
		case "project":
			s.project(rel, b)
		case "dockerfile":
			s.dockerfile(rel, b)
		case "script":
			s.script(rel, b)
		}
		return nil
	})
	if errors.Is(err, fs.SkipAll) {
		err = nil
	}
	// Files only in the overlay (a fix's new file) are not walked: a fix
	// edits files that exist.
	return err
}

func relevantName(name string) bool {
	low := strings.ToLower(name)
	return strings.HasSuffix(low, ".ps1") || strings.HasSuffix(low, ".pkr.hcl")
}

var errTooLarge = errors.New("larger than the 4 MiB the scan reads; not checked")

// read returns a file's bytes, from the overlay first.
func (s *scanner) read(rel string) ([]byte, error) {
	if b, ok := s.opts.Overlay[rel]; ok {
		return b, nil
	}
	return readFile(s.root, rel)
}

func readFile(root, rel string) ([]byte, error) {
	p, err := refs.SafePath(root, rel)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if fi.Size() > maxFileSize {
		return nil, errTooLarge
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileSize {
		return nil, errTooLarge
	}
	return b, nil
}

// webConfig reports what a web.config says about legacy path handling.
func (s *scanner) webConfig(rel string, b []byte) {
	wc, err := iisconf.ParseWebConfig(b)
	if err != nil {
		s.add(Finding{Rule: RuleNotChecked, File: rel, Line: 1, Level: "note", Status: knowledge.Unknown,
			Reason: "the file is not well-formed XML, declares entities, or passes a size limit", Message: "web.config could not be read"})
		return
	}
	props := map[string]string{}
	interim := fmt.Sprintf("%s: in <appSettings>, add\n    <add key=\"%s\" value=\"false\" />\n  then restart the application pool (iisreset). It turns legacy path handling off, which removes the published path until the .NET Framework update is installed; it is not the fix, and it changes how the application normalizes paths, so test it first.", rel, iisconf.SwitchKey)
	var state, why string
	switch {
	case wc.Switch == iisconf.On:
		state, why = "on", "appSettings set "+iisconf.Switch+" true"
	case wc.Switch == iisconf.Off:
		state, why = "off", "appSettings set "+iisconf.Switch+" false"
		interim = ""
	case wc.Bad != "":
		state, why = "unknown", "appSettings set the switch to "+quote(wc.Bad)
	case wc.External != "":
		state, why = "unknown", "appSettings are read from "+quote(wc.External)
	default:
		legacy, ok := iisconf.TargetsLegacy(wc.TargetFramework)
		switch {
		case !ok:
			state, why = "unknown", "httpRuntime targetFramework "+quote(wc.TargetFramework)+" does not parse"
		case wc.TargetFramework == "":
			state, why = "on", "no httpRuntime targetFramework, so the 4.0 default keeps legacy path handling on"
		case legacy:
			state, why = "on", "httpRuntime targetFramework "+wc.TargetFramework+" (below 4.6.2) keeps legacy path handling on"
		default:
			state, why = "off", "httpRuntime targetFramework "+wc.TargetFramework+" (4.6.2 or later) turns legacy path handling off"
			interim = ""
		}
	}
	props["legacy_path_handling"] = state
	if wc.TargetFramework != "" {
		props["target_framework"] = wc.TargetFramework
	}
	msg := "legacy path handling " + state + " for this application (" + why + "), as far as this file says: machine-wide Aspnet.config and parent configuration can change it"
	if state == "off" {
		props["mitigation"] = why
		msg = "legacy path handling off for this application (" + why + "): that removes the published path until the update, but the server's .NET Framework still needs the December 2026 update"
	}
	s.add(Finding{Rule: RuleWebConfig, File: rel, Line: 1, Level: "note", Status: knowledge.Unknown, Props: props,
		Reason:  "a configuration setting, not a runtime: whether the server that runs it has the update is not known from the tree",
		Message: msg, Interim: interim,
		Fix: "Install the December 2026 .NET Framework security update on every server that runs this application"})
}

var (
	tfvRe   = regexp.MustCompile(`(?is)<TargetFrameworkVersion>\s*v?([0-9.]+)\s*</TargetFrameworkVersion>`)
	webProj = regexp.MustCompile(`(?i)Microsoft\.WebApplication\.targets|349c5851-65df-11da-9384-00065b846f21|e24c65dc-7377-472b-9aba-bc803b73c61a|<UseIISExpress>`)
	sdkWeb  = regexp.MustCompile(`(?i)<TargetFrameworks?>[^<]*\bnet4[0-9]{1,2}\b`)
)

// project reports a .NET Framework web project's target framework.
func (s *scanner) project(rel string, b []byte) {
	if !webProj.Match(b) {
		return
	}
	tf := ""
	if m := tfvRe.FindSubmatch(b); m != nil {
		tf = string(m[1])
	} else if m := sdkWeb.Find(b); m != nil {
		tf = string(m)
	} else {
		return // not .NET Framework (an ASP.NET Core project is not affected)
	}
	s.add(Finding{Rule: RuleProject, File: rel, Line: lineOf(b, "TargetFramework"), Level: "note", Status: knowledge.Unknown,
		Props:   map[string]string{"target_framework_version": refs.CleanText(tf, 60)},
		Reason:  "a project setting: the runtime is the server's .NET Framework, whose update level the tree does not show",
		Message: "an ASP.NET web project on .NET Framework " + refs.CleanText(tf, 60) + "; it runs on the server's .NET Framework, which needs the December 2026 update",
		Fix:     "Install the December 2026 .NET Framework security update on every server that runs it"})
}

func lineOf(b []byte, needle string) int {
	i := strings.Index(string(b), needle)
	if i < 0 {
		return 1
	}
	return strings.Count(string(b[:i]), "\n") + 1
}

// featureRe finds an ASP.NET 4.x (or 3.5) feature install: the Windows
// Server feature names, the DISM optional feature names and the Ansible
// win_feature module.
var (
	featureRe = regexp.MustCompile(`(?i)\b(Web-Asp-Net45|Web-Asp-Net|IIS-ASPNET45|IIS-ASPNET|NET-Framework-45-ASPNET)\b`)
	installRe = regexp.MustCompile(`(?i)Install-WindowsFeature|Add-WindowsFeature|Enable-WindowsOptionalFeature|dism(\.exe)?\b|win_feature|Install-WindowsFeature|ServerManagerCmd|windows_feature`)
)

// dockerfile finds RUN lines installing ASP.NET, judged on the stage's
// base image.
func (s *scanner) dockerfile(rel string, b []byte) {
	ins, err := refs.Instructions(b)
	if err != nil {
		if featureRe.Match(b) {
			s.skip(rel, 0, "the Dockerfile could not be parsed: "+err.Error())
		}
		return
	}
	var base baseRef
	baseLine := 0
	for _, in := range ins {
		if in.Cmd == "from" && !in.Onbuild {
			base, baseLine = s.bases[rel][in.Line], in.Line
			continue
		}
		if in.Cmd != "run" {
			continue
		}
		text := in.Args + "\n" + strings.Join(in.JSON, " ") + "\n" + strings.Join(in.Heredocs, "\n")
		m := featureRe.FindString(text)
		if m == "" || !installRe.MatchString(text) {
			continue
		}
		f := Finding{Rule: RuleFeature, File: rel, Line: in.Line, Level: "warning", Props: map[string]string{"feature": m}}
		switch {
		case base.image == "":
			f.Status = knowledge.Unknown
			f.Reason = "the stage's base image (line " + fmt.Sprint(baseLine) + ") was not resolved, so the .NET Framework it carries is not known"
		case base.fw:
			// The framework image finding decides; this line is a fact.
			f.Level = "note"
			f.Status = knowledge.Unknown
			f.Reason = "installs " + m + " on " + base.image + ", whose finding on line " + fmt.Sprint(baseLine) + " decides the runtime"
		default:
			f.Status = knowledge.Unknown
			f.Pull = base.image
			f.Reason = "installs " + m + " on " + base.image + ": the .NET Framework is the base image's, whose update level only reading the image shows"
		}
		f.Props["base"] = base.image
		f.Message = "installs ASP.NET (" + m + ") for IIS on " + firstNonEmpty(base.image, "an unresolved base image") + "; ASP.NET on .NET Framework is what " + knowledge.CVE + " affects"
		f.Fix = "Build on a Windows base image published on or after " + knowledge.Release + " (for servercore, a tag such as ltsc2019 pulled after that date, or a build-numbered tag of December 2026 or later), or on the dated " + knowledge.FixedTagDate + " mcr.microsoft.com/dotnet/framework/aspnet image of the same LTSC"
		s.add(f)
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// script finds ASP.NET feature installs in provisioning: PowerShell,
// Ansible, Packer, batch.
func (s *scanner) script(rel string, b []byte) {
	if !featureRe.Match(b) {
		return
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		m := featureRe.FindString(l)
		if m == "" {
			continue
		}
		// The install verb on the line or the few lines before it (an
		// Ansible task names the module above the feature).
		ctx := l
		for k := max(0, i-4); k < i; k++ {
			ctx += "\n" + lines[k]
		}
		if !installRe.MatchString(ctx) {
			continue
		}
		s.add(Finding{Rule: RuleFeature, File: rel, Line: i + 1, Level: "warning", Status: knowledge.Unknown,
			Props:   map[string]string{"feature": m},
			Reason:  "provisions ASP.NET on a Windows machine the tree does not show; its .NET Framework update level is that machine's",
			Message: "installs ASP.NET (" + m + ") for IIS; ASP.NET on .NET Framework is what " + knowledge.CVE + " affects",
			Fix:     "Install the December 2026 .NET Framework security update (the KB for the machine's Windows build and .NET line) on every machine this provisions, or build it from an image published on or after " + knowledge.Release})
		return // one finding per file
	}
}
