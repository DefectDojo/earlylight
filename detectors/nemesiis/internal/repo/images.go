package repo

import (
	"regexp"
	"strings"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/knowledge"
)

// The official .NET Framework images: mcr.microsoft.com/dotnet/framework/
// aspnet, runtime and sdk. Their tags are listed in FACTS.md.
const frameworkPrefix = "mcr.microsoft.com/dotnet/framework/"

var frameworkRepos = map[string]bool{"aspnet": true, "runtime": true, "sdk": true}

// Windows base images an ASP.NET feature install can sit on.
var windowsBases = map[string]bool{
	"mcr.microsoft.com/windows/servercore":     true,
	"mcr.microsoft.com/windows/servercore/iis": true,
	"mcr.microsoft.com/windows/server":         true,
	"mcr.microsoft.com/windows":                true,
	"microsoft/windowsservercore":              true,
	"microsoft/iis":                            true,
}

// ltscBuild is the Windows build of each long-term servicing channel tag.
var ltscBuild = map[string]int{"ltsc2016": 14393, "ltsc2019": 17763, "ltsc2022": 20348, "ltsc2025": 26100}

// fixedLines are the dated tag families Microsoft publishes with the
// fix: line -> the LTSCs it is built for.
var fixedLines = map[string][]string{
	"4.8":   {"ltsc2016", "ltsc2019"},
	"4.8.1": {"ltsc2022", "ltsc2025"},
}

func publishedFixed(line, os string) bool {
	for _, o := range fixedLines[line] {
		if o == os {
			return true
		}
	}
	return false
}

// proposedLine is the dated line Microsoft publishes for an LTSC, for a
// frozen tag's proposal.
func proposedLine(os string) string {
	for l, oses := range fixedLines {
		for _, o := range oses {
			if o == os {
				return l
			}
		}
	}
	return ""
}

// frozenLines are lines whose floating tags are no longer republished:
// 4.6.2 to 4.7.2 since the 4.8 images replaced them, 3.5 since September
// 2025 (the registry's image configurations, FACTS.md).
var frozenLines = map[string]bool{"4.6.2": true, "4.7": true, "4.7.1": true, "4.7.2": true, "3.5": true, "4.8-3.5": true}

// Tag kinds.
const (
	tagDated    = "dated"    // <line>-YYYYMMDD-windowsservercore-<os>
	tagOldDated = "olddated" // YYYYMMDD-<line>-windowsservercore-<os> (2018-2019)
	tagFloating = "floating" // <line>[-windowsservercore-<os>], latest
	tagFrozen   = "frozen"   // <line>-windowsservercore-10.0.x, a retired channel
)

// frameworkTag is a parsed tag of an official .NET Framework image.
type frameworkTag struct {
	repo string // aspnet, runtime, sdk
	kind string
	line string // 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8, 4.8.1, "" for latest
	date string // YYYYMMDD
	os   string // ltsc2019, 1809..., "" for a multi-platform tag
}

var (
	lineRe   = `(3\.5|4\.6\.2|4\.7|4\.7\.1|4\.7\.2|4\.8|4\.8\.1|4\.8-3\.5)`
	osRe     = `(ltsc20(?:16|19|22|25)|1709|1803|1809|1903|1909|2004|2009|20h2|10\.0\.\d+(?:\.\d+)?)`
	datedRe  = regexp.MustCompile(`^` + lineRe + `-(20\d{6})-windowsservercore-` + osRe + `$`)
	oldRe    = regexp.MustCompile(`^(20\d{6})-` + lineRe + `-windowsservercore-` + osRe + `$`)
	floatRe  = regexp.MustCompile(`^` + lineRe + `(?:-windowsservercore(?:-` + osRe + `)?)?$`)
	digestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// parseFramework splits an image reference into the framework repository
// and tag; ok is false for anything else.
func parseFramework(image string) (repo, tag, digest string, ok bool) {
	s := strings.ToLower(image)
	s = strings.TrimPrefix(s, "docker.io/")
	if !strings.HasPrefix(s, frameworkPrefix) {
		return "", "", "", false
	}
	rest := s[len(frameworkPrefix):]
	if d := digestRe.FindString(rest); d != "" {
		digest = d[1:]
		rest = rest[:len(rest)-len(d)]
	}
	repo, tag, _ = strings.Cut(rest, ":")
	if !frameworkRepos[repo] {
		return "", "", "", false
	}
	return repo, tag, digest, true
}

func parseTag(repo, tag string) (frameworkTag, bool) {
	t := frameworkTag{repo: repo}
	switch {
	case tag == "" || tag == "latest":
		t.kind = tagFloating
		return t, true
	case datedRe.MatchString(tag):
		m := datedRe.FindStringSubmatch(tag)
		t.kind, t.line, t.date, t.os = tagDated, m[1], m[2], m[3]
	case oldRe.MatchString(tag):
		m := oldRe.FindStringSubmatch(tag)
		t.kind, t.date, t.line, t.os = tagOldDated, m[1], m[2], m[3]
	case floatRe.MatchString(tag):
		m := floatRe.FindStringSubmatch(tag)
		t.kind, t.line, t.os = tagFloating, m[1], m[2]
	default:
		return t, false
	}
	if t.kind == tagFloating && frozenLines[t.line] {
		// Republished last years ago (3.5: September 2025; FACTS.md).
		t.kind = tagFrozen
	}
	if t.kind != tagDated && t.kind != tagOldDated && t.os != "" && ltscBuild[t.os] == 0 {
		// A retired semi-annual channel or a build-pinned name: no
		// longer published.
		t.kind = tagFrozen
	}
	return t, true
}

// judgement on a tag, before any image is read.
type tagJudgement struct {
	status  knowledge.Status
	reason  string
	fix     string
	target  string // the fixed dated tag to move to, "" when none
	propose string // a labelled proposal fix prints and never applies
	pull    bool   // only reading the image decides it
}

func judgeTag(t frameworkTag) tagJudgement {
	fixedDate := knowledge.FixedTagDate
	switch t.kind {
	case tagDated:
		if t.date < fixedDate {
			j := tagJudgement{status: knowledge.Vulnerable,
				reason: "the tag names the " + t.date + " release, before the first fixed release (" + fixedDate + ")"}
			if publishedFixed(t.line, t.os) {
				j.target = t.line + "-" + fixedDate + "-windowsservercore-" + t.os
				j.fix = "Move to " + j.target + " (the same line and Windows LTSC, the first release with the December 2026 .NET Framework update) or a later dated tag, then rebuild and redeploy"
				return j
			}
			return frozenAdvice(t, j)
		}
		confirm := "Scan the image (earlylight scan image) to confirm; nothing to change if it holds the fixed System.Web.dll"
		if publishedFixed(t.line, t.os) {
			return tagJudgement{status: knowledge.Unknown, pull: true, fix: confirm,
				reason: "the tag names the " + t.date + " release, on or after the first fixed release; a tag is not the image, so it is read to confirm"}
		}
		return tagJudgement{status: knowledge.Unknown, pull: true, fix: confirm, reason: "the tag names a release this detector has no record of"}
	case tagOldDated:
		return frozenAdvice(t, tagJudgement{status: knowledge.Vulnerable, reason: "the tag names the " + t.date + " release, years before the fix; tags of this form are no longer published"})
	case tagFrozen:
		if frozenLines[t.line] && (t.os == "" || ltscBuild[t.os] != 0) {
			return frozenAdvice(t, tagJudgement{status: knowledge.Vulnerable, reason: "the tag names .NET Framework " + t.line + ", whose images were last published before " + knowledge.Release + "; no fixed image carries this name"})
		}
		return frozenAdvice(t, tagJudgement{status: knowledge.Vulnerable, reason: "the tag names a Windows release whose images are no longer published (" + t.os + "); no fixed image carries this name"})
	}
	// Floating.
	j := tagJudgement{status: knowledge.Unknown, pull: true,
		reason: "a floating tag: what it holds depends on when it was pulled; images published before " + knowledge.Release + " are vulnerable"}
	if publishedFixed(t.line, t.os) {
		j.target = t.line + "-" + fixedDate + "-windowsservercore-" + t.os
		j.fix = "Pin " + j.target + " (the same line and LTSC, the first fixed release): a floating tag on a build host or node cache may still be an image from before " + knowledge.Release + ". Rebuild and redeploy"
	} else if t.line == "3.5" || t.line == "4.8-3.5" || ltscBuild[t.os] != 0 {
		a := frozenAdvice(t, j)
		j.fix, j.propose = a.fix, a.propose
	} else {
		j.fix = "Name the Windows LTSC in the tag and pin the dated " + fixedDate + " tag of the line (for example 4.8-" + fixedDate + "-windowsservercore-ltsc2019 or 4.8.1-" + fixedDate + "-windowsservercore-ltsc2022): which image this tag resolves to depends on the host"
	}
	return j
}

// frozenAdvice adds the proposal for a tag no fixed image carries: the
// dated 4.8 or 4.8.1 tag of the same LTSC, an in-place framework upgrade
// that is never applied automatically.
func frozenAdvice(t frameworkTag, j tagJudgement) tagJudgement {
	switch {
	case t.line == "3.5" || t.line == "4.8-3.5":
		j.fix = "No 3.5 image with the December 2026 update is published (the last 3.5 tags are from September 2025): install the update in the image's own build, or move the application to .NET Framework 4.8 or 4.8.1"
	case ltscBuild[t.os] != 0:
		l := proposedLine(t.os)
		j.propose = l + "-" + knowledge.FixedTagDate + "-windowsservercore-" + t.os
		j.fix = "No fixed image is published under this name. Proposal (not applied): " + j.propose + ", the dated .NET Framework " + l + " image of the same Windows LTSC; it upgrades the framework in place (" + t.line + " to " + l + "), so test the application on it first"
	default:
		j.fix = "No fixed image is published for this Windows release, and Windows itself is out of support there: move to a dated 4.8 or 4.8.1 tag of a supported LTSC (ltsc2019, ltsc2022 or ltsc2025)"
	}
	return j
}
