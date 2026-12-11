// Package knowledge holds what is known about CVE-2026-142748 (NemesIIS):
// the .NET Framework lines, the Windows builds the December 2026 CVRF
// lists, the fixed System.Web.dll file versions and the knowledge base
// articles, and the container image tags. Sources are in FACTS.md.
package knowledge

import (
	"fmt"
	"strings"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe"
)

// Identity.
const (
	CVE       = "CVE-2026-142748"
	Name      = "NemesIIS"
	Disclosed = "2026-12-08"
	CVSS      = "9.8"
	Checked   = "2026-12-10"
	// Release is the Patch Tuesday that carries the fix.
	Release = "2026-12-08"
)

// Line is a .NET Framework servicing line, from System.Web.dll's version.
type Line string

const (
	// CLR2 is .NET Framework 2.0 to 3.5 (System.Web.dll 2.0.50727.x).
	CLR2 Line = "3.5"
	// Legacy4 is 4.0 to 4.6.1 (System.Web.dll 4.0.30319.x, 4.6.81 to
	// 4.6.1585): out of support, no fix.
	Legacy4 Line = "4.0-4.6.1"
	// Net47 is 4.6.2 to 4.7.2, serviced as 4.7.x builds. 4.6.2 starts at
	// 4.6.1586, the build Windows 10 1607 and Server 2016 ship inbox
	// (4.6.1590 elsewhere).
	Net47 Line = "4.6.2-4.7.2"
	// Net48 is 4.8 (4.8.3761 to 4.8.8999).
	Net48 Line = "4.8"
	// Net481 is 4.8.1 (4.8.9000 and later).
	Net481 Line = "4.8.1"
)

// LineOf names the line of a System.Web.dll file version. ok is false for
// a version that belongs to no known line.
func LineOf(v pe.Version) (Line, bool) {
	switch {
	case v[0] == 2 && v[1] == 0 && v[2] == 50727:
		return CLR2, true
	case v[0] == 4 && v[1] == 0 && v[2] == 30319:
		return Legacy4, true
	case v[0] == 4 && v[1] == 6 && v[2] < 1586:
		// 4.6, 4.6.1: 4.6.81 to 4.6.10xx, and 4.6.2 previews below the
		// 1607 inbox build 4.6.1586.
		return Legacy4, true
	case v[0] == 4 && (v[1] == 6 || v[1] == 7):
		return Net47, true
	case v[0] == 4 && v[1] == 8 && v[2] >= 3761 && v[2] < 9000:
		return Net48, true
	case v[0] == 4 && v[1] == 8 && v[2] >= 9000:
		return Net481, true
	}
	return "", false
}

// CLR is the runtime directory a line loads from.
func (l Line) CLR() string {
	if l == CLR2 {
		return "v2.0.50727"
	}
	return "v4.0.30319"
}

// OS is a Windows build the CVRF names.
type OS struct {
	Build int
	Names string
	// NoPublicFix is set for a build the CVRF does not list: Searchlight
	// reports Windows Server 2012 to 2025 affected, and a build out of
	// public support gets no listed update.
	NoPublicFix bool
	Fixes       map[Line]Fix
}

// Fix is one CVRF remediation row for a line on a Windows build.
type Fix struct {
	KB    string
	Build pe.Version // FixedBuild, which is System.Web.dll's FileVersion
	// Confirmed is true only when a System.Web.dll installed by this same
	// KB was read and carries exactly this version (an updated Microsoft
	// image, FACTS.md). The same build number seen under another KB on
	// another Windows build does not confirm a row: a cleared verdict needs
	// evidence. A version at or past an unconfirmed build is unknown.
	Confirmed bool
}

func v(s string) pe.Version {
	x, ok := pe.ParseVersion(s)
	if !ok {
		panic("knowledge: bad version " + s)
	}
	return x
}

// Builds is every Windows build the detector knows, by build number.
var Builds = map[int]*OS{
	14393: {Build: 14393, Names: "Windows Server 2016 / Windows 10 1607", Fixes: map[Line]Fix{
		CLR2:  {KB: "KB5134786", Build: v("2.0.50727.8990")},
		Net47: {KB: "KB5134786", Build: v("4.7.4152.0"), Confirmed: true},
		Net48: {KB: "KB5137295", Build: v("4.8.4813.0"), Confirmed: true},
	}},
	17763: {Build: 17763, Names: "Windows Server 2019 / Windows 10 1809", Fixes: map[Line]Fix{
		CLR2:  {KB: "KB5137290 (with 4.7.2) or KB5137289 (with 4.8)", Build: v("2.0.50727.9077")},
		Net47: {KB: "KB5137290", Build: v("4.7.4152.0"), Confirmed: true},
		Net48: {KB: "KB5137289", Build: v("4.8.4813.0"), Confirmed: true},
	}},
	19044: win10("Windows 10 21H2", 19044),
	19045: win10("Windows 10 22H2", 19045),
	20348: {Build: 20348, Names: "Windows Server 2022", Fixes: map[Line]Fix{
		CLR2:   {KB: "KB5137287 (with 4.8) or KB5137284 (with 4.8.1)", Build: v("2.0.50727.9192")},
		Net48:  {KB: "KB5137287", Build: v("4.8.4813.0"), Confirmed: true},
		Net481: {KB: "KB5137284", Build: v("4.8.9366.0"), Confirmed: true},
	}},
	26100: win11("Windows 11 24H2 / Windows Server 2025", 26100),
	26200: win11("Windows 11 25H2", 26200),
	28000: {Build: 28000, Names: "Windows 11 26H1", Fixes: map[Line]Fix{
		CLR2:   {KB: "KB5138063", Build: v("2.0.50727.9192")},
		Net481: {KB: "KB5137297", Build: v("4.8.9366.0")},
	}},
}

func win10(name string, b int) *OS {
	return &OS{Build: b, Names: name, Fixes: map[Line]Fix{
		CLR2:   {KB: "KB5137288 (with 4.8) or KB5137285 (with 4.8.1)", Build: v("2.0.50727.9192")},
		Net48:  {KB: "KB5137288", Build: v("4.8.4813.0")},
		Net481: {KB: "KB5137285", Build: v("4.8.9366.0")},
	}}
}

// win11 is a build KB5137282 updates. Its 4.8.1 row is confirmed by the
// ltsc2025 image, whose OS update layer is that KB's System.Web.dll.
func win11(name string, b int) *OS {
	return &OS{Build: b, Names: name, Fixes: map[Line]Fix{
		CLR2:   {KB: "KB5137282", Build: v("2.0.50727.9192")},
		Net481: {KB: "KB5137282", Build: v("4.8.9366.0"), Confirmed: true},
	}}
}

// NoFix lists Windows builds the CVRF does not list, which receive no
// public update.
var NoFix = map[int]string{
	6002:  "Windows Server 2008",
	7601:  "Windows Server 2008 R2 / Windows 7",
	9200:  "Windows Server 2012",
	9600:  "Windows Server 2012 R2 / Windows 8.1",
	10240: "Windows 10 1507",
	10586: "Windows 10 1511",
	15063: "Windows 10 1703",
	16299: "Windows 10 1709 / Windows Server 1709",
	17134: "Windows 10 1803 / Windows Server 1803",
	18362: "Windows 10 1903 / Windows Server 1903",
	18363: "Windows 10 1909 / Windows Server 1909",
	19041: "Windows 10 2004 / Windows Server 2004",
	19042: "Windows 10 20H2 / Windows Server 20H2",
	19043: "Windows 10 21H1",
	22000: "Windows 11 21H2",
	22621: "Windows 11 22H2",
	22631: "Windows 11 23H2",
}

// Status is a verdict on one runtime line.
type Status string

const (
	Vulnerable Status = "vulnerable"
	Fixed      Status = "fixed"
	Unknown    Status = "unknown"
)

// Judgement is the verdict on one System.Web.dll version on one build.
type Judgement struct {
	Status Status
	Reason string
	Fix    string // what to install
	Line   Line
}

// lowest returns the lowest fixed build the CVRF lists for a line on any
// Windows build.
func lowest(l Line) (pe.Version, bool) {
	var out pe.Version
	found := false
	for _, os := range Builds {
		if f, ok := os.Fixes[l]; ok && (!found || f.Build.Compare(out) < 0) {
			out, found = f.Build, true
		}
	}
	return out, found
}

// Judge decides one System.Web.dll version on a Windows build (0 when the
// build is not known). prerelease is set for a file the version resource
// marks as a pre-release build.
func Judge(ver pe.Version, build int, prerelease bool) Judgement {
	line, ok := LineOf(ver)
	if !ok {
		return Judgement{Status: Unknown, Reason: "System.Web.dll " + ver.String() + " belongs to no .NET Framework line this detector knows"}
	}
	j := Judgement{Line: line}
	if prerelease {
		j.Status, j.Reason = Unknown, "System.Web.dll "+ver.String()+" is marked as a pre-release build, which no published fix is listed for"
		return j
	}
	if line == Legacy4 {
		j.Status = Vulnerable
		j.Reason = ".NET Framework " + string(line) + " (System.Web.dll " + ver.String() + ") is out of support: no update for " + CVE + " is published for it"
		j.Fix = "Install .NET Framework 4.8 or 4.8.1 with the December 2026 security update for this Windows build"
		return j
	}
	if build == 0 {
		low, ok := lowest(line)
		if ok && ver.Compare(low) < 0 {
			j.Status = Vulnerable
			j.Reason = fmt.Sprintf("System.Web.dll %s is older than every fixed build the December 2026 CVRF lists for .NET Framework %s (lowest %s); the Windows build was not read", ver, line, low)
			j.Fix = "Install the December 2026 .NET Framework security update for this Windows build"
			return j
		}
		j.Status, j.Reason = Unknown, "the Windows build was not read, so which fixed build applies to System.Web.dll "+ver.String()+" is not known"
		return j
	}
	if name, ok := NoFix[build]; ok {
		low, okLow := lowest(line)
		if okLow && ver.Compare(low) >= 0 {
			j.Status = Unknown
			j.Reason = fmt.Sprintf("%s (build %d) is not in the December 2026 CVRF; System.Web.dll %s is at or past the public fixed builds of .NET Framework %s, but no fix for this Windows release is published to compare with", name, build, ver, line)
			return j
		}
		j.Status = Vulnerable
		j.Reason = fmt.Sprintf("%s (build %d) is not in the December 2026 CVRF: no public update for %s is listed for it (Extended Security Updates customers: check the ESU release)", name, build, CVE)
		j.Fix = "No public fix for this Windows release; move to a supported Windows Server build with the December 2026 .NET Framework update"
		return j
	}
	os, ok := Builds[build]
	if !ok {
		low, okLow := lowest(line)
		if okLow && ver.Compare(low) < 0 {
			j.Status = Vulnerable
			j.Reason = fmt.Sprintf("Windows build %d is not one this detector knows; System.Web.dll %s is older than every fixed build listed for .NET Framework %s (lowest %s)", build, ver, line, low)
			j.Fix = "Install the December 2026 .NET Framework security update for this Windows build"
			return j
		}
		j.Status, j.Reason = Unknown, fmt.Sprintf("Windows build %d is not one this detector knows, so no fixed build of .NET Framework %s applies", build, line)
		return j
	}
	fix, ok := os.Fixes[line]
	if !ok {
		j.Status = Unknown
		j.Reason = fmt.Sprintf("the December 2026 CVRF lists no .NET Framework %s update for %s (build %d), where System.Web.dll %s was found", line, os.Names, build, ver)
		return j
	}
	j.Fix = fmt.Sprintf("Install %s (.NET Framework %s, December 2026) for %s; System.Web.dll %s or later carries the fix, then restart IIS", fix.KB, line, os.Names, fix.Build)
	if ver.Compare(fix.Build) < 0 {
		j.Status = Vulnerable
		j.Reason = fmt.Sprintf("System.Web.dll %s is older than %s, the fixed build of .NET Framework %s on %s (%s)", ver, fix.Build, line, os.Names, fix.KB)
		return j
	}
	if branch(ver) != branch(fix.Build) {
		j.Status = Unknown
		j.Reason = fmt.Sprintf("System.Web.dll %s is past %s, the fixed build of .NET Framework %s on %s, but from another servicing branch, so whether it carries the fix is not known", ver, fix.Build, line, os.Names)
		return j
	}
	if !fix.Confirmed {
		j.Status = Unknown
		j.Reason = fmt.Sprintf("System.Web.dll %s is at or past %s, the CVRF fixed build of .NET Framework %s on %s, but that the file carries this build number was not confirmed against an updated image", ver, fix.Build, line, os.Names)
		return j
	}
	j.Status = Fixed
	j.Reason = fmt.Sprintf("System.Web.dll %s is at or past %s, the fixed build of .NET Framework %s on %s (%s)", ver, fix.Build, line, os.Names, fix.KB)
	j.Fix = ""
	return j
}

// branch is a version's servicing branch: .NET Framework numbers builds
// of one branch within one thousand (4.8.4xxx, 4.8.9xxx, 4.8.10xxx), and
// the 3.5 runtime within the last part (2.0.50727.8xxx, .9xxx).
func branch(v pe.Version) [3]uint16 {
	if v[0] == 2 {
		return [3]uint16{v[0], v[1], v[3] / 1000}
	}
	return [3]uint16{v[0], v[1], v[2] / 1000}
}

// FileBuild maps the build a system file's version reports to the build
// whose fixes apply. Windows 10 2004 to 22H2 share one set of files
// (10.0.19041.x), as do Windows 11 24H2 and 25H2 (10.0.26100.x) and 22H2
// and 23H2 (10.0.22621.x): the CVRF lists the same update for each of
// those that it lists at all.
func FileBuild(b int) (int, string) {
	switch b {
	case 19041:
		return 19045, "Windows 10 2004 to 22H2 (their files report build 19041; the December 2026 update is published for 21H2 and 22H2 only)"
	case 26100:
		return 26100, "Windows 11 24H2 or 25H2, or Windows Server 2025 (files report build 26100)"
	}
	return b, OSName(b)
}

// ImageTag is the first fixed dated tag of the official .NET Framework
// images for a line on a Windows build, "" when there is none, and the
// line that tag carries. That line can be newer than l: no fixed image of
// 4.6.2 to 4.7.2 or of 4.8 on Server 2022 is published, so the tag is then
// an in-place framework upgrade, to be offered only as a proposal.
func ImageTag(l Line, build int) (string, Line) {
	switch {
	case build == 14393 && (l == Net48 || l == Net47):
		return "4.8-" + FixedTagDate + "-windowsservercore-ltsc2016", Net48
	case build == 17763 && (l == Net48 || l == Net47):
		return "4.8-" + FixedTagDate + "-windowsservercore-ltsc2019", Net48
	case build == 20348 && (l == Net48 || l == Net481):
		return "4.8.1-" + FixedTagDate + "-windowsservercore-ltsc2022", Net481
	case build == 26100 && l == Net481:
		return "4.8.1-" + FixedTagDate + "-windowsservercore-ltsc2025", Net481
	}
	return "", ""
}

// FixedTagDate is the date part of the first fixed dated image tags;
// LastVulnerableTagDate the release before it.
const (
	FixedTagDate          = "20261208"
	LastVulnerableTagDate = "20261013"
)

// Check reports data that contradicts itself.
func Check() error {
	for b, os := range Builds {
		if os.Build != b {
			return fmt.Errorf("knowledge: build %d filed under %d", os.Build, b)
		}
		if _, dup := NoFix[b]; dup {
			return fmt.Errorf("knowledge: build %d both fixed and without a fix", b)
		}
		for l, f := range os.Fixes {
			got, ok := LineOf(f.Build)
			if !ok || got != l || f.KB == "" {
				return fmt.Errorf("knowledge: fix %s for %s on %d is not of that line", f.Build, l, b)
			}
		}
	}
	return nil
}

// OSBuild reads the build number from an image's os.version
// ("10.0.17763.9623") or a kernel32/ntoskrnl file version.
func OSBuild(s string) (int, bool) {
	parts := strings.Split(s, ".")
	if len(parts) < 3 || parts[0] != "10" && parts[0] != "6" {
		return 0, false
	}
	n := 0
	for _, c := range parts[2] {
		if c < '0' || c > '9' || n > 1e6 {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if n == 0 {
		return 0, false
	}
	return n, true
}

// OSName names a build for messages.
func OSName(build int) string {
	if o, ok := Builds[build]; ok {
		return o.Names
	}
	if n, ok := NoFix[build]; ok {
		return n
	}
	return fmt.Sprintf("Windows build %d", build)
}
