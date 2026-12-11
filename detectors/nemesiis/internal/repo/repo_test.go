package repo_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/knowledge"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/repo"
)

const fw = "mcr.microsoft.com/dotnet/framework/"

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, s := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scan(t *testing.T, files map[string]string) *repo.Result {
	t.Helper()
	res, err := repo.Scan(context.Background(), tree(t, files), repo.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func one(t *testing.T, res *repo.Result, rule string) repo.Finding {
	t.Helper()
	var got []repo.Finding
	for _, f := range res.Findings {
		if f.Rule == rule {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %+v", rule, res.Findings)
	}
	return got[0]
}

func TestImageTags(t *testing.T) {
	cases := []struct {
		image   string
		status  knowledge.Status
		fixable bool
		target  string
		pull    bool
	}{
		{fw + "aspnet:4.8-20261013-windowsservercore-ltsc2019", knowledge.Vulnerable, true, "4.8-20261208-windowsservercore-ltsc2019", false},
		{fw + "runtime:4.8-20261013-windowsservercore-ltsc2016", knowledge.Vulnerable, true, "4.8-20261208-windowsservercore-ltsc2016", false},
		{fw + "sdk:4.8.1-20261110-windowsservercore-ltsc2022", knowledge.Vulnerable, true, "4.8.1-20261208-windowsservercore-ltsc2022", false},
		{fw + "aspnet:4.8.1-20261013-windowsservercore-ltsc2025", knowledge.Vulnerable, true, "4.8.1-20261208-windowsservercore-ltsc2025", false},
		{fw + "aspnet:4.8-20261208-windowsservercore-ltsc2019", knowledge.Unknown, false, "", true},
		{fw + "aspnet:4.8.1-20270112-windowsservercore-ltsc2022", knowledge.Unknown, false, "", true},
		{fw + "aspnet:4.8-windowsservercore-ltsc2019", knowledge.Unknown, true, "4.8-20261208-windowsservercore-ltsc2019", true},
		{fw + "aspnet:4.8", knowledge.Unknown, false, "", true},
		{fw + "aspnet:latest", knowledge.Unknown, false, "", true},
		{fw + "aspnet", knowledge.Unknown, false, "", true},
		{fw + "aspnet:4.7.2-windowsservercore-ltsc2019", knowledge.Vulnerable, false, "", false},
		{fw + "runtime:3.5-windowsservercore-ltsc2022", knowledge.Vulnerable, false, "", false},
		{fw + "runtime:4.6.2", knowledge.Vulnerable, false, "", false},
		{fw + "aspnet:4.7.2-20190409-windowsservercore-ltsc2019", knowledge.Vulnerable, false, "", false},
		{fw + "aspnet:20190409-4.7.2-windowsservercore-ltsc2019", knowledge.Vulnerable, false, "", false},
		{fw + "aspnet:4.8-windowsservercore-1903", knowledge.Vulnerable, false, "", false},
		{fw + "aspnet:4.7.2-windowsservercore-10.0.14393.1066", knowledge.Vulnerable, false, "", false},
		{fw + "runtime:3.5-20250909-windowsservercore-ltsc2019", knowledge.Vulnerable, false, "", false},
		{fw + "aspnet:4.8-20261013-windowsservercore-ltsc2022", knowledge.Vulnerable, false, "", false},
		{fw + "aspnet:4.8@sha256:" + strings.Repeat("a", 64), knowledge.Unknown, false, "", true},
	}
	for _, c := range cases {
		t.Run(c.image, func(t *testing.T) {
			f := one(t, scan(t, map[string]string{"Dockerfile": "FROM " + c.image + "\nRUN echo hi\n"}), repo.RuleImage)
			if f.Status != c.status || f.Fixable != c.fixable || f.Target() != c.target || (f.Pull != "") != c.pull {
				t.Fatalf("got %s fixable=%v target=%q pull=%q reason=%q fix=%q", f.Status, f.Fixable, f.Target(), f.Pull, f.Reason, f.Fix)
			}
			if f.Fix == "" {
				t.Fatal("no fix text")
			}
			if strings.Contains(f.Message+f.Reason+f.Fix, "—") {
				t.Fatal("em dash")
			}
		})
	}
}

func TestFrozenProposal(t *testing.T) {
	f := one(t, scan(t, map[string]string{"Dockerfile": "FROM " + fw + "aspnet:4.7.2-20190409-windowsservercore-ltsc2019\n"}), repo.RuleImage)
	if f.Props["proposal"] != "4.8-20261208-windowsservercore-ltsc2019" || !strings.Contains(f.Fix, "Proposal (not applied)") {
		t.Fatalf("%q %q", f.Props["proposal"], f.Fix)
	}
}

func TestARGTag(t *testing.T) {
	res := scan(t, map[string]string{"Dockerfile": "ARG TAG=4.8.1-20261013-windowsservercore-ltsc2022\nFROM " + fw + "aspnet:${TAG}\n"})
	f := one(t, res, repo.RuleImage)
	if f.Status != knowledge.Vulnerable || !f.Fixable {
		t.Fatalf("%+v", f)
	}
	res = scan(t, map[string]string{"Dockerfile": "ARG TAG\nFROM " + fw + "aspnet:${TAG}\n"})
	if f := one(t, res, repo.RuleNotChecked); f.Status != knowledge.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestComposeAndKubernetes(t *testing.T) {
	res := scan(t, map[string]string{
		"compose.yaml": "services:\n  web:\n    image: " + fw + "aspnet:4.8-20261013-windowsservercore-ltsc2019\n",
		"k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: w}\nspec:\n  template:\n    spec:\n      containers:\n      - name: w\n        image: " +
			fw + "aspnet:4.8.1-20261013-windowsservercore-ltsc2022\n",
	})
	n := 0
	for _, f := range res.Findings {
		if f.Rule == repo.RuleImage && f.Status == knowledge.Vulnerable && f.Fixable {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%+v", res.Findings)
	}
}

func TestFeatureInstall(t *testing.T) {
	res := scan(t, map[string]string{
		"Dockerfile":         "# escape=`\nFROM mcr.microsoft.com/windows/servercore:ltsc2019\nRUN powershell -Command Install-WindowsFeature Web-Server, Web-Asp-Net45\n",
		"provision/site.yml": "- name: ASP.NET\n  ansible.windows.win_feature:\n    name:\n      - Web-Server\n      - Web-Asp-Net45\n",
		"notes.yml":          "features: [Web-Asp-Net45]\n",
	})
	var fs []repo.Finding
	for _, f := range res.Findings {
		if f.Rule == repo.RuleFeature {
			fs = append(fs, f)
		}
	}
	if len(fs) != 2 {
		t.Fatalf("%+v", res.Findings)
	}
	if fs[0].File != "Dockerfile" || fs[0].Line != 3 || fs[0].Pull != "mcr.microsoft.com/windows/servercore:ltsc2019" || fs[0].Status != knowledge.Unknown {
		t.Fatalf("%+v", fs[0])
	}
	if fs[1].File != "provision/site.yml" || fs[1].Status != knowledge.Unknown {
		t.Fatalf("%+v", fs[1])
	}
}

func TestWebConfig(t *testing.T) {
	cases := map[string]struct{ body, state string }{
		"no httpRuntime": {`<configuration><system.web><compilation targetFramework="4.8"/></system.web></configuration>`, "on"},
		"4.5":            {`<configuration><system.web><httpRuntime targetFramework="4.5"/></system.web></configuration>`, "on"},
		"4.6.2":          {`<configuration><system.web><httpRuntime targetFramework="4.6.2"/></system.web></configuration>`, "off"},
		"4.8":            {`<configuration><system.web><httpRuntime targetFramework="4.8" /></system.web></configuration>`, "off"},
		"switch off":     {`<configuration><appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false"/></appSettings></configuration>`, "off"},
		"switch on":      {`<configuration><appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="true"/></appSettings><system.web><httpRuntime targetFramework="4.8"/></system.web></configuration>`, "on"},
		"bad value":      {`<configuration><appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="no"/></appSettings></configuration>`, "unknown"},
		"external file":  {`<configuration><appSettings file="secret.config"/></configuration>`, "unknown"},
		"bad tf":         {`<configuration><system.web><httpRuntime targetFramework="four"/></system.web></configuration>`, "unknown"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := one(t, scan(t, map[string]string{"site/Web.config": c.body}), repo.RuleWebConfig)
			if f.Props["legacy_path_handling"] != c.state || f.Status != knowledge.Unknown {
				t.Fatalf("%+v", f)
			}
			if (f.Interim != "") != (c.state != "off") {
				t.Fatalf("interim %q for %s", f.Interim, c.state)
			}
		})
	}
}

func TestHostileWebConfig(t *testing.T) {
	bomb := `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><configuration><appSettings><add key="x" value="&lol2;"/></appSettings></configuration>`
	f := one(t, scan(t, map[string]string{"web.config": bomb}), repo.RuleNotChecked)
	if f.Status != knowledge.Unknown {
		t.Fatalf("%+v", f)
	}
	deep := "<configuration>" + strings.Repeat("<a>", 200) + strings.Repeat("</a>", 200) + "</configuration>"
	one(t, scan(t, map[string]string{"web.config": deep}), repo.RuleNotChecked)
}

func TestProject(t *testing.T) {
	csproj := `<Project ToolsVersion="15.0"><PropertyGroup><ProjectTypeGuids>{349c5851-65df-11da-9384-00065b846f21};{fae04ec0-301f-11d3-bf4b-00c04f79efbc}</ProjectTypeGuids>
<TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion></PropertyGroup><Import Project="$(VSToolsPath)\WebApplications\Microsoft.WebApplication.targets" /></Project>`
	f := one(t, scan(t, map[string]string{"Web/Web.csproj": csproj}), repo.RuleProject)
	if f.Props["target_framework_version"] != "4.7.2" || f.Line != 2 {
		t.Fatalf("%+v", f)
	}
	core := `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`
	for _, f := range scan(t, map[string]string{"Api/Api.csproj": core}).Findings {
		t.Fatalf("ASP.NET Core reported: %+v", f)
	}
}

type fakeRegistry struct {
	tags     []string
	verified []string
	fail     error
}

func (r *fakeRegistry) reg() repo.Registry {
	return repo.Registry{
		Tags: func(context.Context, string) ([]string, error) { return r.tags, nil },
		Verify: func(_ context.Context, cur, target string) (string, error) {
			r.verified = append(r.verified, cur+" -> "+target)
			if r.fail != nil {
				return "", r.fail
			}
			return "sha256:" + strings.Repeat("b", 64), nil
		},
	}
}

func TestPlanAndApply(t *testing.T) {
	dir := tree(t, map[string]string{"Dockerfile": "# escape=`\r\nFROM " + fw + "aspnet:4.8-20261013-windowsservercore-ltsc2019 AS base\r\nRUN echo\r\n"})
	res, err := repo.Scan(context.Background(), dir, repo.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var f repo.Finding
	for _, x := range res.Findings {
		if x.Rule == repo.RuleImage {
			f = x
		}
	}
	r := &fakeRegistry{tags: []string{"4.8-20261013-windowsservercore-ltsc2019", "4.8-20261208-windowsservercore-ltsc2019"}}
	ch, err := repo.Plan(context.Background(), dir, f, r.reg(), repo.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ch.New, "aspnet:4.8-20261208-windowsservercore-ltsc2019 AS base") || len(r.verified) != 1 {
		t.Fatalf("%+v %v", ch, r.verified)
	}
	if err := repo.Apply(dir, ch); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if !strings.Contains(string(b), "ltsc2019 AS base\r\n") {
		t.Fatalf("%q", b)
	}
	// A second apply finds the line changed.
	if err := repo.Apply(dir, ch); err == nil {
		t.Fatal("stale change applied")
	}
	// Nothing vulnerable is left; the new tag is read to be confirmed.
	res, _ = repo.Scan(context.Background(), dir, repo.Options{})
	for _, x := range res.Findings {
		if x.Status == knowledge.Vulnerable {
			t.Fatalf("%+v", x)
		}
	}
}

func TestPlanDeclines(t *testing.T) {
	dockerfile := "FROM " + fw + "aspnet:4.8-20261013-windowsservercore-ltsc2019\n"
	dir := tree(t, map[string]string{"Dockerfile": dockerfile})
	res, _ := repo.Scan(context.Background(), dir, repo.Options{})
	f := res.Findings[0]
	var d *repo.Declined
	// Not published.
	r := &fakeRegistry{tags: []string{"4.8-20261013-windowsservercore-ltsc2019"}}
	if _, err := repo.Plan(context.Background(), dir, f, r.reg(), repo.Options{}); !errors.As(err, &d) || len(r.verified) != 0 {
		t.Fatalf("%v", err)
	}
	// Verification fails.
	r = &fakeRegistry{tags: []string{"4.8-20261208-windowsservercore-ltsc2019"}, fail: errors.New("holds 4.8.4805")}
	if _, err := repo.Plan(context.Background(), dir, f, r.reg(), repo.Options{}); !errors.As(err, &d) {
		t.Fatalf("%v", err)
	}
	// No registry (offline).
	if _, err := repo.Plan(context.Background(), dir, f, repo.Registry{}, repo.Options{}); !errors.As(err, &d) {
		t.Fatalf("%v", err)
	}
	// The file changed since the scan.
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM busybox\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r = &fakeRegistry{tags: []string{"4.8-20261208-windowsservercore-ltsc2019"}}
	if _, err := repo.Plan(context.Background(), dir, f, r.reg(), repo.Options{}); !errors.As(err, &d) {
		t.Fatalf("%v", err)
	}
	// An ARG used twice.
	dir = tree(t, map[string]string{"Dockerfile": "ARG T=4.8-20261013-windowsservercore-ltsc2019\nFROM " + fw + "aspnet:${T}\nFROM " + fw + "runtime:${T}\n"})
	res, _ = repo.Scan(context.Background(), dir, repo.Options{})
	r = &fakeRegistry{tags: []string{"4.8-20261208-windowsservercore-ltsc2019"}}
	if _, err := repo.Plan(context.Background(), dir, res.Findings[0], r.reg(), repo.Options{}); !errors.As(err, &d) {
		t.Fatalf("%v", err)
	}
}

func FuzzScanWebConfig(f *testing.F) {
	f.Add(`<configuration><system.web><httpRuntime targetFramework="4.5"/></system.web></configuration>`)
	f.Add(`<configuration><appSettings><clear/><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false"/></appSettings></configuration>`)
	f.Fuzz(func(t *testing.T, s string) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "web.config"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Scan(context.Background(), dir, repo.Options{}); err != nil {
			t.Fatal(err)
		}
	})
}

// An image reference the scan cannot resolve is not checked, so it is
// reported, unless its file names a concrete image that is not Windows.
func TestUnresolved(t *testing.T) {
	for name, c := range map[string]struct {
		file, text string
		line       int
	}{
		"dockerfile-arg":   {"svc/Dockerfile", "ARG BASE\nFROM ${BASE}\nRUN echo hi\n", 2},
		"dockerfile-apk":   {"linux/Dockerfile", "ARG BASE\nFROM ${BASE}\nRUN apk add curl\n", 2},
		"compose-variable": {"compose.yaml", "services:\n  web:\n    image: ${WEB_IMAGE}\n    ports: [\"80:80\"]\n", 3},
		"windows-hint":     {"win/Dockerfile", "# escape=`\nFROM golang:1.22 AS build\nARG BASE\nFROM ${BASE}\nRUN powershell -Command Get-Date\n", 4},
	} {
		t.Run(name, func(t *testing.T) {
			res := scan(t, map[string]string{c.file: c.text})
			f := one(t, res, repo.RuleNotChecked)
			if f.File != c.file || f.Line != c.line || f.Status != knowledge.Unknown || f.Level != "note" {
				t.Fatalf("got %+v", f)
			}
		})
	}
	for name, text := range map[string]string{
		"dockerfile-linux-stage": "FROM golang:1.22 AS build\nRUN go build ./...\nARG BASE\nFROM ${BASE}\nCOPY --from=build /app /app\n",
		"compose-linux-service":  "services:\n  db:\n    image: postgres:16\n  web:\n    image: ${WEB_IMAGE}\n",
		"linux-only":             "FROM alpine:3.20\nRUN apk add curl\n",
	} {
		t.Run(name, func(t *testing.T) {
			file := "Dockerfile"
			if strings.HasPrefix(name, "compose") {
				file = "compose.yaml"
			}
			if res := scan(t, map[string]string{file: text}); len(res.Findings) != 0 {
				t.Fatalf("a Linux file reported: %+v", res.Findings)
			}
		})
	}
}

func find(t *testing.T, dir, file string, line int, rule, message string) (*repo.Finding, bool, error) {
	t.Helper()
	return repo.Find(context.Background(), dir, file, line, rule, message, repo.Options{})
}

func wantRescan(t *testing.T, f *repo.Finding, gone bool, err error) {
	t.Helper()
	var d *repo.Declined
	if gone || f != nil || !errors.As(err, &d) || !strings.Contains(d.Reason, "rescan to confirm") {
		t.Fatalf("want rescan to confirm, got %+v, gone %v, %v", f, gone, err)
	}
}

// A finding gone from a line the scan could not judge is not fixed.
func TestFindUnjudgedLine(t *testing.T) {
	pinned := fw + "aspnet:4.8-20261013-windowsservercore-ltsc2019"
	for name, c := range map[string]struct {
		file, before, after string
	}{
		// FROM ${BASE} in a file with a Linux stage: no finding at all.
		"dockerfile-arg-quiet": {"Dockerfile",
			"ARG BASE\nFROM golang:1.22 AS build\nFROM " + pinned + "\n",
			"ARG BASE\nFROM golang:1.22 AS build\nFROM ${BASE}\n"},
		// FROM ${BASE} alone: a not-checked note on the line.
		"dockerfile-arg-noted": {"Dockerfile",
			"ARG BASE\nFROM " + pinned + "\n",
			"ARG BASE\nFROM ${BASE}\n"},
		"compose-variable": {"compose.yaml",
			"services:\n  db:\n    image: postgres:16\n  web:\n    image: " + pinned + "\n",
			"services:\n  db:\n    image: postgres:16\n  web:\n    image: ${WEB_IMAGE}\n"},
		// The pin moved down and became unresolved; its old line holds
		// no image.
		"moved": {"Dockerfile",
			"FROM golang:1.22 AS build\nFROM " + pinned + "\nRUN echo hi\n",
			"FROM golang:1.22 AS build\nRUN echo hi\nARG BASE\nFROM ${BASE}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := tree(t, map[string]string{c.file: c.before})
			res, err := repo.Scan(context.Background(), dir, repo.Options{})
			if err != nil {
				t.Fatal(err)
			}
			pin := one(t, res, repo.RuleImage)
			if g, gone, err := find(t, dir, c.file, pin.Line, pin.Rule, pin.Message); err != nil || gone || g == nil || g.Line != pin.Line {
				t.Fatalf("before the edit: %+v, gone %v, %v", g, gone, err)
			}
			if err := os.WriteFile(filepath.Join(dir, c.file), []byte(c.after), 0o644); err != nil {
				t.Fatal(err)
			}
			g, gone, err := find(t, dir, c.file, pin.Line, pin.Rule, pin.Message)
			wantRescan(t, g, gone, err)
			g, gone, err = find(t, dir, c.file, pin.Line, pin.Rule, "")
			wantRescan(t, g, gone, err)
		})
	}
}

func TestFindGone(t *testing.T) {
	pinned := fw + "aspnet:4.8-20261013-windowsservercore-ltsc2019"
	dir := tree(t, map[string]string{
		"a/Dockerfile": "FROM golang:1.22 AS build\nFROM " + pinned + "\n",
		"b/Dockerfile": "FROM " + pinned + "\n",
		"c/Dockerfile": "FROM " + pinned + "\nARG BASE\nFROM ${BASE} AS other\n",
	})
	// Replaced by a resolved image: the line was judged.
	if err := os.WriteFile(filepath.Join(dir, "a/Dockerfile"), []byte("FROM golang:1.22 AS build\nFROM mcr.microsoft.com/dotnet/aspnet:8.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if g, gone, err := find(t, dir, "a/Dockerfile", 2, repo.RuleImage, ""); err != nil || !gone || g != nil {
		t.Fatalf("replaced: %+v, gone %v, %v", g, gone, err)
	}
	// Deleted.
	if err := os.Remove(filepath.Join(dir, "b/Dockerfile")); err != nil {
		t.Fatal(err)
	}
	if g, gone, err := find(t, dir, "./b/Dockerfile", 1, repo.RuleImage, ""); err != nil || !gone || g != nil {
		t.Fatalf("deleted: %+v, gone %v, %v", g, gone, err)
	}
	// Still there: an unresolved reference on another line does not
	// hide it.
	g, gone, err := find(t, dir, "c/Dockerfile", 1, repo.RuleImage, "")
	if err != nil || gone || g == nil || g.Line != 1 {
		t.Fatalf("still there: %+v, gone %v, %v", g, gone, err)
	}
	// The line replaced by a resolved image, an unresolved reference
	// elsewhere: the line was judged, so the pin is gone from it.
	if err := os.WriteFile(filepath.Join(dir, "c/Dockerfile"), []byte("FROM alpine:3.20\nARG BASE\nFROM ${BASE} AS other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if g, gone, err := find(t, dir, "c/Dockerfile", 1, repo.RuleImage, ""); err != nil || !gone || g != nil {
		t.Fatalf("replaced beside an unresolved reference: %+v, gone %v, %v", g, gone, err)
	}
	// A not-checked finding was never judged, so never fixed.
	g, gone, err = find(t, dir, "c/Dockerfile", 3, repo.RuleNotChecked, "")
	wantRescan(t, g, gone, err)
}

// FuzzScanRepo scans a Dockerfile and a Compose file and checks Find on
// what it reports: every finding is found again, and an image pin on a
// line the scan could not judge is never gone.
func FuzzScanRepo(f *testing.F) {
	f.Add("ARG BASE\nFROM ${BASE}\nRUN echo hi\n", "services:\n  web:\n    image: ${WEB_IMAGE}\n")
	f.Add("FROM golang:1.22 AS build\nARG BASE\nFROM ${BASE}\n", "services:\n  db:\n    image: postgres:16\n  web:\n    image: ${WEB_IMAGE}\n")
	f.Add("FROM "+fw+"aspnet:4.8-20261013-windowsservercore-ltsc2019\nRUN powershell Install-WindowsFeature Web-Asp-Net45\n", "services:\n  web:\n    image: "+fw+"aspnet:4.8\n")
	f.Fuzz(func(t *testing.T, dockerfile, compose string) {
		dir := t.TempDir()
		for name, s := range map[string]string{"Dockerfile": dockerfile, "compose.yaml": compose} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		res, err := repo.Scan(context.Background(), dir, repo.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) > 8 {
			res.Findings = res.Findings[:8]
		}
		for _, x := range res.Findings {
			g, gone, err := find(t, dir, x.File, x.Line, x.Rule, x.Message)
			if gone {
				t.Fatalf("%s:%d %s reads as gone right after the scan found it", x.File, x.Line, x.Rule)
			}
			if x.Rule != repo.RuleNotChecked && (err != nil || g == nil) {
				t.Fatalf("%s:%d %s not found again: %v", x.File, x.Line, x.Rule, err)
			}
			if x.Rule == repo.RuleNotChecked && x.Line > 0 {
				if _, gone, _ := find(t, dir, x.File, x.Line, repo.RuleImage, ""); gone {
					t.Fatalf("an image pin on not-checked line %s:%d reads as gone", x.File, x.Line)
				}
			}
		}
	})
}
