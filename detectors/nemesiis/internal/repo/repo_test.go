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

func TestUnresolvedOnlyWhenWindows(t *testing.T) {
	res := scan(t, map[string]string{"linux/Dockerfile": "ARG BASE\nFROM ${BASE}\nRUN apk add curl\n"})
	if len(res.Findings) != 0 {
		t.Fatalf("a Linux Dockerfile reported: %+v", res.Findings)
	}
	res = scan(t, map[string]string{"win/Dockerfile": "# escape=`\nARG BASE\nFROM ${BASE}\nRUN powershell -Command Get-Date\n"})
	one(t, res, repo.RuleNotChecked)
}
