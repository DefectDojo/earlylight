package nemesiis

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/knowledge"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/repo"
	"github.com/DefectDojo/earlylight/internal/engine"
	"github.com/DefectDojo/earlylight/internal/netguard"
	"github.com/DefectDojo/earlylight/internal/source"
)

// Kind IDs for a source tree.
const (
	KindImagePin   = repo.RuleImage
	KindFeature    = repo.RuleFeature
	KindWebConfig  = repo.RuleWebConfig
	KindProject    = repo.RuleProject
	KindNotChecked = repo.RuleNotChecked
	KindImage      = "image"
)

func repoKinds() []engine.Kind {
	cwe := []string{"CWE-94"}
	return []engine.Kind{
		{ID: KindImagePin, Title: "Source tree uses a .NET Framework image without the fix for " + knowledge.CVE, Level: "error", SecuritySeverity: knowledge.CVSS, CWEs: cwe,
			Description: "A Dockerfile, Compose, Kubernetes, Helm values or CI file names an official mcr.microsoft.com/dotnet/framework image (aspnet, runtime or sdk) whose tag is a release from before " + knowledge.Release + ", a tag no fixed image is published under, or a floating tag or digest that is read to be decided."},
		{ID: KindImage, Title: "Image the source tree uses holds ASP.NET on .NET Framework vulnerable to " + knowledge.CVE, Level: "error", SecuritySeverity: knowledge.CVSS, CWEs: cwe,
			Description: "An image the tree builds on or deploys under a floating tag, a digest or a fixed dated tag, read from its registry for each Windows platform it is published for and judged as scan image does."},
		{ID: KindFeature, Title: "Source tree installs ASP.NET for IIS on Windows", Level: "warning", CWEs: cwe,
			Description: "A Dockerfile RUN line, PowerShell, Ansible, Packer or batch file installs the ASP.NET 4.x feature (Web-Asp-Net45, IIS-ASPNET45). The runtime is the base image's or the machine's .NET Framework, which needs the December 2026 update."},
		{ID: KindWebConfig, Title: "web.config sets legacy path handling", Level: "note",
			Description: "A web.config's httpRuntime targetFramework and appSettings decide whether legacy path handling, which the published NemesIIS path needs, is on. A setting, not a runtime: fix prints the interim switch and never applies it."},
		{ID: KindProject, Title: "ASP.NET web project on .NET Framework", Level: "note",
			Description: "A .csproj or .vbproj web application targets .NET Framework, so it runs on the server's .NET Framework and ASP.NET (ASP.NET Core and .NET 5 and later are not affected)."},
		{ID: KindNotChecked, Title: ".NET Framework image or configuration not checked for " + knowledge.CVE, Level: "note",
			Description: "An image reference that could not be resolved or read, a tag this detector does not know, or a file that could not be read. It is not known to be safe."},
	}
}

// ScanRepo checks a source tree.
func (d *Detector) ScanRepo(ctx context.Context, dir string, o engine.Options) *engine.Target {
	t := &engine.Target{Name: dir, Type: engine.Repository}
	res, err := repo.Scan(ctx, dir, repo.Options{})
	if err != nil {
		t.Error = err.Error()
		return t
	}
	t.Files = res.Files
	if res.Truncated {
		t.Incomplete = "the source tree has too many files to walk; what lies past the limit is not checked"
	}
	p := newPuller(d, o)
	for _, f := range res.Findings {
		if f.Pull != "" && !o.Offline {
			t.Findings = append(t.Findings, p.pulled(ctx, f, t)...)
			continue
		}
		t.Findings = append(t.Findings, repoFinding(f, o.Offline))
	}
	for _, s := range res.Skips {
		path := s.File
		if s.Line > 0 {
			path = fmt.Sprintf("%s:%d", s.File, s.Line)
		}
		t.Skipped = append(t.Skipped, source.Skip{Path: path, Reason: s.Reason})
	}
	return t
}

func repoFinding(f repo.Finding, offline bool) engine.Finding {
	v := engine.Unknown
	if f.Status == knowledge.Vulnerable {
		v = engine.Vulnerable
	}
	reason := f.Reason
	if f.Pull != "" && offline {
		reason += " (offline: the image was not read; rescan online to confirm)"
	}
	facts := map[string]string{"status": string(f.Status)}
	for k, val := range f.Props {
		facts[k] = val
	}
	if f.Interim != "" {
		facts["interim"] = f.Interim
	}
	out := engine.Finding{Kind: f.Rule, Path: f.File, Line: f.Line, Verdict: v, Reason: reason, Message: f.Message, Method: "source", Facts: facts, Fix: f.Fix,
		CVEs: []engine.CVEResult{{ID: knowledge.CVE, Verdict: v, Reason: reason}}}
	if f.Level == "warning" {
		out.Severity = "medium"
	}
	return out
}

// Limits on what one source-tree scan reads from registries: Windows
// images are gigabytes each.
const maxRepoImages = 6

// puller reads the images a tree references, each platform once.
type puller struct {
	d     *Detector
	o     engine.Options
	mu    sync.Mutex
	cache map[string]*engine.Target
	plats map[string][]string
}

func newPuller(d *Detector, o engine.Options) *puller {
	return &puller{d: d, o: o, cache: map[string]*engine.Target{}, plats: map[string][]string{}}
}

// pulled reads an image the tree references on each Windows platform it
// is published for (or those --platform names), and reports what it holds
// at the reference.
func (p *puller) pulled(ctx context.Context, f repo.Finding, t *engine.Target) []engine.Finding {
	img := f.Pull
	plats, err := p.platforms(ctx, img)
	if err != nil {
		g := repoFinding(f, false)
		g.Verdict = engine.Unknown
		g.Reason = refsClean(f.Reason + "; the image could not be read (" + err.Error() + "); rescan to confirm")
		g.CVEs[0].Verdict, g.CVEs[0].Reason = g.Verdict, g.Reason
		return []engine.Finding{g}
	}
	var out []engine.Finding
	for _, pl := range plats {
		if !wantPlatform(p.o.Platforms, f.Platform, pl) {
			continue
		}
		it, ok := p.scan(img, pl)
		if !ok {
			t.Skipped = append(t.Skipped, source.Skip{Path: fmt.Sprintf("%s:%d", f.File, f.Line), Reason: fmt.Sprintf("%s (%s) not read: past the limit of %d Windows images read per scan", img, platLabel(pl), maxRepoImages)})
			g := repoFinding(f, false)
			g.Verdict = engine.Unknown
			g.Reason = refsClean(fmt.Sprintf("%s; %s was not read: past the limit of %d Windows images per scan; scan it with earlylight image to confirm", f.Reason, platLabel(pl), maxRepoImages))
			g.CVEs[0].Verdict, g.CVEs[0].Reason = g.Verdict, g.Reason
			out = append(out, g)
			continue
		}
		out = append(out, fromPulled(f, pl, it)...)
	}
	if len(out) == 0 {
		g := repoFinding(f, false)
		g.Verdict = engine.Unknown
		g.Reason = refsClean(f.Reason + "; the image has no Windows platform that this scan builds for")
		g.CVEs[0].Verdict, g.CVEs[0].Reason = g.Verdict, g.Reason
		out = append(out, g)
	}
	return out
}

func refsClean(s string) string {
	if len(s) > 1500 {
		return s[:1500]
	}
	return s
}

func platLabel(pl string) string {
	if pl == "" {
		return "its one platform"
	}
	return pl
}

// wantPlatform keeps the platforms the tree builds for: FROM --platform,
// else --platform, else every Windows platform.
func wantPlatform(opts []string, from, pl string) bool {
	if pl == "" {
		return true
	}
	if !strings.HasPrefix(pl, "windows/") {
		return false
	}
	want := opts
	if from != "" && !strings.Contains(from, "$") {
		want = []string{from}
	}
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		if pl == w || strings.HasPrefix(pl, w+":") || strings.HasPrefix(pl, w+"/") {
			return true
		}
	}
	return false
}

func (p *puller) scan(img, pl string) (*engine.Target, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := img + "|" + pl
	if t, ok := p.cache[key]; ok {
		return t, true
	}
	if len(p.cache) >= maxRepoImages {
		return nil, false
	}
	t := engine.ScanImage([]engine.Detector{p.d}, img, engine.Options{Platform: pl, MaxFileSize: p.o.MaxFileSize, Guarded: true, PublicOnly: p.o.PublicOnly})
	p.cache[key] = t
	return t, true
}

func (p *puller) platforms(ctx context.Context, img string) ([]string, error) {
	p.mu.Lock()
	if pl, ok := p.plats[img]; ok {
		p.mu.Unlock()
		return pl, nil
	}
	p.mu.Unlock()
	pl, err := platforms(ctx, img, p.o)
	if err != nil {
		return nil, err
	}
	if pl == nil {
		pl = []string{""}
	}
	p.mu.Lock()
	p.plats[img] = pl
	p.mu.Unlock()
	return pl, nil
}

// fromPulled re-anchors what a read image holds at the reference. A part
// read, or no ASP.NET runtime found, is never a clean result.
func fromPulled(f repo.Finding, pl string, it *engine.Target) []engine.Finding {
	where := f.Pull
	if pl != "" {
		where += " (" + pl + ")"
	}
	if it.Digest != "" {
		where += " " + it.Digest
	}
	base := func() engine.Finding {
		g := repoFinding(f, false)
		g.Kind = KindImage
		g.Facts["image"], g.Facts["platform"], g.Facts["digest"] = f.Pull, pl, it.Digest
		return g
	}
	if it.Error != "" {
		g := base()
		g.Verdict, g.Reason = engine.Unknown, refsClean("the image could not be read: "+it.Error+"; rescan to confirm")
		g.Message = "uses " + where + ", which could not be read"
		g.CVEs[0].Verdict, g.CVEs[0].Reason = g.Verdict, g.Reason
		return []engine.Finding{g}
	}
	// The image-wide gap count is not used: a Windows image leaves
	// thousands of hard links across layers unsettled, and the detector
	// already turns any gap near the files its verdict rests on into
	// unknown.
	partial := it.Incomplete
	var out []engine.Finding
	for _, x := range it.Findings {
		if x.Kind != KindRuntime {
			continue
		}
		g := base()
		g.Verdict, g.Reason, g.Fix = x.Verdict, x.Reason, x.Fix
		for k, v := range x.Facts {
			if _, ok := g.Facts[k]; !ok || k == "status" {
				g.Facts[k] = v
			}
		}
		g.Facts["image_path"] = x.Path
		if g.Verdict.Cleared() && partial != "" {
			g.Verdict, g.Reason = engine.Unknown, refsClean("the image was read only in part ("+partial+"); "+x.Reason+"; rescan to confirm")
		}
		if g.Verdict == engine.Vulnerable && f.Fix != "" {
			g.Fix = f.Fix
		}
		g.Message = "uses " + where + ": " + x.Message
		g.CVEs = []engine.CVEResult{{ID: knowledge.CVE, Verdict: g.Verdict, Reason: g.Reason}}
		out = append(out, g)
	}
	if len(out) == 0 {
		g := base()
		g.Verdict = engine.Unknown
		g.Reason = "no .NET Framework System.Web.dll was found in the image as read"
		if partial != "" {
			g.Reason += " (read only in part: " + partial + ")"
		}
		g.Message = "uses " + where + ", where no ASP.NET on .NET Framework was found"
		g.CVEs[0].Verdict, g.CVEs[0].Reason = g.Verdict, g.Reason
		out = append(out, g)
	}
	return out
}

// platforms lists an image index's platforms ("windows/amd64:10.0.17763.x"),
// nil for a single image.
func platforms(ctx context.Context, ref string, o engine.Options) ([]string, error) {
	if err := registryRef(ref); err != nil {
		return nil, err
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeoutOf(o))
	defer cancel()
	desc, err := remote.Get(r, remote.WithContext(ctx), remote.WithTransport(netguard.Transport(o.PublicOnly)), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return nil, err
	}
	if !desc.MediaType.IsIndex() {
		return nil, nil
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range m.Manifests {
		if d.Platform == nil || d.Platform.OS == "unknown" || d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
			continue
		}
		out = append(out, d.Platform.String())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s is an image index with no images", ref)
	}
	sort.Strings(out)
	return out, nil
}

func timeoutOf(o engine.Options) time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 60 * time.Second
}

// registryRef accepts only a registry reference.
func registryRef(ref string) error {
	if strings.Contains(ref, "://") || strings.HasPrefix(ref, "docker-archive:") || strings.HasPrefix(ref, "rootfs:") || strings.HasPrefix(ref, "/") {
		return fmt.Errorf("%q is not a registry reference", ref)
	}
	if _, err := name.ParseReference(ref); err != nil {
		return fmt.Errorf("%q is not a valid image reference", ref)
	}
	return nil
}

// tagLister lists a repository's tags through the guarded transport.
func tagLister(o engine.Options) func(context.Context, string) ([]string, error) {
	return func(ctx context.Context, img string) ([]string, error) {
		if err := registryRef(img); err != nil {
			return nil, err
		}
		rn, err := name.NewRepository(img)
		if err != nil {
			return nil, err
		}
		lctx, cancel := context.WithTimeout(ctx, timeoutOf(o))
		defer cancel()
		pl, err := remote.NewPuller(remote.WithContext(lctx), remote.WithTransport(netguard.Transport(o.PublicOnly)), remote.WithAuthFromKeychain(authn.DefaultKeychain))
		if err != nil {
			return nil, err
		}
		l, err := pl.Lister(lctx, rn)
		if err != nil {
			return nil, err
		}
		var tags []string
		for l.HasNext() && len(tags) < 20000 {
			page, err := l.Next(lctx)
			if err != nil {
				return nil, err
			}
			tags = append(tags, page.Tags...)
		}
		return tags, nil
	}
}

// buildOf is the Windows build of an index platform ("windows/amd64:
// 10.0.17763.9623"), 0 when it names none.
func buildOf(pl string) int {
	_, v, ok := strings.Cut(pl, ":")
	if !ok {
		return 0
	}
	b, _ := knowledge.OSBuild(v)
	return b
}

// verifier reads the target image and requires: it is published for
// windows/amd64 on the Windows build of the current image; read in full on
// that platform, at least one ASP.NET runtime is found and every one is
// fixed, on that build. It returns the target's digest.
func (d *Detector) verifier(o engine.Options) func(ctx context.Context, current, target string) (string, error) {
	var mu sync.Mutex
	memo := map[string][2]string{}
	return func(ctx context.Context, current, target string) (string, error) {
		mu.Lock()
		if r, ok := memo[current+"|"+target]; ok {
			mu.Unlock()
			if r[1] != "" {
				return "", fmt.Errorf("%s", r[1])
			}
			return r[0], nil
		}
		mu.Unlock()
		dg, err := d.verify(ctx, o, current, target)
		mu.Lock()
		if err != nil {
			memo[current+"|"+target] = [2]string{"", err.Error()}
		} else {
			memo[current+"|"+target] = [2]string{dg, ""}
		}
		mu.Unlock()
		return dg, err
	}
}

// ltscOf is the Windows build an image tag's LTSC names, 0 for none.
func ltscOf(ref string) int {
	m := ltscRe.FindStringSubmatch(strings.ToLower(ref))
	if m == nil {
		return 0
	}
	return map[string]int{"2016": 14393, "2019": 17763, "2022": 20348, "2025": 26100}[m[1]]
}

var ltscRe = regexp.MustCompile(`-ltsc(2016|2019|2022|2025)(?:$|@)`)

func (d *Detector) verify(ctx context.Context, o engine.Options, current, target string) (string, error) {
	// The Windows build both tags name; a target on another build is
	// refused, whatever it holds.
	want := ltscOf(target)
	if c := ltscOf(current); want == 0 || c != 0 && c != want {
		return "", fmt.Errorf("%s and %s do not name the same Windows LTSC", current, target)
	}
	tp, err := platforms(ctx, target, o)
	if err != nil {
		return "", err
	}
	pl := ""
	for _, p := range tp {
		if strings.HasPrefix(p, "windows/amd64") && (want == 0 || buildOf(p) == want) {
			pl = p
		}
	}
	if tp != nil && pl == "" {
		return "", fmt.Errorf("%s is not published for windows/amd64 on Windows build %d", target, want)
	}
	it := engine.ScanImage([]engine.Detector{d}, target, engine.Options{Platform: pl, MaxFileSize: o.MaxFileSize, Guarded: true, PublicOnly: o.PublicOnly})
	switch {
	case it.Error != "":
		return "", fmt.Errorf("%s could not be read: %s", target, it.Error)
	case it.Incomplete != "":
		return "", fmt.Errorf("%s was read only in part", target)
	}
	n := 0
	for _, f := range it.Findings {
		if f.Kind != KindRuntime {
			continue
		}
		n++
		if f.Verdict != engine.Fixed {
			return "", fmt.Errorf("%s holds %s (%s: %s)", target, f.Message, f.Verdict, f.Reason)
		}
		if f.Facts["windows_build"] != fmt.Sprint(want) {
			return "", fmt.Errorf("%s is for Windows build %s, not %d", target, f.Facts["windows_build"], want)
		}
	}
	if n == 0 {
		return "", fmt.Errorf("no ASP.NET runtime was found in %s", target)
	}
	if it.Digest != "" {
		return it.Digest, nil
	}
	r, err := name.ParseReference(target)
	if err != nil {
		return "", err
	}
	hctx, cancel := context.WithTimeout(ctx, timeoutOf(o))
	defer cancel()
	desc, err := remote.Head(r, remote.WithContext(hctx), remote.WithTransport(netguard.Transport(o.PublicOnly)), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return "", err
	}
	return desc.Digest.String(), nil
}

// Fix moves dated and floating .NET Framework image tags to the first
// fixed dated tag of the same line and LTSC, after reading the new image.
// It prints the interim web.config switch and frozen-tag proposals, and
// applies neither.
func (d *Detector) Fix(ctx context.Context, dirs []string, o engine.Options, stdout, stderr io.Writer) int {
	reg := repo.Registry{}
	if !o.Offline {
		reg.Tags = tagLister(o)
		reg.Verify = d.verifier(o)
	}
	code := 0
	for _, dir := range dirs {
		res, err := repo.Scan(ctx, dir, repo.Options{})
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", repo.Printable(dir), err)
			return 2
		}
		if res.Truncated {
			fmt.Fprintf(stdout, "incomplete %s: the source tree has too many files to walk; what lies past the limit is not checked\n", repo.Printable(dir))
			code = max(code, 1)
		}
		for _, sk := range res.Skips {
			where := sk.File
			if sk.Line > 0 {
				where = fmt.Sprintf("%s:%d", sk.File, sk.Line)
			}
			fmt.Fprintf(stdout, "not checked %s  %s; rescan to confirm once it can be read\n", repo.Printable(where), repo.Printable(sk.Reason))
			code = max(code, 1)
		}
		p := newPuller(d, o)
		for _, f := range res.Findings {
			where := fmt.Sprintf("%s:%d", repo.Printable(f.File), f.Line)
			switch {
			case f.Rule == repo.RuleWebConfig || f.Rule == repo.RuleProject:
				fmt.Fprintf(stdout, "note       %s  %s\n", where, repo.Printable(f.Message))
				if f.Interim != "" {
					fmt.Fprintf(stdout, "           optional interim edit (not applied, not a fix):\n           %s\n", repo.Printable(f.Interim))
				}
				continue
			case f.Fixable:
				// A dated or floating tag with a fixed dated tag to move
				// to: planned and verified below.
			case f.Pull != "" && o.Offline:
				fmt.Fprintf(stdout, "not checked %s  %s (offline: the image was not read); rescan online to confirm\n           %s\n", where, repo.Printable(f.Message), repo.Printable(f.Fix))
				code = max(code, 1)
				continue
			case f.Pull != "":
				for _, g := range p.pulled(ctx, f, &engine.Target{}) {
					if g.Verdict == engine.Fixed {
						continue
					}
					verb := "not fixed "
					if g.Verdict == engine.Unknown {
						verb = "not checked"
					}
					fmt.Fprintf(stdout, "%s %s  %s\n           %s\n", verb, where, repo.Printable(g.Message), repo.Printable(firstNonEmpty(g.Fix, g.Reason)))
					code = max(code, 1)
				}
				continue
			default:
				verb := "not fixed "
				if f.Status != knowledge.Vulnerable {
					verb = "not checked"
				}
				fmt.Fprintf(stdout, "%s %s  %s\n           %s\n", verb, where, repo.Printable(f.Message), repo.Printable(f.Fix))
				code = max(code, 1)
				continue
			}
			ch, err := repo.Plan(ctx, dir, f, reg, repo.Options{})
			if err != nil {
				fmt.Fprintf(stdout, "not fixed  %s  %s\n           %s\n", where, repo.Printable(f.Message), repo.Printable(err.Error()))
				code = max(code, 1)
				continue
			}
			verb := "fixed"
			if o.DryRun {
				verb = "would fix"
			} else if err := repo.Apply(dir, ch); err != nil {
				fmt.Fprintf(stderr, "%s: %v\n", repo.Printable(ch.File), err)
				return 2
			}
			fmt.Fprintf(stdout, "%-10s %s  %s\n%s", verb, where, repo.Printable(ch.Summary), indent(repo.Diff(ch)))
		}
	}
	return code
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func indent(s string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if l != "" {
			b.WriteString("           " + l)
		}
	}
	return b.String()
}
