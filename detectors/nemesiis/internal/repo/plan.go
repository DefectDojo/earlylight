package repo

// Planning and applying an image tag move, ported from java4shell's
// internal/repo/plan.go: the edit is located from the reference's parts,
// checked by rescanning the edited file in memory, and written only when
// the line still reads as planned.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/knowledge"
	"github.com/DefectDojo/earlylight/internal/refs"
)

// Change is one line edit to a repository file.
type Change struct {
	File    string
	Line    int
	Old     string // the whole line, as it was
	New     string
	Summary string
}

// Declined is a plan that proposes no change, with the reason.
type Declined struct{ Reason string }

func (d *Declined) Error() string { return d.Reason }

func declined(format string, args ...any) error {
	return &Declined{Reason: refs.CleanText(fmt.Sprintf(format, args...), 1500)}
}

// Registry is what planning an image move needs from a registry: the tags
// of a repository, and a check that the target image holds only fixed
// runtimes on the Windows build the current one is for (returning its
// digest).
type Registry struct {
	Tags   func(ctx context.Context, repo string) ([]string, error)
	Verify func(ctx context.Context, current, target string) (string, error)
}

// Target is the tag a fixable finding moves to.
func (f Finding) Target() string { return f.target }

// Plan finds the edit that fixes a finding, checks it by rescanning the
// edited file in memory, and returns it without writing anything.
func Plan(ctx context.Context, root string, f Finding, reg Registry, opts Options) (*Change, error) {
	if !f.Fixable || f.target == "" || f.ref == nil {
		return nil, declined("%s", f.Fix)
	}
	r := f.ref
	image := r.Image
	if reg.Tags == nil || reg.Verify == nil {
		return nil, declined("moving %s needs the registry, which this run does not use; change it by hand", image)
	}
	start := refs.TagStart(image)
	if start < 0 || strings.Contains(image, "@") {
		return nil, declined("the tag of %s cannot be retagged automatically", image)
	}
	tag := image[start:]
	tags, err := reg.Tags(ctx, strings.TrimSuffix(image[:start], ":"))
	if err != nil {
		return nil, declined("the tags of %s could not be listed (%v); try again later, or change it by hand", image[:start-1], err)
	}
	published := false
	for _, t := range tags {
		if t == f.target {
			published = true
			break
		}
	}
	if !published {
		return nil, declined("%s is not in the registry's tag list; change it by hand", f.target)
	}
	newImage := image[:start] + f.target
	off := 0
	var part *refs.Part
	for i := range r.Parts {
		p := &r.Parts[i]
		if off <= start && off+len(p.Text) >= len(image) {
			part = p
			break
		}
		off += len(p.Text)
	}
	if part == nil || part.Column == 0 || part.Line == 0 {
		return nil, declined("the tag of %s is not written in one place this fix can edit; change it by hand", image)
	}
	file := part.File
	if file == "" {
		file = r.File
	}
	col := part.Column - 1 + (start - off)
	if part.Var != "" {
		if n, err := varUses(root, r.File, part.Var, opts); err != nil || n > 1 {
			return nil, declined("%s gets its tag from %s, which %s uses in more than one place; change it by hand", image, part.Var, r.File)
		}
		if file != r.File {
			if other, err := varUsedBeside(root, file, r.File, part.Var, opts); err != nil || other != "" {
				return nil, declined("%s gets its tag from %s in %s, which %s uses too; change it by hand", image, part.Var, file, other)
			}
		}
	}
	digest, err := reg.Verify(ctx, image, newImage)
	if err != nil {
		var d *Declined
		if errors.As(err, &d) {
			return nil, err
		}
		return nil, declined("%s could not be verified (%v); try again later, or change it by hand", newImage, err)
	}
	where := ""
	if part.Var != "" {
		where = fmt.Sprintf(" (in the value of %s)", part.Var)
	}
	why := "the first dated release of the same line and Windows LTSC with the December 2026 .NET Framework update"
	if t, ok := parseTag("", tag); ok && t.kind == tagFloating {
		why = "the floating tag's content depends on when it was pulled; this pins the first dated release of the same line and LTSC with the December 2026 .NET Framework update"
	}
	return planLine(ctx, root, f, file, part.Line, col, tag, f.target, opts,
		fmt.Sprintf("Changes the image %s to %s on line %d of %s%s: %s, read from the registry and checked to hold System.Web.dll at the fixed build on the same Windows build (digest checked: %s). Rebuild and redeploy.",
			image, newImage, part.Line, file, where, why, digest))
}

// planLine replaces old with repl at col on a line and rescans the file in
// memory: the finding must be gone and nothing new may appear.
func planLine(ctx context.Context, root string, f Finding, file string, line, col int, old, repl string, opts Options, summary string) (*Change, error) {
	b, ok := opts.Overlay[file]
	if !ok {
		var err error
		if b, err = readFile(root, file); err != nil {
			return nil, declined("%s could not be read: %v", file, err)
		}
	}
	ls := strings.Split(string(b), "\n")
	if line < 1 || line > len(ls) {
		return nil, declined("line %d of %s is gone; rescan", line, file)
	}
	cur := strings.TrimSuffix(ls[line-1], "\r")
	if col < 0 || col+len(old) > len(cur) || cur[col:col+len(old)] != old {
		return nil, declined("line %d of %s no longer reads as the scan found it; rescan", line, file)
	}
	newLine := cur[:col] + repl + cur[col+len(old):]
	cr := ""
	if strings.HasSuffix(ls[line-1], "\r") {
		cr = "\r"
	}
	edited := append([]string(nil), ls...)
	edited[line-1] = newLine + cr
	over := map[string][]byte{}
	for k, v := range opts.Overlay {
		over[k] = v
	}
	over[file] = []byte(strings.Join(edited, "\n"))
	before, err := Scan(ctx, root, Options{Overlay: opts.Overlay})
	if err != nil {
		return nil, err
	}
	after, err := Scan(ctx, root, Options{Overlay: over})
	if err != nil {
		return nil, err
	}
	key := func(x Finding) string {
		return x.Rule + "|" + x.File + "|" + x.Props["image"] + "|" + string(x.Status)
	}
	had := map[string]int{}
	for _, x := range before.Findings {
		had[key(x)]++
	}
	for _, x := range after.Findings {
		if x.File == f.File && x.Line == f.Line && x.Rule == f.Rule && x.Status == knowledge.Vulnerable {
			return nil, declined("after the edit, line %d of %s still names a release without the fix; change it by hand", f.Line, f.File)
		}
		if had[key(x)] == 0 && x.Level != "note" && x.Status == knowledge.Vulnerable {
			return nil, declined("the edit would add a new finding (%s at %s:%d); change it by hand", x.Message, x.File, x.Line)
		}
		had[key(x)]--
	}
	if len(after.Skips) > len(before.Skips) {
		return nil, declined("after the edit, %s no longer reads cleanly; change it by hand", file)
	}
	return &Change{File: file, Line: line, Old: cur, New: newLine, Summary: refs.CleanText(summary, 800)}, nil
}

// Apply writes a change after checking the line still reads as planned. It
// keeps the file's mode and line ending and writes atomically.
func Apply(root string, ch *Change) error {
	p, err := refs.SafePath(root, ch.File)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	b, err := readFile(root, ch.File)
	if err != nil {
		return err
	}
	ls := strings.Split(string(b), "\n")
	if ch.Line < 1 || ch.Line > len(ls) || strings.TrimSuffix(ls[ch.Line-1], "\r") != ch.Old {
		return fmt.Errorf("%s changed since the plan: line %d no longer reads as planned", ch.File, ch.Line)
	}
	cr := ""
	if strings.HasSuffix(ls[ch.Line-1], "\r") {
		cr = "\r"
	}
	ls[ch.Line-1] = ch.New + cr
	tmp, err := os.CreateTemp(filepath.Dir(p), ".earlylight-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(strings.Join(ls, "\n")); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, fi.Mode().Perm()); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, p)
}

// Diff shows a change.
func Diff(ch *Change) string {
	return fmt.Sprintf("@@ %s line %d @@\n- %s\n+ %s\n", Printable(ch.File), ch.Line, Printable(ch.Old), Printable(ch.New))
}

// Printable shows repository text safely on a terminal.
func Printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// varUses counts the places a file uses a variable ($VAR, ${VAR}).
func varUses(root, file, name string, opts Options) (int, error) {
	b, ok := opts.Overlay[file]
	if !ok {
		var err error
		if b, err = readFile(root, file); err != nil {
			return 0, err
		}
	}
	re := regexp.MustCompile(`\$\{?` + regexp.QuoteMeta(name) + `\b`)
	return len(re.FindAllIndex(b, -1)), nil
}

// varUsedBeside names another Compose or Dockerfile in the directory of
// def (the file that sets a variable) that uses the variable too, "" when
// only user does.
func varUsedBeside(root, def, user, name string, opts Options) (string, error) {
	dir, p := path.Dir(def), root
	if dir != "." {
		var err error
		if p, err = refs.SafePath(root, dir); err != nil {
			return "", err
		}
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		rel := path.Join(dir, e.Name())
		low := strings.ToLower(e.Name())
		if !e.Type().IsRegular() || rel == def || rel == user || !isDockerfile(low) && !strings.HasSuffix(low, ".yml") && !strings.HasSuffix(low, ".yaml") {
			continue
		}
		if n, err := varUses(root, rel, name, opts); err != nil {
			return rel, err
		} else if n > 0 {
			return rel, nil
		}
	}
	return "", nil
}
