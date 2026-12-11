package repo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/DefectDojo/earlylight/internal/refs"
)

// notChecked declines a finding Find could not check again: it is not
// known to be fixed, so it must not read as gone.
func notChecked(format string, args ...any) error {
	return declined(format+"; rescan to confirm", args...)
}

// findRules are the rules Find rescans.
var findRules = map[string]bool{RuleImage: true, RuleFeature: true, RuleWebConfig: true, RuleProject: true, RuleNotChecked: true}

// Find rescans the tree and returns the finding with this rule at this line
// of file. message, when not empty, picks between several on the line and
// follows a finding that moved to another line of the file. gone is true
// only when this rescan judged the place the finding was and it is not
// there, or the file was deleted.
//
// Otherwise it declines with "rescan to confirm": a rule it does not
// rescan; a not-checked finding (it was never judged, so it is never
// fixed); a tree cut short, or a file this rescan could not read; a line
// with an image reference the rescan could not resolve (FROM ${BASE} with
// no default, image: ${WEB_IMAGE}), reported or not, or a not-checked
// finding; an image pin whose line holds no resolved image now, in a file
// with such a reference elsewhere, where the pin may have moved; and a line
// past the end of a file that still has findings of the rule.
//
// Callers (Sensei's /fix) should pass the finding's message: without it a
// finding that moved to another line reads as gone, unless an unresolved
// reference holds it back.
func Find(ctx context.Context, root, file string, line int, rule, message string, opts Options) (f *Finding, gone bool, err error) {
	// The path as the scan writes it: ./Dockerfile and svc/../Dockerfile
	// are Dockerfile, or the findings in it would not match.
	file = strings.TrimPrefix(path.Clean(filepath.ToSlash(file)), "./")
	if !findRules[rule] {
		return nil, false, notChecked("%s findings are not rescanned here, so %s:%d is not checked", refs.CleanText(rule, 60), file, line)
	}
	if rule == RuleNotChecked {
		// Never judged: what the rescan says now is a new finding, not
		// this one fixed.
		return nil, false, notChecked("%s:%d was not checked when it was scanned", file, line)
	}
	p, err := refs.SafePath(root, file)
	if err != nil {
		return nil, false, notChecked("%s is not a path in the tree (%v), so it is not checked", file, err)
	}
	if _, ok := opts.Overlay[file]; !ok {
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			if _, err := os.Stat(root); err != nil {
				return nil, false, fmt.Errorf("the repository root cannot be read: %w", err)
			}
			return nil, true, nil // the file is deleted, and its findings with it
		}
	}
	res, err := Scan(ctx, root, opts)
	if err != nil {
		return nil, false, err
	}
	// A cancelled scan stops early: what it did not reach is not gone.
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if res.Truncated {
		return nil, false, notChecked("the tree has too many files to walk, so %s may not have been read", file)
	}
	for _, sk := range append(append([]Skip(nil), res.Skips...), res.unjudged...) {
		if sk.File == "." || sk.File == file && sk.Line == 0 {
			return nil, false, notChecked("%s was not read: %s", file, sk.Reason)
		}
	}
	data, err := (&scanner{root: root, opts: opts}).read(file)
	if err != nil {
		return nil, false, notChecked("%s could not be read (%v), so it is not checked", file, err)
	}

	var at, inFile []Finding
	for _, g := range res.Findings {
		if g.File != file {
			continue
		}
		inFile = append(inFile, g)
		// web.config and web project findings are one a file: the file's
		// is this one, on whatever line it is now.
		if g.Rule == rule && (g.Line == line || rule == RuleWebConfig || rule == RuleProject) {
			at = append(at, g)
		}
	}
	if len(at) > 1 && message != "" {
		var picked []Finding
		for _, g := range at {
			if g.Message == message {
				picked = append(picked, g)
			}
		}
		if len(picked) > 0 {
			at = picked
		}
	}
	if len(at) > 0 {
		return &at[0], false, nil
	}
	if message != "" {
		// The line moved (an edit above it): the same finding elsewhere
		// in the file, when there is exactly one, is still this finding.
		var moved []Finding
		for _, g := range inFile {
			if g.Rule == rule && g.Message == message {
				moved = append(moved, g)
			}
		}
		if len(moved) == 1 {
			return &moved[0], false, nil
		}
		if len(moved) > 1 {
			return nil, false, declined("line %d of %s no longer has this finding and the file has %d like it; rescan and fix the new findings", line, file, len(moved))
		}
	}

	// Not there. That is gone only when this rescan judged the line.
	for _, g := range inFile {
		if g.Rule == RuleNotChecked && g.Line == line {
			return nil, false, notChecked("line %d of %s is not checked this time (%s)", line, file, g.Message)
		}
	}
	for _, sk := range res.unjudged {
		if sk.File == file && sk.Line == line {
			return nil, false, notChecked("line %d of %s holds an image reference this rescan could not resolve (%s)", line, file, sk.Reason)
		}
	}
	if rule == RuleImage && !res.judged[file][line] {
		// No image is resolved on the line now. A reference elsewhere in
		// the file that could not be resolved, or a tag not read, may be
		// the pin, moved.
		for _, sk := range res.unjudged {
			if sk.File == file {
				return nil, false, notChecked("line %d of %s holds no image now, and line %d holds an image reference this rescan could not resolve (%s): the pin may have moved there", line, file, sk.Line, sk.Reason)
			}
		}
		for _, g := range inFile {
			if g.Rule == RuleNotChecked {
				return nil, false, notChecked("line %d of %s holds no image now, and line %d is not checked (%s): the pin may have moved there", line, file, g.Line, g.Message)
			}
		}
	}
	n := strings.Count(string(data), "\n")
	if len(data) > 0 && data[len(data)-1] != '\n' {
		n++
	}
	if line < 1 || line > n {
		for _, g := range inFile {
			if g.Rule == rule {
				return nil, false, notChecked("line %d is past the end of %s, which changed since the scan and still has %s findings", line, file, rule)
			}
		}
	}
	return nil, true, nil
}
