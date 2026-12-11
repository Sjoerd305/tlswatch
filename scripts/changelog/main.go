// Command changelog keeps CHANGELOG.md from changelog fragments.
//
// Every change adds its own file to changelog.d/ instead of a line in
// CHANGELOG.md, so two branches never edit the same lines and merging
// one pull request does not put the others in conflict. A fragment holds
// the change's line, "- " and one paragraph, as it will stand in the
// changelog; a change may have more than one line. The file name is free
// (the branch name is a good one) and is not shown anywhere.
//
//	go run ./scripts/changelog
//	    prints the lines that the next release will get, newest first.
//	go run ./scripts/changelog -check
//	    checks the fragments and CHANGELOG.md; go test runs the same check.
//	go run ./scripts/changelog -release 0.3.0 [-date 2026-12-31]
//	    writes the fragments into CHANGELOG.md under "## 0.3.0 - <date>",
//	    newest first, and removes them. Run it on dev before dev goes to main.
//	go run ./scripts/changelog -notes v0.3.0
//	    prints the lines of that version from CHANGELOG.md; the release
//	    workflow puts them on the GitHub release and fails without them.
//
// A fragment's age is the commit time of the commit that added it, so the
// newest change comes first as before; a fragment not yet committed counts
// as the newest. Lines within one fragment keep their order.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	fragmentDir = "changelog.d"
	changelog   = "CHANGELOG.md"
)

func main() {
	check := flag.Bool("check", false, "check the fragments and CHANGELOG.md")
	release := flag.String("release", "", "write the fragments into CHANGELOG.md as this version")
	date := flag.String("date", time.Now().Format("2006-01-02"), "release date for -release")
	notes := flag.String("notes", "", "print the changelog lines of this version")
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := run(*root, *check, *release, *date, *notes); err != nil {
		fmt.Fprintln(os.Stderr, "changelog:", err)
		os.Exit(1)
	}
}

func run(root string, check bool, release, date, notes string) error {
	// Every file this command reads, writes or removes is under the
	// repository root: os.Root keeps it there.
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	switch {
	case notes != "":
		text, err := r.ReadFile(changelog)
		if err != nil {
			return err
		}
		body, err := Notes(string(text), notes)
		if err != nil {
			return err
		}
		fmt.Print(body)
		return nil
	case check:
		return Check(root)
	}
	frags, err := load(r, root)
	if err != nil {
		return err
	}
	if release == "" {
		for _, f := range frags {
			for _, l := range f.Lines {
				fmt.Println(l)
			}
		}
		return nil
	}
	if len(frags) == 0 {
		return errors.New("no fragments in " + fragmentDir + ": nothing to release")
	}
	text, err := r.ReadFile(changelog)
	if err != nil {
		return err
	}
	out, err := Release(string(text), frags, release, date)
	if err != nil {
		return err
	}
	if err := r.WriteFile(changelog, []byte(out), 0o644); err != nil { // #nosec G306 -- a tracked file of the repository, readable like the others
		return err
	}
	for _, f := range frags {
		if err := r.Remove(path.Join(fragmentDir, f.Name)); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "changelog: %d lines from %d fragments written under %s\n", countLines(frags), len(frags), release)
	return nil
}

// Fragment is one file of changelog.d.
type Fragment struct {
	Name  string
	Lines []string // each starts with "- "
	Time  int64    // commit time of the commit that added it, unix seconds
}

// Parse reads the lines of one fragment. A line is "- " and text; a
// longer paragraph may be wrapped over indented continuation lines, which
// are joined to it, as the changelog has one line per change.
func Parse(name, text string) ([]string, error) {
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimRight(sc.Text(), " \t\r")
		switch {
		case l == "":
			continue
		case strings.HasPrefix(l, "- ") && strings.TrimSpace(l[2:]) != "":
			lines = append(lines, l)
		case (strings.HasPrefix(l, "  ") || strings.HasPrefix(l, "\t")) && len(lines) > 0:
			lines[len(lines)-1] += " " + strings.TrimSpace(l)
		default:
			return nil, fmt.Errorf("%s:%d: a line must start with \"- \" (a heading or other text is not allowed in a fragment)", name, n)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("%s: no line starting with \"- \"", name)
	}
	return lines, nil
}

// Load reads every fragment of root/changelog.d, newest first.
func Load(root string) ([]Fragment, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return load(r, root)
}

func load(r *os.Root, root string) ([]Fragment, error) {
	entries, err := fs.ReadDir(r.FS(), fragmentDir)
	if err != nil {
		return nil, err
	}
	var frags []Fragment
	for _, e := range entries {
		if e.IsDir() || !isFragment(e.Name()) {
			continue
		}
		name := path.Join(fragmentDir, e.Name())
		text, err := r.ReadFile(name)
		if err != nil {
			return nil, err
		}
		lines, err := Parse(name, string(text))
		if err != nil {
			return nil, err
		}
		frags = append(frags, Fragment{Name: e.Name(), Lines: lines, Time: addedAt(root, name)})
	}
	Sort(frags)
	return frags, nil
}

func isFragment(name string) bool {
	return strings.HasSuffix(name, ".md") && !strings.EqualFold(name, "README.md")
}

// Sort orders fragments newest first; equal times go by name.
func Sort(frags []Fragment) {
	sort.SliceStable(frags, func(i, j int) bool {
		if frags[i].Time != frags[j].Time {
			return frags[i].Time > frags[j].Time
		}
		return frags[i].Name < frags[j].Name
	})
}

// addedAt is the commit time of the newest commit that added path, or the
// current time when no commit has added it yet (or git is not there).
func addedAt(root, name string) int64 {
	cmd := exec.Command("git", "log", "-1", "--diff-filter=A", "--format=%ct", "--", name) // #nosec G204 -- fixed git command; name is a file of changelog.d, after "--"
	cmd.Dir = root
	out, err := cmd.Output()
	if err == nil {
		if t, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil {
			return t
		}
	}
	return time.Now().Unix()
}

var (
	versionRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)
	dateRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// Release puts the fragments' lines under a new version heading above the
// newest release in the changelog text.
func Release(text string, frags []Fragment, version, date string) (string, error) {
	version = strings.TrimPrefix(version, "v")
	if !versionRe.MatchString(version) {
		return "", fmt.Errorf("version %q is not X.Y.Z", version)
	}
	if !dateRe.MatchString(date) {
		return "", fmt.Errorf("date %q is not YYYY-MM-DD", date)
	}
	if _, err := Notes(text, version); err == nil {
		return "", fmt.Errorf("%s already has a section for %s", changelog, version)
	}
	if hasUnreleased(text) {
		return "", fmt.Errorf("%s has a \"## Unreleased\" section; move its lines into %s first", changelog, fragmentDir)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## %s - %s\n\n", version, date)
	for _, f := range frags {
		for _, l := range f.Lines {
			b.WriteString(l + "\n")
		}
	}
	b.WriteString("\n")
	i := strings.Index(text, "\n## ")
	if i < 0 {
		return strings.TrimRight(text, "\n") + "\n\n" + b.String(), nil
	}
	return text[:i+1] + b.String() + text[i+1:], nil
}

// Notes returns the lines under the heading of version (with or without
// a leading v, as older headings have it).
func Notes(text, version string) (string, error) {
	version = strings.TrimPrefix(version, "v")
	var body bytes.Buffer
	in := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "## ") {
			if in {
				break
			}
			head := strings.TrimPrefix(strings.Fields(l[3:] + " x")[0], "v")
			in = head == version
			continue
		}
		if in {
			body.WriteString(l + "\n")
		}
	}
	if !in && body.Len() == 0 {
		return "", fmt.Errorf("%s has no section for %s; run go run ./scripts/changelog -release %s on dev first", changelog, version, version)
	}
	out := strings.TrimSpace(body.String())
	if out == "" {
		return "", fmt.Errorf("the section for %s in %s is empty", version, changelog)
	}
	return out + "\n", nil
}

func hasUnreleased(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.EqualFold(strings.TrimSpace(l), "## Unreleased") {
			return true
		}
	}
	return false
}

// Check reports a fragment that cannot be read and a line added to
// CHANGELOG.md under "## Unreleased" instead of in a fragment.
func Check(root string) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	if _, err := load(r, root); err != nil {
		return err
	}
	text, err := r.ReadFile(changelog)
	if err != nil {
		return err
	}
	if hasUnreleased(string(text)) {
		return fmt.Errorf("%s has a \"## Unreleased\" section: write the line in a new file in %s instead (see %s/README.md)", changelog, fragmentDir, fragmentDir)
	}
	return nil
}

func countLines(frags []Fragment) int {
	n := 0
	for _, f := range frags {
		n += len(f.Lines)
	}
	return n
}
