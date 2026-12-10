package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRepository checks the fragments in changelog.d and that no line was
// added to CHANGELOG.md under "## Unreleased", so CI fails on both.
func TestRepository(t *testing.T) {
	if err := Check(filepath.Join("..", "..")); err != nil {
		t.Fatal(err)
	}
}

func TestParse(t *testing.T) {
	lines, err := Parse("a.md", "- Fix: one.\n\n- Two, wrapped\n  over a second line.\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"- Fix: one.", "- Two, wrapped over a second line."}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", lines, want)
	}
	for _, bad := range []string{"", "\n\n", "## Unreleased\n- x\n", "text\n", "-x\n", "- \n"} {
		if _, err := Parse("bad.md", bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

const sample = `# Changelog

Newest first, one line per change.

## 0.2.0 - 2026-12-07

- Old line.

## v0.1.4 - 2026-10-31

- Older line.
`

func TestReleaseAndNotes(t *testing.T) {
	frags := []Fragment{
		{Name: "a.md", Lines: []string{"- A, first written."}, Time: 100},
		{Name: "c.md", Lines: []string{"- C1, newest.", "- C2, same change."}, Time: 300},
		{Name: "b.md", Lines: []string{"- B."}, Time: 200},
	}
	Sort(frags)
	out, err := Release(sample, frags, "v0.3.0", "2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	want := `# Changelog

Newest first, one line per change.

## 0.3.0 - 2026-12-31

- C1, newest.
- C2, same change.
- B.
- A, first written.

## 0.2.0 - 2026-12-07
`
	if !strings.HasPrefix(out, want) {
		t.Fatalf("release:\n%s", out)
	}
	notes, err := Notes(out, "v0.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if notes != "- C1, newest.\n- C2, same change.\n- B.\n- A, first written.\n" {
		t.Fatalf("notes: %q", notes)
	}
	if n, err := Notes(out, "0.1.4"); err != nil || n != "- Older line.\n" {
		t.Fatalf("notes of a v-prefixed heading: %q, %v", n, err)
	}
	if _, err := Notes(out, "0.4.0"); err == nil {
		t.Fatal("notes of a missing version accepted")
	}
	if _, err := Release(out, frags, "0.3.0", "2026-12-31"); err == nil {
		t.Fatal("second release of the same version accepted")
	}
	if _, err := Release(strings.Replace(sample, "## 0.2.0", "## Unreleased\n\n- Stray.\n\n## 0.2.0", 1), frags, "0.3.0", "2026-12-31"); err == nil {
		t.Fatal("release with an Unreleased section accepted")
	}
	if _, err := Release(sample, frags, "0.3", "2026-12-31"); err == nil {
		t.Fatal("bad version accepted")
	}
}

func TestRunRelease(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, changelog), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, fragmentDir)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"README.md": "# How\n\nNot a fragment.\n", "x.md": "- Fix: x.\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := Check(root); err != nil {
		t.Fatal(err)
	}
	if err := run(root, false, "0.3.0", "2026-12-31", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "x.md")); !os.IsNotExist(err) {
		t.Fatal("fragment not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err != nil {
		t.Fatal("README removed")
	}
	text, _ := os.ReadFile(filepath.Join(root, changelog))
	if n, err := Notes(string(text), "0.3.0"); err != nil || n != "- Fix: x.\n" {
		t.Fatalf("notes after release: %q, %v", n, err)
	}
	if err := run(root, false, "0.3.1", "2026-12-31", ""); err == nil {
		t.Fatal("release without fragments accepted")
	}
}
