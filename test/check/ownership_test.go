package check_test

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// ownershipRules represents the repository file ownership model defined by
// specs/002-organizacao-do-trabalho.md and related decisions (D-0031, D-0040, specs/003).
type ownershipRules struct {
	rolePrefixes map[string][]string // role -> directory prefixes (with trailing "/")
	roleFiles    map[string][]string // role -> exact file paths
	commonFiles  map[string]bool     // exact file paths in specs/002 common files or spec-governed root files
	sharedDirs   []string            // directories governed across roles by specs/002 (specs/, tasks/, docs/)
}

var backtickRe = regexp.MustCompile("`([^`]+)`")

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate repository root (go.mod) from %s", dir)
		}
		dir = parent
	}
}

// parseOwnershipSpec extracts role-owned paths and common files directly from
// specs/002-organizacao-do-trabalho.md so the specification remains the single source of truth.
func parseOwnershipSpec(specText string) (ownershipRules, error) {
	rules := ownershipRules{
		rolePrefixes: map[string][]string{},
		roleFiles:    map[string][]string{},
		commonFiles: map[string]bool{
			// Governed by specs/003, D-0031, D-0040 and docs/development.md alongside specs/002 common files.
			"docker-compose.yml":        true,
			".dockerignore":             true,
			"LICENSE":                   true,
			"CLAUDE.md":                 true,
			".claude/agents/api.md":     true,
			".claude/agents/dados.md":   true,
			".claude/agents/dns.md":     true,
			".claude/agents/revisor.md": true,
			".claude/agents/web.md":     true,
			".gitleaksignore":           true,
		},
		sharedDirs: []string{"specs/", "tasks/", "docs/"},
	}

	knownRoles := map[string]bool{
		"dns": true, "dados": true, "api": true, "web": true, "revisor": true,
	}

	lines := strings.Split(specText, "\n")
	inTable := false
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "| Papel |") {
			inTable = true
			continue
		}
		if inTable {
			switch {
			case !strings.HasPrefix(line, "|"):
				inTable = false
			case strings.HasPrefix(line, "|---"):
				continue
			default:
				cols := strings.Split(strings.Trim(line, "|"), "|")
				if len(cols) >= 3 {
					roleMatches := backtickRe.FindAllStringSubmatch(cols[0], -1)
					if len(roleMatches) == 1 && knownRoles[roleMatches[0][1]] {
						role := roleMatches[0][1]
						for _, m := range backtickRe.FindAllStringSubmatch(cols[2], -1) {
							entry := strings.TrimSpace(m[1])
							if entry == "" {
								continue
							}
							if isFileEntry(entry) {
								rules.roleFiles[role] = append(rules.roleFiles[role], entry)
							} else {
								if !strings.HasSuffix(entry, "/") {
									entry += "/"
								}
								rules.rolePrefixes[role] = append(rules.rolePrefixes[role], entry)
							}
						}
					}
				}
			}
		}

		// Parse the "**Arquivos comuns** (...)" bullet (may wrap onto the next line).
		if strings.Contains(line, "**Arquivos comuns**") {
			block := line
			for j := i + 1; j < len(lines); j++ {
				next := strings.TrimSpace(lines[j])
				if next == "" || strings.HasPrefix(next, "-") || strings.HasPrefix(next, "#") {
					break
				}
				block += " " + next
			}
			for _, m := range backtickRe.FindAllStringSubmatch(block, -1) {
				entry := strings.TrimSpace(m[1])
				// Skip non-file prose tokens like "arquivos".
				if entry == "arquivos" || entry == "" {
					continue
				}
				rules.commonFiles[entry] = true
			}
		}
	}

	for role := range knownRoles {
		if len(rules.rolePrefixes[role]) == 0 && len(rules.roleFiles[role]) == 0 {
			return rules, fmt.Errorf("specs/002 missing ownership table row for role %q", role)
		}
	}
	return rules, nil
}

func isFileEntry(entry string) bool {
	if strings.HasSuffix(entry, "/") {
		return false
	}
	// Exact root files listed in specs/002 table have no slash and are known filenames (Dockerfile, Makefile, openapi.yaml, .golangci.yml).
	return !strings.Contains(entry, "/")
}

// ownerOf returns the owner label ("role:<name>", "common", or "shared:<dir>") for a slash-separated
// repository-relative path, or "" if the file has no declared owner.
func (r ownershipRules) ownerOf(rel string) string {
	rel = filepath.ToSlash(rel)
	for _, role := range []string{"dns", "dados", "api", "web", "revisor"} {
		for _, f := range r.roleFiles[role] {
			if rel == f {
				return "role:" + role
			}
		}
		for _, pref := range r.rolePrefixes[role] {
			if strings.HasPrefix(rel, pref) {
				return "role:" + role
			}
		}
	}
	if r.commonFiles[rel] {
		return "common"
	}
	for _, dir := range r.sharedDirs {
		if strings.HasPrefix(rel, dir) {
			return "shared:" + strings.TrimSuffix(dir, "/")
		}
	}
	return ""
}

// findOverlaps detects overlapping directory prefixes (including nested prefixes such as
// "a/" and "a/b/"), duplicate exact files, and exact files nested under another role's
// directory prefix across distinct roles.
func (r ownershipRules) findOverlaps() []string {
	roles := make([]string, 0, len(r.rolePrefixes)+len(r.roleFiles))
	seen := map[string]bool{}
	for role := range r.rolePrefixes {
		if !seen[role] {
			seen[role] = true
			roles = append(roles, role)
		}
	}
	for role := range r.roleFiles {
		if !seen[role] {
			seen[role] = true
			roles = append(roles, role)
		}
	}
	slices.Sort(roles)

	normPrefix := func(p string) string {
		p = filepath.ToSlash(p)
		if p != "" && !strings.HasSuffix(p, "/") {
			p += "/"
		}
		return p
	}

	var overlaps []string
	for i := range len(roles) {
		for j := i + 1; j < len(roles); j++ {
			roleA, roleB := roles[i], roles[j]
			for _, pa := range r.rolePrefixes[roleA] {
				na := normPrefix(pa)
				for _, pb := range r.rolePrefixes[roleB] {
					nb := normPrefix(pb)
					if na == nb || strings.HasPrefix(na, nb) || strings.HasPrefix(nb, na) {
						overlaps = append(overlaps, fmt.Sprintf("prefix %q (%s) overlaps %q (%s)", na, roleA, nb, roleB))
					}
				}
				for _, fb := range r.roleFiles[roleB] {
					if strings.HasPrefix(filepath.ToSlash(fb), na) {
						overlaps = append(overlaps, fmt.Sprintf("prefix %q (%s) overlaps file %q (%s)", na, roleA, fb, roleB))
					}
				}
			}
			for _, fa := range r.roleFiles[roleA] {
				faSlash := filepath.ToSlash(fa)
				for _, pb := range r.rolePrefixes[roleB] {
					nb := normPrefix(pb)
					if strings.HasPrefix(faSlash, nb) {
						overlaps = append(overlaps, fmt.Sprintf("file %q (%s) overlaps prefix %q (%s)", fa, roleA, nb, roleB))
					}
				}
				for _, fb := range r.roleFiles[roleB] {
					if faSlash == filepath.ToSlash(fb) {
						overlaps = append(overlaps, fmt.Sprintf("file %q claimed by both %q and %q", fa, roleA, roleB))
					}
				}
			}
		}
	}
	return overlaps
}

// listRepoFiles returns tracked and untracked non-ignored files via git ls-files when a usable Git
// repository is present, falling back to a repository directory walk (e.g. inside a Docker container
// mounting a linked worktree).
func listRepoFiles(ctx context.Context, root string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard") //nolint:gosec // G204: fixed git ls-files command on repository root
	if out, err := cmd.Output(); err == nil && len(out) > 0 {
		parts := bytes.Split(out, []byte{0})
		files := make([]string, 0, len(parts))
		for _, p := range parts {
			if len(p) == 0 {
				continue
			}
			files = append(files, string(p))
		}
		return files, nil
	}

	ignoredDirs := map[string]bool{
		".git":         true,
		".cache":       true,
		".tools":       true,
		"bin":          true,
		"dist":         true,
		"tmp":          true,
		"data":         true,
		"volumes":      true,
		"backups":      true,
		"node_modules": true,
		"coverage":     true,
	}
	ignoredFiles := map[string]bool{
		".git":       true, // linked worktrees store a .git pointer file at the worktree root
		".DS_Store":  true,
		".env.local": true,
	}

	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		slash := filepath.ToSlash(rel)
		name := d.Name()
		if d.IsDir() {
			if ignoredDirs[name] || slash == "web/dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if ignoredFiles[name] || strings.HasSuffix(name, ".swp") || strings.HasSuffix(name, "~") {
			return nil
		}
		files = append(files, slash)
		return nil
	})
	return files, err
}

func TestFileOwnership(t *testing.T) {
	root := findRepoRoot(t)
	specPath := filepath.Join(root, "specs", "002-organizacao-do-trabalho.md")
	specRaw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}

	rules, err := parseOwnershipSpec(string(specRaw))
	if err != nil {
		t.Fatalf("parseOwnershipSpec: %v", err)
	}

	// Verify internal/geoip is owned by dados (specs/002).
	if got := rules.ownerOf("internal/geoip/reader.go"); got != "role:dados" {
		t.Fatalf("ownerOf(internal/geoip/reader.go) = %q, want role:dados", got)
	}

	// Verify no two distinct roles claim overlapping directory prefixes (including nested prefixes)
	// or conflicting exact files.
	for _, overlap := range rules.findOverlaps() {
		t.Errorf("ownership overlap in specs/002: %s", overlap)
	}

	files, err := listRepoFiles(t.Context(), root)
	if err != nil {
		t.Fatalf("listRepoFiles: %v", err)
	}
	if len(files) < 50 {
		t.Fatalf("unexpectedly few repository files enumerated: %d", len(files))
	}

	var orphans []string
	for _, f := range files {
		if rules.ownerOf(f) == "" {
			orphans = append(orphans, f)
		}
	}
	if len(orphans) > 0 {
		slices.Sort(orphans)
		t.Fatalf("repository contains %d file(s) without an owner in specs/002-organizacao-do-trabalho.md:\n  %s",
			len(orphans), strings.Join(orphans, "\n  "))
	}
}

func TestOwnershipMatcherRejectsOrphans(t *testing.T) {
	root := findRepoRoot(t)
	specRaw, err := os.ReadFile(filepath.Join(root, "specs", "002-organizacao-do-trabalho.md"))
	if err != nil {
		t.Fatalf("read specs/002: %v", err)
	}
	rules, err := parseOwnershipSpec(string(specRaw))
	if err != nil {
		t.Fatalf("parseOwnershipSpec: %v", err)
	}

	for _, orphan := range []string{
		"internal/mystery/orphan.go",
		"pkg/stray/file.go",
		"unowned-root-file.txt",
		".claude/unknown.md",
	} {
		if owner := rules.ownerOf(orphan); owner != "" {
			t.Errorf("expected %q to be unowned, got %q", orphan, owner)
		}
	}

	// Spot-check every role and common/shared bucket.
	for path, want := range map[string]string{
		"internal/dns/message.go":              "role:dns",
		"internal/dnssec/sign.go":              "role:dns",
		"internal/server/server.go":            "role:dns",
		"internal/store/store.go":              "role:dados",
		"internal/geoip/mmdb.go":               "role:dados",
		"internal/api/api.go":                  "role:api",
		"cmd/udns-server/main.go":              "role:api",
		"web/src/App.tsx":                      "role:web",
		"test/check/ownership_test.go":         "role:revisor",
		"scripts/check-mvp.sh":                 "role:revisor",
		"Makefile":                             "role:revisor",
		"go.mod":                               "common",
		"AGENTS.md":                            "common",
		"specs/002-organizacao-do-trabalho.md": "shared:specs",
		"docs/development.md":                  "shared:docs",
		"tasks/TEMPLATE.md":                    "shared:tasks",
	} {
		if got := rules.ownerOf(path); got != want {
			t.Errorf("ownerOf(%q) = %q, want %q", path, got, want)
		}
	}

	// Verify overlap detection catches nested prefixes, duplicate prefixes/files, and files inside another role's prefix.
	overlapCases := []struct {
		name        string
		rules       ownershipRules
		wantOverlap bool
	}{
		{
			name: "nested prefix parent vs child",
			rules: ownershipRules{
				rolePrefixes: map[string][]string{
					"api": {"a/"},
					"dns": {"a/b/"},
				},
			},
			wantOverlap: true,
		},
		{
			name: "nested prefix child vs parent",
			rules: ownershipRules{
				rolePrefixes: map[string][]string{
					"api": {"a/b/"},
					"dns": {"a/"},
				},
			},
			wantOverlap: true,
		},
		{
			name: "identical prefix",
			rules: ownershipRules{
				rolePrefixes: map[string][]string{
					"api": {"a/"},
					"dns": {"a/"},
				},
			},
			wantOverlap: true,
		},
		{
			name: "file inside another role prefix",
			rules: ownershipRules{
				rolePrefixes: map[string][]string{"api": {"a/"}},
				roleFiles:    map[string][]string{"dns": {"a/file.go"}},
			},
			wantOverlap: true,
		},
		{
			name: "duplicate exact file",
			rules: ownershipRules{
				roleFiles: map[string][]string{
					"api": {"Makefile"},
					"dns": {"Makefile"},
				},
			},
			wantOverlap: true,
		},
		{
			name: "sibling prefixes do not overlap",
			rules: ownershipRules{
				rolePrefixes: map[string][]string{
					"api": {"a/"},
					"dns": {"ab/"},
				},
			},
			wantOverlap: false,
		},
	}
	for _, tc := range overlapCases {
		overlaps := tc.rules.findOverlaps()
		if tc.wantOverlap && len(overlaps) == 0 {
			t.Errorf("%s: expected overlap to be detected, got none", tc.name)
		}
		if !tc.wantOverlap && len(overlaps) > 0 {
			t.Errorf("%s: unexpected overlap(s): %v", tc.name, overlaps)
		}
	}
}

func TestListRepoFilesIncludesUntrackedNonIgnored(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // G204: fixed git command on temp dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-q")
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	write(".gitignore", "ignored.txt\nignored-dir/\n")
	write("tracked.txt", "tracked\n")
	write("untracked.txt", "untracked\n")
	write("ignored.txt", "ignored\n")
	write("ignored-dir/file.txt", "ignored\n")
	runGit("add", ".gitignore", "tracked.txt")

	files, err := listRepoFiles(t.Context(), dir)
	if err != nil {
		t.Fatalf("listRepoFiles: %v", err)
	}
	if !slices.Contains(files, "tracked.txt") {
		t.Errorf("expected tracked.txt in %v", files)
	}
	if !slices.Contains(files, "untracked.txt") {
		t.Errorf("expected untracked.txt (untracked non-ignored) in %v", files)
	}
	if slices.Contains(files, "ignored.txt") || slices.Contains(files, "ignored-dir/file.txt") {
		t.Errorf("expected ignored files to be excluded, got %v", files)
	}
}
