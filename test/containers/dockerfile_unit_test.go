package containers

import (
	"slices"
	"strings"
	"testing"
	"unicode"
)

// The tests of task 055: the whole Dockerfile in a fixed form, what Docker and the test could
// read differently, the test files of the build context and the output of the stage test.

// baseDockerfile is wantDockerfile as a file: the instructions of the Dockerfile, without
// comments.
var baseDockerfile = strings.TrimPrefix(wantDockerfile, "\n")

const binaryCopy = "COPY --from=build --chown=0:0 --chmod=0555 /tmp/out/udns-server /usr/local/bin/udns-server\n"

// fastStage builds the binary without the tests (the variations e3 to e15 of the review of task
// 049).
const fastStage = "FROM source AS fast\nARG TARGETOS\nARG TARGETARCH\nRUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build " +
	"-trimpath -o /tmp/out/udns-server ./cmd/udns-server\n\n"

func TestWantDockerfile(t *testing.T) {
	got, p := scanDockerfile(wantDockerfile)
	if len(p) != 0 {
		t.Errorf("wantDockerfile: %v", p)
	}
	if len(got) < 40 || got[0].keyword() != "ARG" || got[len(got)-1].text() != `CMD ["serve"]` {
		t.Errorf("wantDockerfile has %d instructions, from %q to %q", len(got), got[0].text(), got[len(got)-1].text())
	}
	if p := dockerfileProblems(baseDockerfile); len(p) != 0 {
		t.Errorf("wantDockerfile as the Dockerfile: %v", p)
	}
}

// TestScanDockerfile: each construct that Docker and the test could read differently is refused,
// wherever it is, even with wantDockerfile changed to match (the variations of the review of task
// 049).
func TestScanDockerfile(t *testing.T) {
	for _, c := range []struct{ name, from, to, want string }{
		{"f3 USER, continuation, blank line, RUN", "FROM source AS test\nUSER 10001:10001\n",
			"FROM source AS test\nUSER 10001:10001 \\\n\nUSER 10001:10001\n", "line 32 continues on line 33, which is blank"},
		{"blank line at the end of the file", `CMD ["serve"]` + "\n", `CMD ["serve"] \` + "\n", "which is blank"},
		{"f4 comment inside a continuation", "    go vet ./... && go test -count=1 -timeout=30m ./...\n",
			"    go vet ./... && go test -count=1 -timeout=30m ./... \\\n# \\\n    || true\n", "which is a comment"},
		{"indented comment inside a continuation", "    go vet ./... && go test -count=1 -timeout=30m ./...\n",
			"    go vet ./... && go test -count=1 -timeout=30m ./... \\\n    # x\n    || true\n", "which is a comment"},
		{"b2 ENV GO\\ + FLAGS", "FROM deps AS source\n", "FROM deps AS source\nENV GO\\\nFLAGS=-run=^$\n",
			"ends with \\ without a space before it"},
		{"backslash, spaces, next word", "FROM deps AS source\n", "FROM deps AS source\nENV GO\\  \nFLAGS=-run=^$\n",
			"without a space before it"},
		{"c1 SHELL in the stage source", "FROM deps AS source\n", "FROM deps AS source\nSHELL [\"/bin/true\"]\n",
			"SHELL is not allowed"},
		{"shell in lower case", "FROM test AS build\n", "FROM test AS build\nshell [\"/bin/sh\", \"-c\"]\n",
			"SHELL is not allowed"},
		{"d4 ONBUILD", "FROM deps AS source\n", "FROM deps AS source\nONBUILD RUN find /src -name '*_test.go' -delete\n",
			"ONBUILD is not allowed"},
		{"f2 heredoc", "RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \\\n    go vet ./... && go test -count=1 -timeout=30m ./...\n",
			"RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 <<EOF\ngo vet ./... && go test -count=1 -timeout=30m ./... || true\nEOF\n",
			"a heredoc (<<) is not allowed"},
		{"g1 # escape=`", "ARG GO_IMAGE", "# escape=`\nARG GO_IMAGE", "looks like a parser directive"},
		{"g2 # syntax=", "ARG GO_IMAGE", "# syntax=docker/dockerfile:1\nARG GO_IMAGE", "looks like a parser directive"},
		{"# check=", "ARG GO_IMAGE", "# check=skip=all\nARG GO_IMAGE", "looks like a parser directive"},
		{"directive indented, in other case", "ARG GO_IMAGE", "  #  Escape = `\nARG GO_IMAGE", "line 1, \"  #  Escape = `\", looks"},
		{"directive after a line #!", "ARG GO_IMAGE", "#!/usr/bin/env x\n# syntax=docker/dockerfile:1\nARG GO_IMAGE",
			"line 2, \"# syntax=docker/dockerfile:1\", looks"},
		{"directive after another", "ARG GO_IMAGE", "# a=1\n# escape=`\nARG GO_IMAGE", "line 2, \"# escape=`\", looks"},
		{"comment with the shape of a directive at the top", "ARG GO_IMAGE", "# VERSION=dev is the default\nARG GO_IMAGE",
			"start it with another word (# The default is VERSION=dev) or put it below a line of plain text"},
		{"e13 destination in quotes", binaryCopy, binaryCopy + fastStage +
			"COPY --from=fast --chown=0:0 --chmod=0555 /tmp/out/udns-server \"/usr/local/bin/udns-server\"\n",
			"quotes or backslashes in the paths of COPY/ADD"},
		{"e14 destination with \\r", binaryCopy, binaryCopy +
			"COPY --from=source --chown=0:0 /src/go.mod /usr/local/bin/udns-serve\\r\n", "quotes or backslashes"},
		{"e10 JSON form", binaryCopy, binaryCopy +
			`COPY --from=source ["/src/go.mod", "/usr/local/bin/udns-server"]` + "\n", "quotes or backslashes"},
		{"ADD with a quote", binaryCopy, binaryCopy + "ADD 'x' /x\n", "ADD 'x' /x has quotes"},
		{"COPY source with a backslash, on a continuation", "COPY go.mod go.sum ./\n", "COPY go.mod \\\n    go\\.sum ./\n",
			"quotes or backslashes"},
		{"carriage return", `CMD ["serve"]` + "\n", `CMD ["serve"]` + "\r\n", `has the control character "\r"`},
		{"carriage return in a comment", "FROM deps AS source\n", "FROM deps AS source\n# x\r\n", "control character"},
		{"other control character", "FROM deps AS source\n", "FROM deps AS source\nENV A=\x0b1\n", "control character"},
		{"f7 tab", "    go vet ./... && go test -count=1 -timeout=30m ./...\n", "    go vet ./... && go test -count=1 -timeout=30m ./...\t#x\n",
			"has a tab"},
		{"non-breaking space in an instruction", "FROM source AS test\nUSER 10001:10001\n",
			"FROM source AS test\nUSER 10001:10001\n", "outside ASCII"},
		{"non-breaking space before a #", "FROM deps AS source\n", "FROM deps AS source\n # RUN true\n", "outside ASCII"},
		{"invalid UTF-8", "FROM deps AS source\n", "FROM deps AS source\nENV A=\xff\n", "outside ASCII"},
	} {
		df := strings.Replace(baseDockerfile, c.from, c.to, 1)
		if df == baseDockerfile {
			t.Fatalf("%s: %q not found", c.name, c.from)
		}
		_, p := scanDockerfile(df)
		got := strings.Join(p, "\n")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: problems %q, want one with %q", c.name, got, c.want)
		}
		if !strings.Contains(got, "write it another way") {
			t.Errorf("%s: the message does not say what to do: %q", c.name, got)
		}
		// The same change in wantDockerfile does not make it pass.
		if all := strings.Join(dockerfileProblems(df), "\n"); !strings.Contains(all, c.want) {
			t.Errorf("%s: dockerfileProblems %q, want one with %q", c.name, all, c.want)
		}
	}
	// Comments, blank lines, spaces after a continuation and characters outside ASCII in a comment
	// are read the same way by Docker and by the test.
	for _, c := range []struct{ name, from, to string }{
		{"comment and blank lines between instructions", "FROM deps AS source\n", "\n# Sources, contêiner\n\nFROM deps AS source\n\n"},
		{"indented comment", "FROM deps AS source\n", "   # Sources: VERSION=1 is not at the start\nFROM deps AS source\n"},
		{"spaces after the backslash", "ENV CGO_ENABLED=0 \\\n", "ENV CGO_ENABLED=0 \\   \n"},
		// Docker reads directives only at the top: below any other line, a comment of that shape is plain
		// (task 057; each case was built with BuildKit 0.35.1, which did not read the directive).
		{"# VERSION=dev below the top", "FROM deps AS source\n", "# VERSION=dev is the default\nFROM deps AS source\n"},
		{"directive after an instruction", "FROM deps AS source\n", "# escape=`\nFROM deps AS source\n"},
		{"directive after a comment", "ARG GO_IMAGE", "# Image\n# escape=`\nARG GO_IMAGE"},
		{"directive after a blank line", "ARG GO_IMAGE", "\n# escape=`\nARG GO_IMAGE"},
		{"directive after #! and a blank line", "ARG GO_IMAGE", "#!/x\n\n# syntax=x\nARG GO_IMAGE"},
		{"directive after two lines #!", "ARG GO_IMAGE", "#!/x\n#!/y\n# syntax=x\nARG GO_IMAGE"},
	} {
		df := strings.Replace(baseDockerfile, c.from, c.to, 1)
		if df == baseDockerfile {
			t.Fatalf("%s: %q not found", c.name, c.from)
		}
		if _, p := scanDockerfile(df); len(p) != 0 {
			t.Errorf("%s: %v", c.name, p)
		}
	}
}

// TestDirectiveSpaces: after the #, Docker skips every space of Unicode, not only the ones of ASCII
// (task 059), so a directive written with one is refused, and so is the plain one on the next line,
// which Docker still reads. A comment at the top that Docker does not read as a directive passes.
func TestDirectiveSpaces(t *testing.T) {
	spaces := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r == '\n' || !unicode.IsSpace(r) {
			continue
		}
		spaces++
		for _, d := range []string{"escape=`", "syntax=docker/dockerfile:1", "check=skip=all"} {
			for _, space := range []string{string(r), " " + string(r) + " "} {
				df := "#" + space + d + "\n# escape=`\n" + baseDockerfile
				_, p := scanDockerfile(df)
				got := strings.Join(p, "\n")
				for _, want := range []string{"line 1, ", "line 2, \"# escape=`\", looks like a parser directive"} {
					if !strings.Contains(got, want) {
						t.Errorf("%U before %s: problems %q, want one with %q", r, d, got, want)
					}
				}
			}
		}
	}
	if spaces < 20 {
		t.Errorf("tested %d spaces, want the ones of Unicode", spaces)
	}
	for _, c := range []string{
		"# Versão=1",
		"# contêiner = imagem",
		"# é=1",
		"# 既定=dev",
		"#\u00a0Imagem do contêiner",
		"#\u00a0The default is VERSION=dev",
		"#\u3000— escape=`",
		// Docker does not skip these, so it reads no directive (built with BuildKit 0.35.1).
		"#\u200bescape=`",
		"#\ufeffescape=`",
		"# escape\u00a0=`",
		"# escape\u2003=`",
	} {
		// It also ends the top of the file: the directive below it is a plain comment.
		if _, p := scanDockerfile(c + "\n# escape=`\n" + baseDockerfile); len(p) != 0 {
			t.Errorf("%q: %v", c, p)
		}
	}
}

// TestDockerfileForm: any instruction added, removed or changed fails, with its line and what to
// do; the variations of the review of task 049 that scanDockerfile lets through fail here.
func TestDockerfileForm(t *testing.T) {
	if p := dockerfileFormProblems(baseDockerfile); len(p) != 0 {
		t.Fatalf("wantDockerfile: %v", p)
	}
	same := strings.Replace(baseDockerfile, "FROM deps AS source\n", "\n# Sources\n  # more\n\nFROM deps AS source\n\n", 1)
	if p := dockerfileFormProblems(same); len(p) != 0 {
		t.Errorf("other comments and blank lines: %v", p)
	}
	const source = "COPY --from=web /src/web/dist/ web/dist/\n"
	for _, c := range []struct{ name, from, to, want string }{
		{"d1 test files deleted in the stage source", source, source + "RUN find /src -name '*_test.go' -delete\n",
			`line 30: found "RUN find /src -name '*_test.go' -delete", which wantDockerfile does not have`},
		{"b3 GOFLAGS through two ARG", source, source + "ARG A=GOFL\nARG B=AGS\nENV ${A}${B}=-run=^$\n", `"ENV ${A}${B}=-run=^$"`},
		{"b4 go env file written by RUN", source, source +
			"RUN mkdir -p /tmp/.config/go && printf 'GOFL%s=-run=^$\\n' AGS > /tmp/.config/go/env\n", "/tmp/.config/go/env"},
		{"b5 GOTOOLCHAIN", source, source + "ENV GOTOOLCHAIN=go1.27.5+auto\n", "GOTOOLCHAIN=go1.27.5+auto"},
		{"b6 cgo", "ENV CGO_ENABLED=0 \\\n", "ENV CGO_ENABLED=1 \\\n", `want "ENV CGO_ENABLED=0 \\\n    GOTOOLCHAIN=local"`},
		{"b7 GOOS", source, source + "ENV GOOS=windows\n", "ENV GOOS=windows"},
		{"d2 go replaced by a script", source, source + "RUN mv /usr/local/go/bin/go /usr/local/go/bin/go.real\n", "go.real"},
		{"d3 RUN of the stage build edits the code", "    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \\\n",
			"    sed -i 's/unknown/untested/' cmd/udns-server/*.go; GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \\\n",
			"line 41: found"},
		{"e3 binary copied from an untested stage", binaryCopy, "COPY --from=fast --chown=0:0 --chmod=0555 /tmp/out/udns-server " +
			"/usr/local/bin/udns-server\n", `found "COPY --from=fast`},
		{"e4 ENTRYPOINT", `ENTRYPOINT ["/usr/local/bin/udns-server"]`, `ENTRYPOINT ["/usr/local/bin/udns"]`, "ENTRYPOINT"},
		{"f1 lower case", "FROM source AS test\n", "from source as test\n", `found "from source as test", want "FROM source AS test"`},
		{"f6 TEST in upper case", "FROM source AS test\n", "FROM source AS TEST\n", "FROM source AS TEST"},
		{"h1 mount of another stage", "RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \\\n    go vet",
			"RUN --mount=type=bind,from=web,source=/src/web,target=/mnt --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \\\n    go vet",
			"type=bind"},
		{"h2 FROM through an ARG", "FROM test AS build\n", "ARG B=source\nFROM ${B} AS build\n", "FROM ${B} AS build"},
		{"h3 platform of the stage test", "FROM source AS test\n", "FROM --platform=linux/amd64 source AS test\n", "--platform=linux/amd64"},
		{"h5 runtime from a previous stage", "FROM scratch AS runtime\n", "FROM scratch AS runtime0\n\nFROM runtime0 AS runtime\n",
			"runtime0"},
		{"k1 interval", "HEALTHCHECK --interval=10s", "HEALTHCHECK --interval=8760h", "--interval=8760h"},
		{"spaces inside quotes", `org.opencontainers.image.title="udns-server"`, `org.opencontainers.image.title="udns-server  "`,
			`udns-server  `},
		// Spaces are compared as written, even where Docker ignores them.
		{"spaces after the backslash", "ENV CGO_ENABLED=0 \\\n", "ENV CGO_ENABLED=0 \\  \n", "line 4: found"},
		{"other indentation", "    go vet ./... && go test -count=1 -timeout=30m ./...\n", "  go vet ./... && go test -count=1 -timeout=30m ./...\n", "line 33: found"},
		{"instruction removed", "USER 10001:10001\nRUN --mount", "RUN --mount", `missing "USER 10001:10001" (wantDockerfile has it before line 32)`},
		{"last instruction removed", "\nCMD [\"serve\"]\n", "\n", `missing "CMD [\"serve\"]" (wantDockerfile has it at the end)`},
		{"digest changed", "@sha256:0927a69e", "@sha256:1927a69e", "line 1: found"},
	} {
		df := strings.Replace(baseDockerfile, c.from, c.to, 1)
		if df == baseDockerfile {
			t.Fatalf("%s: %q not found", c.name, c.from)
		}
		if _, p := scanDockerfile(df); len(p) != 0 {
			t.Errorf("%s: scanDockerfile refuses it (%v); this case is for the fixed form", c.name, p)
		}
		p := strings.Join(dockerfileFormProblems(df), "\n")
		if !strings.Contains(p, c.want) {
			t.Errorf("%s: problems %q, want one with %q", c.name, p, c.want)
		}
		if !strings.Contains(p, "update wantDockerfile in the same commit") || !strings.Contains(p, wantFile) {
			t.Errorf("%s: the message does not say what to do: %q", c.name, p)
		}
	}
}

func TestInstrDiff(t *testing.T) {
	parse := func(s string) []dockerInstr {
		out, p := scanDockerfile(s)
		if len(p) != 0 {
			t.Fatalf("%q: %v", s, p)
		}
		return out
	}
	want := parse("FROM a AS x\nRUN one\nRUN two\nRUN three\n")
	for _, c := range []struct {
		got  string
		diff []string
	}{
		{"FROM a AS x\nRUN one\nRUN two\nRUN three\n", nil},
		{"\n\nFROM a AS x\n# c\nRUN one\n\nRUN two\nRUN three\n", nil},
		{"FROM a AS x\nRUN one\nRUN new\nRUN two\nRUN three\n", []string{`line 3: found "RUN new", which wantDockerfile does not have`}},
		{"FROM a AS x\nRUN one\nRUN three\n", []string{`missing "RUN two" (wantDockerfile has it before line 3)`}},
		{"FROM a AS x\nRUN one\nRUN 2\nRUN three\n", []string{`line 3: found "RUN 2", want "RUN two"`}},
		{"FROM a AS x\nRUN one\nRUN two\n", []string{`missing "RUN three" (wantDockerfile has it at the end)`}},
		{"FROM a AS x\nRUN one\nRUN two\nRUN three\nRUN four\n", []string{`line 5: found "RUN four", which wantDockerfile does not have`}},
		{"FROM a AS x\nRUN one \\\n    two\nRUN two\nRUN three\n", []string{`line 2: found "RUN one \\\n    two", want "RUN one"`}},
	} {
		got := instrDiff("wantDockerfile", want, parse(c.got))
		if strings.Join(got, "\n") != strings.Join(c.diff, "\n") {
			t.Errorf("%q: diff %q, want %q", c.got, got, c.diff)
		}
	}
}

func TestTestFileProblems(t *testing.T) {
	files := testFiles([]string{"cmd/udns-server/main.go", "cmd/udns-server/main_test.go", "internal/log/a_test.go",
		"web/web_test.go", "test/containers/checks_test.go", "scripts/x_test.go", "internal/log/testdata/x_test.go.txt"})
	if strings.Join(files, " ") != "cmd/udns-server/main_test.go internal/log/a_test.go web/web_test.go" {
		t.Fatalf("testFiles = %q", files)
	}
	all := map[string]bool{"cmd/udns-server/main_test.go": true, "internal/log/a_test.go": true, "web/web_test.go": true}
	if p := testFileProblems("the build context", files, all); len(p) != 0 {
		t.Errorf("every file: %v", p)
	}
	// .dockerignore with **/*_test.go (the review of task 049).
	p := strings.Join(testFileProblems("the build context", files, map[string]bool{"cmd/udns-server/main.go": true}), "\n")
	for _, want := range []string{"the build context lacks 3 of the 3 Go test files", "cmd/udns-server/main_test.go",
		"no line such as **/*_test.go"} {
		if !strings.Contains(p, want) {
			t.Errorf("problems %q, want %q", p, want)
		}
	}
	if p := testFileProblems("the source stage", nil, nil); len(p) != 0 {
		t.Errorf("no test file: %v", p)
	}
}

// goodTestOutput is the part of the output of `docker buildx build --progress plain` of the stage
// test with the results of go test.
const goodTestOutput = "#14 [test 1/1] RUN --mount=type=cache,target=/tmp/gocache go vet ./... && go test -count=1 -timeout=30m ./...\n" +
	"#14 41.20 ok  \texample.com/m/cmd/udns-server\t3.104s\n" +
	"#14 45.01 ok  \texample.com/m/internal/config\t1.020s\n" +
	"#14 45.02 ?   \texample.com/m/internal/none\t[no test files]\n" +
	"#14 DONE 46.1s\n"

func TestTestOutputProblems(t *testing.T) {
	pkgs := []string{"example.com/m/cmd/udns-server", "example.com/m/internal/config"}
	ok, p := testOutputProblems(goodTestOutput, pkgs)
	if len(p) != 0 || strings.Join(ok, " ") != strings.Join(pkgs, " ") {
		t.Fatalf("good output: ok %q, problems %v", ok, p)
	}
	for _, c := range []struct{ name, from, to, want string }{
		{"from the cache", "#14 41.20 ok  \texample.com/m/cmd/udns-server\t3.104s\n", "#14 CACHED\n",
			"printed no result for example.com/m/cmd/udns-server"},
		{"no test files", "ok  \texample.com/m/internal/config\t1.020s", "?   \texample.com/m/internal/config\t[no test files]",
			"[no test files]\" for example.com/m/internal/config, which has tests"},
		{"no tests to run", "example.com/m/internal/config\t1.020s", "example.com/m/internal/config\t0.010s [no tests to run]",
			"none ran"},
		{"fail", "ok  \texample.com/m/internal/config", "FAIL\texample.com/m/internal/config", `"FAIL example.com/m/internal/config`},
		{"a line of a test, not of the build", "#14 45.01 ok  \texample.com/m/internal/config\t1.020s\n",
			"ok  \texample.com/m/internal/config\t1.020s\n", "printed no result for example.com/m/internal/config"},
	} {
		out := strings.Replace(goodTestOutput, c.from, c.to, 1)
		if out == goodTestOutput {
			t.Fatalf("%s: %q not found", c.name, c.from)
		}
		if _, p := testOutputProblems(out, pkgs); !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: problems %q, want one with %q", c.name, p, c.want)
		}
	}
	if _, p := testOutputProblems(goodTestOutput, nil); len(p) != 1 {
		t.Errorf("no package: %v", p)
	}
}

func TestSpeedSetProblems(t *testing.T) {
	// The order of the lines does not matter (the review of task 049, l1).
	block := prefixed("**/", speedBaitFolders)
	reversed := slices.Clone(block)
	slices.Reverse(reversed)
	for _, block := range [][]string{block, reversed} {
		if p := speedSetProblems(block); len(p) != 0 {
			t.Errorf("%q: %v", block, p)
		}
	}
	p := strings.Join(speedSetProblems(append(slices.Clone(block[1:]), "web/coverage")), "\n")
	for _, want := range []string{"lacks " + block[0] + ", which speedBaitFolders plants: add it back",
		"has web/coverage, which speedBaitFolders does not plant: add its name to speedBaitFolders"} {
		if !strings.Contains(p, want) {
			t.Errorf("problems %q, want %q", p, want)
		}
	}
	// The block of .dockerignore in another order passes speedBlockProblems as well.
	di := strings.Replace(sampleDockerignore, "**/node_modules\n**/.cache\n**/.git\n\n", "**/.git\n**/node_modules\n**/.cache\n\n", 1)
	if di == sampleDockerignore {
		t.Fatal("the speed block of sampleDockerignore not found")
	}
	if block, p := speedBlockProblems(di); len(p) != 0 || strings.Join(block, " ") != "**/.git **/node_modules **/.cache" {
		t.Errorf("the speed block in another order: block %q, problems %v", block, p)
	}
}
