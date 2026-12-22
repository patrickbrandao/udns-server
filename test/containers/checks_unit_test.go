package containers

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// These tests run in `make check`, without Docker: each check of TestContainers must
// report its defect.

// testLimits are the limits of specs/003, written again: specLimits must not drift.
var testLimits = limits{cpus: "1", nanoCPUs: 1e9, memory: 268435456, pids: 256, nofileSoft: 4096, nofileHard: 8192}

func TestSpecValues(t *testing.T) {
	if specLimits != testLimits {
		t.Errorf("specLimits = %+v, want the values of specs/003 %+v", specLimits, testLimits)
	}
	if strings.Join(specHealthcheck, " ") != "CMD /usr/local/bin/udns-server healthcheck" {
		t.Errorf("specHealthcheck = %q", specHealthcheck)
	}
	// Written again, so that a change to one of them shows in two places of the review.
	if want := (healthTiming{10 * time.Second, 5 * time.Second, 10 * time.Second, time.Second, 3}); specHealthTiming != want {
		t.Errorf("specHealthTiming = %s, want %s", specHealthTiming, want)
	}
	if got := strings.Join(testStage, "\n"); got != "FROM source AS test\nUSER 10001:10001\n"+
		"RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 go vet ./... && go test -count=1 -timeout=30m ./..." {
		t.Errorf("testStage = %q", testStage)
	}
}

// TestStageTimeout: a test of the image has the time that make check gives it. The Dockerfile cannot
// read it from the script, which is not in the build context.
func TestStageTimeout(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "check-tests.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^test_timeout=(\S+)$`).FindStringSubmatch(string(script))
	if m == nil {
		t.Fatal("scripts/check-tests.sh has no line test_timeout=")
	}
	if run := testStage[len(testStage)-1]; !strings.Contains(run, " -timeout="+m[1]+" ") {
		t.Errorf("the stage test is %q, without the -timeout=%s of scripts/check-tests.sh", run, m[1])
	}
}

// TestRepositoryFiles runs the static checks of the Dockerfile and of .dockerignore on the
// repository, so that make check already fails when one of them drifts from what the test pins (the
// whole Dockerfile, the stage test, the health check, the patterns of .dockerignore, its speed
// block) and when another file with exclusions would take the place of .dockerignore. Then it runs
// them again on copies of those two files, each with a defect that only one of the checks names:
// a check that repositoryProblems no longer runs fails its case. Without a case on the files of the
// repository themselves, the test fails (task 059).
func TestRepositoryFiles(t *testing.T) {
	repo := filepath.Join("..", "..")
	df, err := os.ReadFile(filepath.Join(repo, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	di, err := os.ReadFile(filepath.Join(repo, ".dockerignore"))
	if err != nil {
		t.Fatal(err)
	}
	dockerfile, dockerignore := string(df), string(di)
	speedLine := "\n**/" + speedBaitFolders[0] // in the speed block first, then in the other blocks
	inPlace := false                           // a case checked the files of the repository, not copies
	for _, c := range []struct {
		name, file string // the file changed, or added when from is empty
		from, to   string
		want       string // text that only the check under test writes; empty for no problem
	}{
		{name: "the repository"},
		{"a copy", "README.md", "", "x\n", ""},

		// dockerfileProblems: scanDockerfile, dockerfileFormProblems, dockerfilePins,
		// testStageProblems and dockerfileHealthProblems.
		{"directive", "Dockerfile", "# Image", "# escape=`\n# Image", "looks like a parser directive"},
		{"instruction added", "Dockerfile", "WORKDIR /src/web\n", "WORKDIR /src/web\nENV A=1\n",
			`found "ENV A=1", which wantDockerfile does not have`},
		{"base image by tag", "Dockerfile", "FROM scratch AS runtime", "FROM busybox:1 AS runtime", "busybox:1 is not pinned"},
		{"stage test", "Dockerfile", "go test -count=1 -timeout=30m ./...", "go test -count=1 -timeout=30m ./cmd/...", "the stage test is"},
		{"health check", "Dockerfile", "--retries=3", "--retries=9", "Dockerfile health check timing"},

		// dockerignoreProblems: dockerignoreFormProblems, speedBlockProblems and speedSetProblems.
		{"test files left out", ".dockerignore", "", dockerignore + "\n**/*_test.go\n",
			`found "**/*_test.go", which wantDockerignore does not have`},
		{"speed block without a folder line", ".dockerignore", speedLine + "/**\n", "\n",
			"has **/" + speedBaitFolders[0] + ", but no line **/" + speedBaitFolders[0] + "/**"},
		{"speed block without a name", ".dockerignore", speedLine + "\n", "\n",
			"speed block of .dockerignore lacks **/" + speedBaitFolders[0]},

		// ignoreFileProblems.
		{"Dockerfile.dockerignore", "Dockerfile.dockerignore", "", dockerignore,
			"Dockerfile.dockerignore is in the root of the repository"},
	} {
		inPlace = inPlace || c.file == ""
		t.Run(c.name, func(t *testing.T) {
			root := repo
			if c.file != "" {
				root = t.TempDir()
				files := map[string]string{"Dockerfile": dockerfile, ".dockerignore": dockerignore}
				files[c.file] = c.to
				if c.from != "" {
					old := map[string]string{"Dockerfile": dockerfile, ".dockerignore": dockerignore}[c.file]
					files[c.file] = strings.Replace(old, c.from, c.to, 1)
					if files[c.file] == old {
						t.Fatalf("%q not found in %s", c.from, c.file)
					}
				}
				for name, text := range files {
					if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			problems, err := repositoryProblems(root)
			if err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				for _, p := range problems {
					t.Error(p)
				}
				return
			}
			if got := strings.Join(problems, "\n"); !strings.Contains(got, c.want) {
				t.Errorf("problems %q, want one with %q", got, c.want)
			}
		})
	}
	if !inPlace {
		t.Error("no case checks the files of the repository themselves: put back the case \"the repository\", without a file")
	}
}

func TestEnvLimitProblems(t *testing.T) {
	good := parseDotenv("DEV_CPUS=1\nDEV_MEM_LIMIT=256m\nDEV_PIDS_LIMIT=256\nDEV_NOFILE_SOFT=4096\nDEV_NOFILE_HARD=8192\n")
	if p := envLimitProblems(good); len(p) != 0 {
		t.Fatalf("good .env: %v", p)
	}
	// The defect of the review of task 022: every limit raised in .env.
	raised := parseDotenv("DEV_CPUS=4\nDEV_MEM_LIMIT=2g\nDEV_PIDS_LIMIT=4096\nDEV_NOFILE_SOFT=65536\nDEV_NOFILE_HARD=1048576\n")
	p := strings.Join(envLimitProblems(raised), "\n")
	for _, want := range []string{"DEV_CPUS = 4, want 1", "DEV_MEM_LIMIT = 2g, want 256m", "DEV_PIDS_LIMIT = 4096, want 256",
		"DEV_NOFILE_SOFT = 65536, want 4096", "DEV_NOFILE_HARD = 1048576, want 8192"} {
		if !strings.Contains(p, want) {
			t.Errorf("problems lack %q:\n%s", want, p)
		}
	}
	if p := envLimitProblems(map[string]string{}); len(p) != 1 {
		t.Errorf("empty .env: %v", p)
	}
	// 268435456 bytes is the same limit as 256m.
	same := parseDotenv("DEV_CPUS=1.0\nDEV_MEM_LIMIT=268435456\nDEV_PIDS_LIMIT=256\nDEV_NOFILE_SOFT=4096\nDEV_NOFILE_HARD=8192\n")
	if p := envLimitProblems(same); len(p) != 0 {
		t.Errorf("the same limits written another way: %v", p)
	}
}

func TestHealthProblems(t *testing.T) {
	if p := healthProblems("image", []string{"CMD", "/usr/local/bin/udns-server", "healthcheck"}); len(p) != 0 {
		t.Errorf("good health check: %v", p)
	}
	for _, bad := range [][]string{nil, {"NONE"}, {"CMD", "/usr/local/bin/udns-server", "version"},
		{"CMD-SHELL", "udns-server healthcheck"}, {"CMD", "udns-server", "healthcheck"}} {
		if p := healthProblems("image", bad); len(p) != 1 {
			t.Errorf("%q: %v", bad, p)
		}
	}
}

// sampleDockerfile has the stages of the Dockerfile of the project.
const sampleDockerfile = `# comment
ARG GO_IMAGE=golang:1@sha256:0000000000000000000000000000000000000000000000000000000000000000
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS deps
FROM deps AS source
ENV GOPROXY=off
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/ web/
FROM source AS test
USER 10001:10001
RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \
    go vet ./... && go test -count=1 -timeout=30m ./...
FROM test AS build
ARG VERSION=dev
RUN go build -o /tmp/out/udns-server ./cmd/udns-server
FROM deps AS rootfs
RUN mkdir -p /rootfs/etc
FROM scratch AS runtime
COPY --from=rootfs --chown=0:0 /rootfs/ /
COPY --from=build --chown=10001:10001 /tmp/out/data /data
COPY --from=build --chown=0:0 --chmod=0555 /tmp/out/udns-server /usr/local/bin/udns-server
WORKDIR /data
# a comment
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --start-interval=1s \
    --retries=3 CMD ["/usr/local/bin/udns-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/udns-server"]
`

func TestTestStageProblems(t *testing.T) {
	if p := testStageProblems(sampleDockerfile); len(p) != 0 {
		t.Fatalf("good Dockerfile: %v", p)
	}
	const binCopy = "COPY --from=build --chown=0:0 --chmod=0555 /tmp/out/udns-server /usr/local/bin/udns-server\n"
	for name, c := range map[string]struct{ from, to, want string }{
		// The defect of the review of task 022.
		"build from source": {"FROM test AS build", "FROM source AS build", "FROM chain build <- source <- deps"},
		"no test stage":     {"FROM source AS test", "FROM source AS check", "no stage named test"},
		"no go test":        {"go test -count=1 -timeout=30m ./...", "true", "want exactly"},
		"binary elsewhere":  {"--from=build --chown=0:0", "--from=source --chown=0:0", "comes from the stage source"},
		"no binary copy":    {"/usr/local/bin/udns-server\nWORKDIR", "/usr/bin/x\nWORKDIR", "copies no /usr/local/bin/udns-server"},
		// The defects of the review of task 039: the stage test neutralized.
		"run nothing": {"go vet ./... && go test -count=1 -timeout=30m ./...",
			"go vet ./... && go test -count=1 -timeout=30m -run '^$' ./cmd/...", "want exactly"},
		"run filter":     {"go test -count=1 -timeout=30m ./...", "go test -count=1 -timeout=30m -run '^$' ./...", "want exactly"},
		"or true":        {"go test -count=1 -timeout=30m ./...", "go test -count=1 -timeout=30m ./... || true", "want exactly"},
		"cmd only":       {"go test -count=1 -timeout=30m ./...", "go test -count=1 -timeout=30m ./cmd/...", "want exactly"},
		"short":          {"go test -count=1 -timeout=30m ./...", "go test -short -count=1 -timeout=30m ./...", "want exactly"},
		"list":           {"go test -count=1 -timeout=30m ./...", "go test -count=1 -timeout=30m -list . ./...", "want exactly"},
		"skip":           {"go test -count=1 -timeout=30m ./...", "go test -count=1 -timeout=30m -skip . ./...", "want exactly"},
		"echo":           {"go test -count=1 -timeout=30m ./...", "echo go test -count=1 -timeout=30m ./...", "want exactly"},
		"semicolon":      {"go vet ./... && go test", "go vet ./... ; go test", "want exactly"},
		"second run":     {"FROM test AS build", "RUN true\nFROM test AS build", "want exactly"},
		"env in test":    {"USER 10001:10001", "USER 10001:10001\nENV CGO_ENABLED=1", "want exactly"},
		"root":           {"USER 10001:10001\n", "", "want exactly"},
		"test from deps": {"FROM source AS test", "FROM deps AS test", "want exactly"},
		"goflags env":    {"ENV GOPROXY=off", "ENV GOPROXY=off GOFLAGS=-run=^$", "GOFLAGS is not allowed"},
		"goflags arg":    {"FROM deps AS source", "FROM deps AS source\nARG GOFLAGS=-short", "GOFLAGS is not allowed"},
		"go env -w": {"FROM deps AS source", "FROM deps AS source\nRUN go env -w GOFLAGS=-skip=.",
			"go env -w is not allowed"},
		"goenv":          {"ENV GOPROXY=off", "ENV GOPROXY=off GOENV=/src/go.env", "GOENV is not allowed"},
		"source lacks":   {"COPY internal/ internal/\n", "", `lacks "COPY internal/ internal/"`},
		"copy in build":  {"ARG VERSION=dev", "ARG VERSION=dev\nCOPY cmd/ cmd/", "files added after the tests"},
		"two test":       {"FROM deps AS rootfs", "FROM deps AS test\nFROM deps AS rootfs", "two stages named test"},
		"second binary":  {binCopy, binCopy + "COPY --from=source /src/go.mod /usr/local/bin/udns-server\n", "comes from the stage source"},
		"binary dir":     {binCopy, binCopy + "COPY --from=rootfs /rootfs/ /usr/local/bin/\n", "comes from the stage rootfs"},
		"root after":     {binCopy, binCopy + "COPY --from=rootfs /rootfs/ /\n", "may replace the binary"},
		"usr after":      {binCopy, binCopy + "COPY --from=build /tmp/out/ /usr\n", "may replace the binary"},
		"add":            {binCopy, binCopy + "ADD https://example.com/x /usr/local/bin/udns-server\n", "must be copied with COPY --from"},
		"no from":        {binCopy, binCopy + "COPY cmd/x /usr/local/bin/udns-server\n", "must be copied with COPY --from"},
		"by index":       {binCopy, binCopy + "COPY --from=1 /src/go.mod /usr/local/bin/udns-server\n", "comes from the stage 1"},
		"json form":      {binCopy, binCopy + `COPY --from=source ["/src/go.mod", "/usr/local/bin/udns-server"]` + "\n", "comes from the stage source"},
		"variable":       {binCopy, binCopy + "COPY --from=source /src/go.mod $BIN\n", "cannot resolve"},
		"relative":       {"WORKDIR /data", "WORKDIR /usr/local\nCOPY --from=source /src/go.mod bin/udns-server\nWORKDIR /data", "comes from the stage source"},
		"relative above": {"WORKDIR /data", "WORKDIR /usr/local/bin\nCOPY --from=source /src/go.mod .\nWORKDIR /data", "comes from the stage source"},
	} {
		df := strings.Replace(sampleDockerfile, c.from, c.to, 1)
		if df == sampleDockerfile {
			t.Fatalf("%s: %q not found", name, c.from)
		}
		if p := strings.Join(testStageProblems(df), "\n"); !strings.Contains(p, c.want) {
			t.Errorf("%s: problems %q, want one with %q", name, p, c.want)
		}
	}
	// Written another way, the same instructions pass: the copy of the binary to its folder,
	// and a WORKDIR that does not reach it.
	for name, c := range map[string]struct{ from, to string }{
		"to the folder": {"/tmp/out/udns-server /usr/local/bin/udns-server", "/tmp/out/udns-server /usr/local/bin/"},
		"relative data": {"/tmp/out/data /data", "/tmp/out/data data"},
	} {
		df := strings.Replace(sampleDockerfile, c.from, c.to, 1)
		if df == sampleDockerfile {
			t.Fatalf("%s: %q not found", name, c.from)
		}
		if p := testStageProblems(df); len(p) != 0 {
			t.Errorf("%s: %v", name, p)
		}
	}
	if p := testStageProblems("RUN true\n"); len(p) == 0 {
		t.Error("a Dockerfile without stages has no problem")
	}
	if got := resolveDir("/data", "../usr/./local/bin/"); got != "/usr/local/bin" {
		t.Errorf("resolveDir = %q", got)
	}
}

func TestDockerfileHealthProblems(t *testing.T) {
	if p := dockerfileHealthProblems(sampleDockerfile); len(p) != 0 {
		t.Fatalf("good Dockerfile: %v", p)
	}
	for name, c := range map[string]struct{ from, to string }{
		// The defect of the review of task 022.
		"version":    {`"healthcheck"]`, `"version"]`},
		"shell form": {`CMD ["/usr/local/bin/udns-server", "healthcheck"]`, `CMD /usr/local/bin/udns-server healthcheck`},
		"none": {`--interval=10s --timeout=5s --start-period=10s --start-interval=1s \
    --retries=3 CMD ["/usr/local/bin/udns-server", "healthcheck"]`, "NONE"},
		// The defects of the review of task 039: the timing of the health check.
		"interval a year":   {"--interval=10s", "--interval=8760h"},
		"retries a million": {"--retries=3", "--retries=1000000"},
		"no timeout":        {"--timeout=5s ", ""},
		"long start":        {"--start-period=10s", "--start-period=10m"},
		"slow start":        {"--start-interval=1s", "--start-interval=5s"},
		"interval twice":    {"--interval=10s", "--interval=10s --interval=1h"},
		"unknown option":    {"--retries=3", "--retries=3 --bogus=1"},
		"bad duration":      {"--interval=10s", "--interval=ten"},
		"missing":           {"HEALTHCHECK", "LABEL"},
		"two":               {"ENTRYPOINT", `HEALTHCHECK CMD ["/usr/local/bin/udns-server", "healthcheck"]` + "\nENTRYPOINT"},
		"other stage":       {"FROM scratch AS runtime", "HEALTHCHECK CMD [\"x\"]\nFROM scratch AS runtime"},
	} {
		df := strings.Replace(sampleDockerfile, c.from, c.to, 1)
		if df == sampleDockerfile {
			t.Fatalf("%s: %q not found", name, c.from)
		}
		if name == "other stage" {
			// A HEALTHCHECK of another stage does not count; the one of the last stage is good.
			if p := dockerfileHealthProblems(df); len(p) != 0 {
				t.Errorf("%s: %v", name, p)
			}
			continue
		}
		if p := dockerfileHealthProblems(df); len(p) == 0 {
			t.Errorf("%s: no problem reported", name)
		}
	}
	// The same timing written another way.
	same := strings.Replace(sampleDockerfile, "--interval=10s --timeout=5s", "--timeout=5000ms --interval=10s", 1)
	if p := dockerfileHealthProblems(same); len(p) != 0 {
		t.Errorf("the same timing in another order and unit: %v", p)
	}
	if p := dockerfileHealthProblems(""); len(p) == 0 {
		t.Error("an empty Dockerfile has no problem")
	}
}

func TestOutsideProblems(t *testing.T) {
	good := append([]string{"cmd/udns-server/main.go", "web/dist/index.html", "internal/x/x.md"}, contextOutside...)
	if p := outsideProblems("the build context", good); len(p) != 0 {
		t.Errorf("good listing: %v", p)
	}
	// The defect of the review of task 040: !docs instead of !docs/logging.md.
	p := strings.Join(outsideProblems("the build context", append(good, "docs/x.md", "docs/development.md")), "\n")
	if !strings.Contains(p, "docs/x.md reached the build context") || !strings.Contains(p, "docs/development.md reached") {
		t.Errorf("extra files: %s", p)
	}
	// The message says what to do (task 049).
	if !strings.Contains(p, "add it to contextOutside in test/containers/checks_test.go") ||
		!strings.Contains(p, "otherwise keep it out with .dockerignore") {
		t.Errorf("the message of an extra file does not say what to do: %s", p)
	}
	missing := outsideProblems("the source stage", good[:3])
	if len(missing) != len(contextOutside) {
		t.Errorf("missing files: %v", missing)
	}
	if m := strings.Join(missing, "\n"); !strings.Contains(m, "update contextOutside in test/containers/checks_test.go") {
		t.Errorf("the message of a missing file does not say what to do: %s", m)
	}
}

const goodService = `{"services": {"udns1": {
  "cpus": 1, "mem_limit": "268435456", "memswap_limit": "268435456", "pids_limit": 256,
  "ulimits": {"nofile": {"soft": 4096, "hard": 8192}, "msgqueue": {"soft": 0, "hard": 0}},
  "read_only": true, "user": "10001:10001", "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
  "ipc": "none", "tmpfs": ["/run:rw,noexec,nosuid,nodev,size=16m", "/tmp:rw,noexec,nosuid,nodev,size=16m"],
  "logging": {"driver": "local", "options": {"max-file": "3", "max-size": "10m"}},
  "ports": [{"host_ip": "127.0.0.1", "target": 2053, "published": "12053", "protocol": "udp"}]
}}}`

func TestComposeProblems(t *testing.T) {
	services, err := decodeServices(goodService)
	if err != nil {
		t.Fatal(err)
	}
	if p := composeProblems(services["udns1"], testLimits); len(p) != 0 {
		t.Fatalf("the good service has problems: %v", p)
	}
	withHealth := strings.Replace(goodService, `"ipc": "none",`,
		`"ipc": "none", "healthcheck": {"test": ["CMD", "/usr/local/bin/udns-server", "healthcheck"], "interval": "10s", `+
			`"timeout": "5s", "start_period": "10s", "start_interval": "1s", "retries": 3},`, 1)
	if services, err := decodeServices(withHealth); err != nil || len(composeProblems(services["udns1"], testLimits)) != 0 {
		t.Errorf("the health check of specs/003 in Compose: %v %v", err, composeProblems(services["udns1"], testLimits))
	}
	cases := []struct {
		name, from, to, want string
	}{
		{"cpus", `"cpus": 1,`, `"cpus": 2,`, "cpus"},
		{"memory", `"mem_limit": "268435456",`, ``, "mem_limit"},
		{"swap", `"memswap_limit": "268435456",`, `"memswap_limit": "-1",`, "memswap_limit"},
		{"pids", `"pids_limit": 256,`, ``, "pids_limit"},
		{"nofile", `"hard": 8192`, `"hard": 9000`, "ulimits.nofile"},
		{"read-only", `"read_only": true,`, ``, "read_only"},
		{"user", `"user": "10001:10001",`, `"user": "0:0",`, "user"},
		{"cap_drop", `"cap_drop": ["ALL"],`, `"cap_drop": ["NET_RAW"],`, "cap_drop"},
		{"cap_add", `"cap_drop": ["ALL"],`, `"cap_drop": ["ALL"], "cap_add": ["NET_ADMIN"],`, "cap_add"},
		{"privileged", `"ipc": "none",`, `"ipc": "none", "privileged": true,`, "privileged"},
		{"host network", `"ipc": "none",`, `"ipc": "none", "network_mode": "host",`, "network_mode"},
		{"no-new-privileges", `"security_opt": ["no-new-privileges:true"],`, ``, "security_opt"},
		{"ipc", `"ipc": "none",`, `"ipc": "shareable",`, "ipc"},
		{"tmpfs", `"/tmp:rw,noexec,nosuid,nodev,size=16m"`, `"/tmp:rw,nosuid,nodev"`, "tmpfs /tmp"},
		{"log driver", `"driver": "local"`, `"driver": "json-file"`, "logging"},
		{"log size", `"max-size": "10m"`, `"max-size": "100m"`, "logging"},
		{"bind", `"host_ip": "127.0.0.1"`, `"host_ip": "0.0.0.0"`, "published on"},
		{"health check", `"ipc": "none",`, `"ipc": "none", "healthcheck": {"test": ["CMD", "/usr/local/bin/udns-server", "version"]},`, "Compose health check"},
		{"health check off", `"ipc": "none",`, `"ipc": "none", "healthcheck": {"disable": true},`, "healthcheck is disabled"},
		// The defect of the review of task 039: the interval of Compose replaces the one of the image.
		{"health interval", `"ipc": "none",`, `"ipc": "none", "healthcheck": {"interval": "8760h0m0s"},`, "healthcheck interval"},
		{"health retries", `"ipc": "none",`, `"ipc": "none", "healthcheck": {"retries": 1000000},`, "healthcheck retries"},
		{"health timeout", `"ipc": "none",`, `"ipc": "none", "healthcheck": {"timeout": "1h"},`, "healthcheck timeout"},
		{"health start", `"ipc": "none",`, `"ipc": "none", "healthcheck": {"start_period": "1h"},`, "healthcheck start_period"},
		{"health start interval", `"ipc": "none",`, `"ipc": "none", "healthcheck": {"start_interval": "x"},`, "healthcheck start_interval"},
		{"low port", `"published": "12053"`, `"published": "53"`, "above 1024"},
	}
	for _, c := range cases {
		changed := strings.Replace(goodService, c.from, c.to, 1)
		if changed == goodService {
			t.Fatalf("%s: %q not found", c.name, c.from)
		}
		services, err := decodeServices(changed)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		p := composeProblems(services["udns1"], testLimits)
		if len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: problems %v, want one about %q", c.name, p, c.want)
		}
	}
}

func TestLimitsFrom(t *testing.T) {
	env := parseDotenv("# limits\nDEV_CPUS=1\nDEV_MEM_LIMIT=256m\nDEV_PIDS_LIMIT=256\n\nDEV_NOFILE_SOFT=4096\nDEV_NOFILE_HARD=\"8192\"\nbroken\n")
	l, err := limitsFrom(env)
	if err != nil {
		t.Fatal(err)
	}
	if l != testLimits {
		t.Errorf("limitsFrom = %+v, want %+v", l, testLimits)
	}
	for _, k := range limitVars {
		bad := map[string]string{}
		for kk, v := range env {
			bad[kk] = v
		}
		bad[k] = "x"
		if _, err := limitsFrom(bad); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=x: error %v, want one naming %s", k, err, k)
		}
	}
	for in, want := range map[string]int64{"256m": 268435456, "1g": 1 << 30, "512k": 524288, "100": 100, "256MB": 268435456} {
		if got, err := parseBytes(in); err != nil || got != want {
			t.Errorf("parseBytes(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "m", "-1m", "abc"} {
		if _, err := parseBytes(in); err == nil {
			t.Errorf("parseBytes(%q) succeeded", in)
		}
	}
}

func TestSecrets(t *testing.T) {
	for _, k := range []string{"UDNS_SYNC_GROUP_SECRET", "UDNS_ADMIN_PASSWORD", "UDNS_BACKUP_KEY", "API_TOKEN", "S3_CREDENTIALS"} {
		if !secretName(k) {
			t.Errorf("%s is not taken as a secret", k)
		}
	}
	for _, k := range []string{"DEV_CPUS", "UDNS_SERVER_NAME", "DEV1_DNS_PORT"} {
		if secretName(k) {
			t.Errorf("%s is taken as a secret", k)
		}
	}
	if v, ok := requiredRef("${UDNS_BACKUP_KEY:?put it in .env.local}"); !ok || v != "UDNS_BACKUP_KEY" {
		t.Errorf("requiredRef = %q, %v", v, ok)
	}
	for _, v := range []string{"literal", "${UDNS_BACKUP_KEY}", "${UDNS_BACKUP_KEY:-default}", "${UDNS_BACKUP_KEY:?}", "x${A:?m}"} {
		if _, ok := requiredRef(v); ok {
			t.Errorf("requiredRef(%q) accepted", v)
		}
	}
}

func TestDockerfilePins(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	good := "ARG GO_IMAGE=golang:1" + digest + "\nFROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS deps\n" +
		"FROM deps AS build\nCOPY --from=deps /a /b\nFROM scratch\nCOPY --from=build /x /x\n"
	if p := dockerfilePins(good); len(p) != 0 {
		t.Errorf("good Dockerfile: %v", p)
	}
	for name, df := range map[string]string{
		"tag only":       "FROM golang:1.27 AS deps\n",
		"arg tag only":   "ARG IMG=node:26\nFROM ${IMG}\n",
		"unknown arg":    "FROM ${NOPE}\n",
		"copy from":      "FROM scratch\nCOPY --from=busybox:latest /bin/sh /sh\n",
		"no from":        "RUN true\n",
		"from no image":  "FROM --platform=linux/amd64\n",
		"short sha":      "FROM golang@sha256:abc\n",
		"digest and tag": "FROM golang:1@sha256:" + strings.Repeat("A", 64) + "\n",
	} {
		if p := dockerfilePins(df); len(p) == 0 {
			t.Errorf("%s: no problem reported", name)
		}
	}
}

func TestBaits(t *testing.T) {
	dir := t.TempDir()
	if err := copyTree(".", dir, []string{"run_test.go", "", "nonexistent"}); err != nil {
		t.Fatal(err)
	}
	paths := plantBaits(t, dir, "m")
	if len(paths) != len(baitDirs)*len(baitNames) {
		t.Errorf("planted %d baits, want %d", len(paths), len(baitDirs)*len(baitNames))
	}
	must := mustBeIgnored(paths)
	if len(must) != len(baitDirs)*mustIgnore {
		t.Errorf("mustBeIgnored = %d paths, want %d", len(must), len(baitDirs)*mustIgnore)
	}
	for _, p := range must {
		if strings.HasSuffix(p, "/go.work") {
			t.Errorf("%s is not one of the required baits", p)
		}
	}
	// An existing file is never overwritten.
	again := plantBaits(t, dir, "m")
	if len(again) != 0 {
		t.Errorf("plantBaits overwrote %d files", len(again))
	}
	speed := plantSpeedBaits(t, dir, "m")
	// A name of the block may give a folder of speedBaitFixed (dist gives web/dist), planted once.
	folders := map[string]bool{}
	for _, f := range speedBaitFixed {
		folders[f] = true
	}
	for _, b := range speedBaitBases {
		for _, f := range speedBaitFolders {
			folders[b+"/"+f] = true
		}
	}
	if want := len(folders) * len(speedBaitNames); len(speed) != want {
		t.Errorf("planted %d speed baits, want %d", len(speed), want)
	}
	// The names that the speed block must have, written again (task 063): a minimum, so that a new
	// name changes nothing here, and one taken out of .dockerignore, of wantDockerignore and of
	// speedBaitFolders still fails.
	for _, name := range []string{"node_modules", ".cache", ".git"} {
		if !contains(speedBaitFolders, name) {
			t.Errorf("speedBaitFolders lacks %s: the speed block of .dockerignore must have **/%s, and its folder line "+
				"**/%s/**, or the files of such a folder in cmd/, internal/ or web/ could reach the build context", name, name, name)
			continue
		}
		for _, base := range []string{"cmd", "internal", "web", "web/src"} {
			if want := base + "/" + name + "/bait.go"; !contains(speed, want) {
				t.Errorf("speed baits lack %s", want)
			}
		}
	}
	for _, want := range []string{"web/dist/id_rsa.pub", "web/dist/x.key.go", "web/dist/bait.ts", "web/coverage/pkg/bait.go",
		"web/coverage/pkg/id_ed25519.pub", "web/coverage/pkg/sub/x.pem.go"} {
		if !contains(speed, want) {
			t.Errorf("speed baits lack %s", want)
		}
	}
	if again := plantSpeedBaits(t, dir, "m"); len(again) != 0 {
		t.Errorf("plantSpeedBaits overwrote %d files", len(again))
	}
}

// sampleDockerignore has the structure of the .dockerignore of the project.
const sampleDockerignore = `# allowlist
*
!go.mod
!cmd
# comment
!web

# Speed only, nothing changes what gets in.
**/node_modules
**/.cache
**/.git

**/*.key
!cmd/**/[0-9A-Za-z]*.go

**/node_modules
web/dist

**/*.key/**
**/node_modules/**
**/.cache/**
**/.git/**

# Test files
!internal/x/testdata/server.key
`

func TestSpeedBlockProblems(t *testing.T) {
	block, p := speedBlockProblems(sampleDockerignore)
	if len(p) != 0 || strings.Join(block, " ") != "**/node_modules **/.cache **/.git" {
		t.Fatalf("good .dockerignore: block %q, problems %v", block, p)
	}
	for name, c := range map[string]struct{ from, to, want string }{
		// The defects of the review of task 045 (mutA to mutE).
		"web/dist in the block": {"**/.git\n\n", "**/.git\nweb/dist\n\n", "has web/dist, but no line web/dist/**"},
		"**/dist in the block":  {"**/.git\n\n", "**/.git\n**/dist\n\n", "has **/dist, but no line **/dist/**"},
		"no node_modules/**":    {"**/node_modules/**\n", "", "has **/node_modules, but no line"},
		"no .git/**":            {"**/.git/**\n", "", "has **/.git, but no line"},
		"no .cache/**":          {"**/.cache/**\n", "", "has **/.cache, but no line"},
		// A folder line before the last exception does not count.
		"exception at the end": {"!internal/x/testdata/server.key\n", "!internal/x/testdata/server.key\n!cmd/**/*.pub\n",
			"has **/node_modules, but no line"},
		"exception in the block": {"**/.cache\n", "**/.cache\n!cmd/x\n", `the exception "!cmd/x"`},
		"line in the allowlist":  {"!cmd\n", "!cmd\n**/dist\n", `allowlist paragraph has "**/dist"`},
		"allowlist not first":    {"*\n!go.mod", "!go.mod\n*", `allowlist paragraph has`},
		"paragraph before":       {"\n# Speed only", "\n**/dist\n\n# Speed only", "must be the speed block"},
		"no marker":              {"# Speed only, nothing", "# Fast, nothing", "must be the speed block"},
		"no allowlist":           {"*\n!go.mod", "!go.mod", "no line *"},
	} {
		di := strings.Replace(sampleDockerignore, c.from, c.to, 1)
		if di == sampleDockerignore {
			t.Fatalf("%s: %q not found", name, c.from)
		}
		if _, p := speedBlockProblems(di); !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: problems %q, want one with %q", name, p, c.want)
		}
	}
	// A name added with its folder line is accepted.
	di := strings.Replace(strings.Replace(sampleDockerignore, "**/.git\n\n", "**/.git\nweb/dist\n\n", 1),
		"**/.git/**\n", "**/.git/**\nweb/dist/**\n", 1)
	if _, p := speedBlockProblems(di); len(p) != 0 {
		t.Errorf("web/dist with its folder line: %v", p)
	}
}

func TestImageProblems(t *testing.T) {
	good := []tarEntry{
		{name: ".dockerenv", mode: 0o755, regular: true},
		{name: "etc", mode: 0o755, dir: true},
		{name: "etc/mtab", mode: 0o777},
		{name: "etc/ssl/certs/ca-certificates.crt", mode: 0o444, regular: true, size: 10},
		{name: "data", mode: 0o750, uid: 10001, gid: 10001, dir: true},
		{name: binaryPath, mode: 0o555, regular: true, size: 10},
	}
	if p := imageProblems(good); len(p) != 0 {
		t.Errorf("good image: %v", p)
	}
	for name, change := range map[string]func([]tarEntry) []tarEntry{
		"shell": func(e []tarEntry) []tarEntry {
			return append(e, tarEntry{name: "bin/sh", mode: 0o755, regular: true, size: 1})
		},
		"other program": func(e []tarEntry) []tarEntry {
			return append(e, tarEntry{name: "usr/bin/x", mode: 0o700, regular: true, size: 1})
		},
		"writable binary": func(e []tarEntry) []tarEntry { e[5].mode = 0o755; return e },
		"binary owner":    func(e []tarEntry) []tarEntry { e[5].uid = 10001; return e },
		"no binary":       func(e []tarEntry) []tarEntry { return e[:5] },
		"data owner":      func(e []tarEntry) []tarEntry { e[4].uid = 0; return e },
		"no data":         func(e []tarEntry) []tarEntry { return append(e[:4], e[5]) },
		"writable etc":    func(e []tarEntry) []tarEntry { e[3].mode = 0o666; return e },
	} {
		entries := change(append([]tarEntry(nil), good...))
		if p := imageProblems(entries); len(p) == 0 {
			t.Errorf("%s: no problem reported", name)
		}
	}
}

func goodContainer() container {
	var c container
	pids := int64(256)
	c.Config.User = serviceUser
	c.Config.Healthcheck = &healthcheck{Test: []string{"CMD", "/usr/local/bin/udns-server", "healthcheck"},
		Interval: 10 * time.Second, Timeout: 5 * time.Second, StartPeriod: 10 * time.Second, StartInterval: time.Second,
		Retries: 3}
	c.State.Health = &struct {
		Status string `json:"Status"`
	}{Status: "healthy"}
	c.HostConfig = hostConfig{
		NanoCPUs: 1e9, Memory: 268435456, MemorySwap: 268435456, PidsLimit: &pids,
		Ulimits:        []ulimit{{Name: "nofile", Soft: 4096, Hard: 8192}},
		ReadonlyRootfs: true, CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges:true"},
		Tmpfs:   map[string]string{"/run": "rw,noexec,nosuid,nodev", "/tmp": "rw,noexec,nosuid,nodev"},
		IpcMode: "none",
	}
	c.HostConfig.LogConfig.Type = "local"
	c.HostConfig.LogConfig.Config = map[string]string{"max-size": "10m", "max-file": "3"}
	c.NetworkSettings.Ports = map[string][]struct {
		HostIP   string `json:"HostIp"`
		HostPort string `json:"HostPort"`
	}{"2053/udp": {{HostIP: "127.0.0.1", HostPort: "55000"}}}
	return c
}

func TestInspectProblems(t *testing.T) {
	if p := inspectProblems(goodContainer(), testLimits); len(p) != 0 {
		t.Fatalf("good container: %v", p)
	}
	if got := publishedPorts(goodContainer()); got != "127.0.0.1:55000->2053/udp" {
		t.Errorf("publishedPorts = %q", got)
	}
	for name, change := range map[string]func(*container){
		"cpus":     func(c *container) { c.HostConfig.NanoCPUs = 2e9 },
		"swap":     func(c *container) { c.HostConfig.MemorySwap = -1 },
		"pids":     func(c *container) { c.HostConfig.PidsLimit = nil },
		"nofile":   func(c *container) { c.HostConfig.Ulimits = nil },
		"rootfs":   func(c *container) { c.HostConfig.ReadonlyRootfs = false },
		"user":     func(c *container) { c.Config.User = "" },
		"caps":     func(c *container) { c.HostConfig.CapAdd = []string{"NET_ADMIN"} },
		"nnp":      func(c *container) { c.HostConfig.SecurityOpt = nil },
		"tmpfs":    func(c *container) { delete(c.HostConfig.Tmpfs, "/run") },
		"ipc":      func(c *container) { c.HostConfig.IpcMode = "private" },
		"pid host": func(c *container) { c.HostConfig.PidMode = "host" },
		"log":      func(c *container) { c.HostConfig.LogConfig.Type = "json-file" },
		"health":   func(c *container) { c.State.Health = nil },
		"no check": func(c *container) { c.Config.Healthcheck = nil },
		"command": func(c *container) {
			c.Config.Healthcheck.Test = []string{"CMD", "/usr/local/bin/udns-server", "version"}
		},
		"interval":       func(c *container) { c.Config.Healthcheck.Interval = 8760 * time.Hour },
		"retries":        func(c *container) { c.Config.Healthcheck.Retries = 1000000 },
		"timeout":        func(c *container) { c.Config.Healthcheck.Timeout = 0 },
		"start period":   func(c *container) { c.Config.Healthcheck.StartPeriod = time.Hour },
		"start interval": func(c *container) { c.Config.Healthcheck.StartInterval = 0 },
		"port": func(c *container) {
			c.NetworkSettings.Ports["2080/tcp"] = c.NetworkSettings.Ports["2053/udp"][:1:1]
			c.NetworkSettings.Ports["2080/tcp"][0].HostIP = "0.0.0.0"
		},
	} {
		c := goodContainer()
		change(&c)
		if p := inspectProblems(c, testLimits); len(p) == 0 {
			t.Errorf("%s: no problem reported", name)
		}
	}
}

// goodProbe is the output of `probe scan udns1` in a container that meets specs/003.
func goodProbe() []record {
	recs := []record{
		{Check: "identity", OK: true, Value: "uid=10001 gid=10001 groups=10001"},
		{Check: "status", Path: "Uid", OK: true, Value: "10001 10001 10001 10001"},
		{Check: "status", Path: "Gid", OK: true, Value: "10001 10001 10001 10001"},
		{Check: "status", Path: "NoNewPrivs", OK: true, Value: "1"},
		{Check: "mount", Path: "/", OK: true, Value: "overlay", Detail: "ro,relatime rw"},
		{Check: "limit", Path: "nofile", OK: true, Value: "4096 8192"},
		{Check: "limit", Path: "nproc", OK: true, Value: "unlimited unlimited"},
		{Check: "mode", Path: "/etc", OK: true, Value: "0755 0:0 dir"},
		{Check: "mode", Path: "/etc/ssl", OK: true, Value: "0755 0:0 dir"},
		{Check: "mode", Path: "/etc/ssl/certs", OK: true, Value: "0755 0:0 dir"},
		{Check: "mode", Path: "/etc/ssl/certs/ca-certificates.crt", OK: true, Value: "0444 0:0 file"},
		{Check: "mode", Path: "/usr/local/bin/udns-server", OK: true, Value: "0555 0:0 file"},
		{Check: "read", Path: "/etc/ssl/certs/ca-certificates.crt", OK: true},
		{Check: "read", Path: "/etc/resolv.conf", OK: true},
		{Check: "read", Path: "/etc/hosts", OK: true},
		{Check: "certs", Path: "/etc/ssl/certs/ca-certificates.crt", OK: true, Value: "140"},
		{Check: "certpool", Path: "/etc/ssl/certs/ca-certificates.crt", OK: true},
		{Check: "resolve", Path: "udns1", OK: true, Value: "192.0.2.1"},
		{Check: "cgroup", Path: "cpu.max", OK: true, Value: "100000 100000"},
		{Check: "cgroup", Path: "memory.max", OK: true, Value: "268435456"},
		{Check: "cgroup", Path: "memory.swap.max", OK: true, Value: "0"},
		{Check: "cgroup", Path: "pids.max", OK: true, Value: "256"},
		{Check: "mqueue", Detail: "mq_open: too many open files"},
		{Check: "sysv", Path: "shmget", Detail: "shmget: invalid argument"},
		{Check: "sysv", Path: "msgget", Detail: "msgget: no space left on device"},
		{Check: "sysv", Path: "semget", Detail: "semget: no space left on device"},
		{Check: "write", Path: "/", Detail: "read-only file system"},
		{Check: "write", Path: "/data", OK: true},
		{Check: "write", Path: "/data/config.yaml", Detail: "read-only file system"},
		{Check: "write", Path: "/dev/mqueue", Detail: "read-only file system"},
		{Check: "write", Path: "/run", OK: true},
		{Check: "write", Path: "/tmp", OK: true},
		{Check: "exec", Path: "/data", OK: true},
		{Check: "exec", Path: "/run", Detail: "denied: fork/exec /run/x: permission denied"},
		{Check: "exec", Path: "/tmp", Detail: "denied: fork/exec /tmp/x: permission denied"},
	}
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		recs = append(recs, record{Check: "status", Path: k, OK: true, Value: noCaps})
	}
	return recs
}

func TestProbeProblems(t *testing.T) {
	if p := probeProblems(goodProbe(), []string{"udns1"}, testLimits, true); len(p) != 0 {
		t.Fatalf("good probe: %v", p)
	}
	if s := summarize(goodProbe(), true); !strings.Contains(s, "write allowed in 3 places: /data /run /tmp") {
		t.Errorf("summarize:\n%s", s)
	}
	if s := summarize(goodProbe(), false); !strings.Contains(s, "cgroup v2") {
		t.Errorf("summarize without cgroup v2:\n%s", s)
	}
	set := func(check, path string, f func(*record)) func([]record) []record {
		return func(recs []record) []record {
			for i := range recs {
				if recs[i].Check == check && recs[i].Path == path {
					f(&recs[i])
				}
			}
			return recs
		}
	}
	add := func(r record) func([]record) []record {
		return func(recs []record) []record { return append(recs, r) }
	}
	for name, change := range map[string]func([]record) []record{
		"root user":      set("status", "Uid", func(r *record) { r.Value = "0 0 0 0" }),
		"capabilities":   set("status", "CapEff", func(r *record) { r.Value = "00000000a80425fb" }),
		"privileges":     set("status", "NoNewPrivs", func(r *record) { r.Value = "0" }),
		"writable root":  set("mount", "/", func(r *record) { r.Detail = "rw,relatime rw" }),
		"extra group":    set("identity", "", func(r *record) { r.Value = "uid=10001 gid=10001 groups=10001,0" }),
		"write in /etc":  add(record{Check: "write", Path: "/etc", OK: true}),
		"write shm":      add(record{Check: "write", Path: "/dev/shm", OK: true}),
		"write mqueue":   set("write", "/dev/mqueue", func(r *record) { r.OK = true }),
		"config.yaml":    set("write", "/data/config.yaml", func(r *record) { r.OK = true }),
		"no /data":       set("write", "/data", func(r *record) { r.OK = false }),
		"walk stopped":   add(record{Check: "walk", Detail: "stopped"}),
		"message queue":  set("mqueue", "", func(r *record) { r.OK = true }),
		"no mqueue test": set("mqueue", "", func(r *record) { r.Detail = notTested + ": Linux only" }),
		"shared memory":  set("sysv", "shmget", func(r *record) { r.OK = true }),
		"semaphores":     set("sysv", "semget", func(r *record) { r.OK = true }),
		"exec in /tmp":   set("exec", "/tmp", func(r *record) { r.OK = true }),
		"exec other err": set("exec", "/run", func(r *record) { r.Detail = "copy: no space left" }),
		"exec elsewhere": add(record{Check: "exec", Path: "/var", OK: true}),
		"etc writable":   set("mode", "/etc", func(r *record) { r.Value = "0777 0:0 dir" }),
		"binary owner":   set("mode", "/usr/local/bin/udns-server", func(r *record) { r.Value = "0555 10001:10001 file" }),
		"binary mode":    set("mode", "/usr/local/bin/udns-server", func(r *record) { r.Value = "0755 0:0 file" }),
		"resolv.conf":    set("read", "/etc/resolv.conf", func(r *record) { r.OK = false }),
		"no certs":       set("certs", "/etc/ssl/certs/ca-certificates.crt", func(r *record) { r.OK = false }),
		"cert pool":      set("certpool", "/etc/ssl/certs/ca-certificates.crt", func(r *record) { r.OK = false }),
		"peer":           set("resolve", "udns1", func(r *record) { r.OK = false }),
		"memory":         set("cgroup", "memory.max", func(r *record) { r.Value = "max" }),
		"swap":           set("cgroup", "memory.swap.max", func(r *record) { r.Value = "max" }),
		"cpu":            set("cgroup", "cpu.max", func(r *record) { r.Value = "max 100000" }),
		"pids":           set("cgroup", "pids.max", func(r *record) { r.Value = "4096" }),
		"nofile":         set("limit", "nofile", func(r *record) { r.Value = "65536 1048576" }),
		"nofile unread":  set("limit", "nofile", func(r *record) { r.OK = false }),
		"nofile hard":    set("limit", "nofile", func(r *record) { r.Value = "8191 65536" }),
		"nofile soft":    set("limit", "nofile", func(r *record) { r.Value = "1024 8192" }),
	} {
		recs := change(goodProbe())
		if p := probeProblems(recs, []string{"udns1"}, testLimits, true); len(p) == 0 {
			t.Errorf("%s: no problem reported", name)
		}
	}
	if p := probeProblems(goodProbe()[:1], nil, testLimits, false); len(p) < 5 {
		t.Errorf("an empty probe output reports only %v", p)
	}
}

// TestNotTested: probeProblems looks for the text that the probe writes (task 066).
func TestNotTested(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("probe", "ipc.go"))
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("\nconst notTested = %q\n", notTested); !strings.Contains(string(src), want) {
		t.Errorf("probe/ipc.go has no line %q: notTested of checks_test.go must have the text of the probe", strings.TrimSpace(want))
	}
}

func TestNofileProblems(t *testing.T) {
	for _, v := range []string{"4096 8192", "8191 8192"} {
		if p := nofileProblems(record{Check: "limit", Path: "nofile", OK: true, Value: v}, testLimits); len(p) != 0 {
			t.Errorf("%s: %v", v, p)
		}
	}
	for _, v := range []string{"8192 8192", "4096 4096", "65535 65536", "unlimited unlimited", ""} {
		if p := nofileProblems(record{Check: "limit", Path: "nofile", OK: true, Value: v}, testLimits); len(p) != 1 {
			t.Errorf("%q: %v", v, p)
		}
	}
}

func TestDecodeRecords(t *testing.T) {
	recs, err := decodeRecords(`{"check":"write","path":"/data","ok":true}` + "\n\n" + `{"check":"exec","path":"/tmp"}` + "\n")
	if err != nil || len(recs) != 2 || !recs[0].OK || recs[1].Path != "/tmp" {
		t.Errorf("decodeRecords = %+v, %v", recs, err)
	}
	for _, in := range []string{"", "not json\n"} {
		if _, err := decodeRecords(in); err == nil {
			t.Errorf("decodeRecords(%q) succeeded", in)
		}
	}
}

func TestStartedLine(t *testing.T) {
	logs := `{"msg":"starting"}` + "\n" + `not json` + "\n" +
		`{"time":"t","level":"info","type":"service","msg":"started","config":"/data/config.yaml"}` + "\n"
	if line, ok := startedLine(logs); !ok || !strings.Contains(line, `"started"`) {
		t.Errorf("startedLine = %q, %v", line, ok)
	}
	if _, ok := startedLine(`{"msg":"started","config":""}`); ok {
		t.Error("a start without the configuration file was accepted")
	}
}

func TestAbove1024(t *testing.T) {
	for in, want := range map[string]bool{"12053": true, "1025": true, "1024": false, "53": false, "": false,
		"2000-2010": true, "1000-2000": false, "2010-2000": false, "x": false} {
		if got := above1024(in); got != want {
			t.Errorf("above1024(%q) = %v, want %v", in, got, want)
		}
	}
}
