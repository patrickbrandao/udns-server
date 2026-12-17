// Package containers proves, by running them, the limits of the udns-server containers
// (specs/003, "Em contêiner") and the exit criterion of phase F0 (specs/PLAN.md). It is the
// step [containers] of `make check-full` (scripts/check-containers.sh), and runs only when
// CHECK_CONTAINERS=1; `go test ./...` skips it.
//
// The test builds the image of the development group (deploy/dev) under its own Compose
// project, image name and tag, with secrets generated for the run in a temporary folder
// outside the repository, and with ports that Docker chooses, so that it never touches a
// group that a developer has running. When it ends, even after a failure or Ctrl-C, it
// removes the containers, network, volumes and images it created. It never prunes the
// build cache or anything else.
package containers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	gateVar = "CHECK_CONTAINERS"
	// The run never takes longer than this, so that the cleanup always runs before the
	// timeout of the test binary (scripts/check-containers.sh sets 40 minutes).
	runLimit = 30 * time.Minute

	healthyWithin = 30 * time.Second // specs/003 and task 022
	stopWithin    = 10 * time.Second // specs/016: the server stops within 10 seconds

	serviceUser = "10001:10001"
	logDriver   = "local"
	logMaxSize  = "10m"
	logMaxFile  = "3"
	bindAddress = "127.0.0.1"
)

// secretVars are the secrets of the development group (deploy/dev/README.md).
var secretVars = []string{"UDNS_SYNC_GROUP_SECRET", "UDNS_ADMIN_PASSWORD", "UDNS_BACKUP_KEY"}

// portVars are the published ports of deploy/dev; the run sets them to 0, so that Docker
// picks free ports.
var portVars = []string{"DEV1_DNS_PORT", "DEV1_HTTP_PORT", "DEV2_DNS_PORT", "DEV2_HTTP_PORT", "DEV3_DNS_PORT", "DEV3_HTTP_PORT"}

// limitVars are the variables of .env that hold the limits (D-0053); they must hold the
// values of specs/003 (specLimits).
var limitVars = []string{"DEV_CPUS", "DEV_MEM_LIMIT", "DEV_PIDS_LIMIT", "DEV_NOFILE_SOFT", "DEV_NOFILE_HARD"}

func TestContainers(t *testing.T) {
	switch os.Getenv(gateVar) {
	case "":
		t.Skipf("set %s=1 to run (make check-full runs it)", gateVar)
	case "1":
	default:
		t.Fatalf("%s must be 1 or unset", gateVar)
	}

	r := newRun(t)
	t.Logf("containers: Compose project %s, image %s:%s, ports chosen by Docker", r.project, r.image, r.tag)

	// Static checks first: they need no image and fail fast.
	t.Run("dockerfile", r.checkDockerfile)
	t.Run("dockerignore", r.checkDockerignore)
	t.Run("env-file", r.checkEnvFile)
	t.Run("compose-secrets", r.checkComposeSecrets)
	t.Run("compose-limits", r.checkComposeLimits)
	t.Run("examples", r.checkExamples)
	t.Run("systemd", r.checkSystemdUnit)
	if t.Failed() {
		t.FailNow()
	}
	steps := []struct {
		name string
		fn   func(*testing.T)
	}{
		{"build-context", r.checkBuildContext},
		{"test-stage", r.checkTestStage},
		{"image", r.buildImage},
		{"image-contents", r.checkImage},
		{"config-check", r.checkConfigCheck},
		{"up", r.up},
		{"inspect", r.checkInspect},
		{"process", r.checkProcess},
		{"probe", r.checkProbe},
		{"started", r.checkStarted},
		{"interface", r.checkInterface},
		{"sync", r.checkSync},
		{"stop", r.checkStop},
	}
	for _, s := range steps {
		if !t.Run(s.name, s.fn) {
			t.FailNow()
		}
	}
}

// run holds the names and files of one run.
type run struct {
	ctx     context.Context
	root    string            // repository root
	dotenv  map[string]string // values of .env
	limits  limits            // expected limits: specLimits, the values of specs/003
	project string            // Compose project
	image   string            // DEV_IMAGE of the run
	tag     string            // DEV_IMAGE_TAG of the run
	source  string            // tag of the image of the source stage (build context test)
	label   string            // label of the containers started outside Compose, and of their volumes
	tmp     string            // temporary folder outside the repository: secrets, build context copy
	secrets string            // env file with the generated secrets
	shared  string            // isolated (0700) folder under .cache/ holding files bind-mounted into containers
	probe   string            // probe binary for the architecture of the image
	arch    string            // architecture of the image
	cgroup2 bool              // the Docker engine uses cgroup v2

	mu      sync.Mutex
	events  []event       // container events of the project
	watched chan struct{} // closed when the `docker events` of watchEvents is gone; nil before it

	containers map[string]string // service -> container ID
}

func newRun(t *testing.T) *run {
	t.Helper()
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(sigCtx, runLimit)
	var finished atomic.Bool
	go func() {
		<-ctx.Done()
		switch {
		case finished.Load():
		case sigCtx.Err() != nil:
			fmt.Fprintln(os.Stderr, "containers: interrupted; removing what the run created (interrupt again to abort the cleanup)")
		default:
			fmt.Fprintf(os.Stderr, "containers: the run took more than %s; removing what it created\n", runLimit)
		}
		stop()
	}()

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root not found from %s: %v", root, err)
	}
	suffix := randomHex(t, 4)
	r := &run{
		ctx:        ctx,
		root:       root,
		project:    "udnscheck" + suffix,
		image:      "udns-server-check",
		source:     "udns-server-check-source:" + suffix,
		label:      "udns-server-check=" + suffix,
		containers: map[string]string{},
	}
	r.tag = r.project
	r.dotenv = readDotenv(t, filepath.Join(root, ".env"))

	r.shared = filepath.Join(root, ".cache", "containers", r.project)
	// Registered before anything is created, so that it runs after any failure.
	t.Cleanup(func() {
		r.cleanup(t)
		finished.Store(true)
		cancel()
		// cancel only asks for the end of `docker events`: without the wait, this process could
		// exit first and leave it running for ever, with no event to make it notice.
		if r.watched != nil {
			select {
			case <-r.watched:
			case <-time.After(10 * time.Second):
				t.Error("cleanup left: the process docker events")
			}
		}
	})
	r.tmp, err = os.MkdirTemp("", "udns-containers-")
	if err != nil {
		t.Fatal(err)
	}
	makeSharedDir(t, r.shared)

	r.secrets = filepath.Join(r.tmp, "secrets.env")
	var b strings.Builder
	for _, v := range secretVars {
		fmt.Fprintf(&b, "%s=%s\n", v, randomHex(t, 32))
	}
	if err := os.WriteFile(r.secrets, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	r.limits = specLimits

	if err := r.cmd(nil, nil, "docker", "info", "--format", "{{.ServerVersion}}").err; err != nil {
		t.Fatalf("Docker is not running: %v", err)
	}
	cg := r.cmd(nil, nil, "docker", "info", "--format", "{{.CgroupVersion}}")
	r.cgroup2 = cg.err == nil && strings.TrimSpace(cg.stdout) == "2"
	return r
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// makeSharedDir creates the per-run folder with mode 0700, without changing the permissions of
// existing parent folders. Files mounted into containers live inside it with explicit modes, so
// Docker can bind-mount them for UID 10001 while other local users cannot traverse the run folder.
func makeSharedDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

// --- Commands ---------------------------------------------------------------------------------

type result struct {
	stdout, stderr string
	err            error
}

// cmdEnv returns the environment of this process without the variables that change what
// Compose reads: COMPOSE_*, DEV_*, CONTAINER_*, TRAEFIK_*, ACME_EMAIL and UDNS_*. What the test
// needs is added back.
func cmdEnv(extra []string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "COMPOSE_") || strings.HasPrefix(k, "DEV_") || strings.HasPrefix(k, "DEV1_") ||
			strings.HasPrefix(k, "DEV2_") || strings.HasPrefix(k, "DEV3_") || strings.HasPrefix(k, "UDNS_") ||
			strings.HasPrefix(k, "CONTAINER_") || strings.HasPrefix(k, "TRAEFIK_") || k == "ACME_EMAIL" {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

// cmd runs a program in the repository root, with cmdEnv(extra), and with stdout written
// to out when out is not nil.
func (r *run) cmd(extra []string, out io.Writer, name string, args ...string) result {
	return r.cmdCtx(r.ctx, extra, out, name, args...)
}

func (r *run) cmdCtx(ctx context.Context, extra []string, out io.Writer, name string, args ...string) result {
	c := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: docker and go, with arguments built by the test
	c.Dir = r.root
	c.Env = cmdEnv(extra)
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	if out != nil {
		c.Stdout = out
	}
	c.Stderr = &stderr
	err := c.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 4000 {
			msg = "..." + msg[len(msg)-4000:]
		}
		err = fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, msg)
	}
	return result{stdout: stdout.String(), stderr: stderr.String(), err: err}
}

// composeEnv is the environment of the Compose commands of the run: the secrets of the
// run, its image and tag, and ports chosen by Docker.
func (r *run) composeEnv() []string {
	env := []string{
		"COMPOSE_ENV_FILES=.env," + r.secrets,
		"DEV_IMAGE=" + r.image,
		"DEV_IMAGE_TAG=" + r.tag,
	}
	for _, v := range portVars {
		env = append(env, v+"=0")
	}
	return env
}

func (r *run) compose(args ...string) result {
	return r.cmd(r.composeEnv(), nil, "docker", append([]string{"compose", "-p", r.project}, args...)...)
}

// ownContainer runs `docker run` or `docker create` (command) with a local image and the label of
// the run, so that the cleanup finds the container. The image of the server declares
// VOLUME /data, for which Docker creates a volume with a random name and no trace of who created
// it; asking for the same volume here puts the label of the run on it too. It is still an
// anonymous volume: it goes away with --rm or `docker rm -v`, and the cleanup fails the test when
// one is left.
func (r *run) ownContainer(command string, args ...string) result {
	return r.cmd(nil, nil, "docker", append([]string{command, "--pull=never", "--label", r.label,
		"--mount", "type=volume,dst=/data,volume-label=" + r.label}, args...)...)
}

// --- Static checks ------------------------------------------------------------------------------

// checkDockerfile: the Dockerfile has nothing that Docker and the test could read differently
// and is, instruction by instruction, wantDockerfile; every base image is pinned by digest, the
// binary is built on top of the stage that runs the tests, and the health check is the one of
// specs/003.
func (r *run) checkDockerfile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(r.root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	problems := dockerfileProblems(string(data))
	for _, p := range problems {
		t.Errorf("Dockerfile: %s", p)
	}
	if len(problems) == 0 {
		got, _ := scanDockerfile(string(data))
		t.Logf("the Dockerfile has its %d instructions of wantDockerfile and nothing that Docker could read otherwise; "+
			"every base image is pinned by digest; the stage test is %q; the binary comes from a stage built on top of "+
			"it; HEALTHCHECK runs %q (%s)", len(got), testStage, specHealthcheck[1:], specHealthTiming)
	}
}

// dockerfileProblems runs every static check of a Dockerfile: what Docker and the test could read
// differently first, then the fixed form and the checks of properties, which stay (task 055).
func dockerfileProblems(dockerfile string) []string {
	_, problems := scanDockerfile(dockerfile)
	problems = append(problems, dockerfileFormProblems(dockerfile)...)
	problems = append(problems, dockerfilePins(dockerfile)...)
	problems = append(problems, testStageProblems(dockerfile)...)
	return append(problems, dockerfileHealthProblems(dockerfile)...)
}

// checkDockerignore: every name of the speed block of .dockerignore has its folder line after
// the last exception.
func (r *run) checkDockerignore(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(r.root, ".dockerignore"))
	if err != nil {
		t.Fatal(err)
	}
	// The fixed form (wantDockerignore) and the names of the block (speedBaitFolders) are compared by
	// TestRepositoryFiles in make check only: here the files planted in the copy of the repository must
	// catch a pattern taken out or added (selftest-containers.sh).
	block, problems := speedBlockProblems(string(data))
	for _, p := range problems {
		t.Errorf(".dockerignore: %s", p)
	}
	if len(problems) == 0 {
		t.Logf(".dockerignore: each line of the speed block (%s) has its folder line after the last exception",
			strings.Join(block, ", "))
	}
}

// checkEnvFile: no secret has a value in .env.
func (r *run) checkEnvFile(t *testing.T) {
	for k, v := range r.dotenv {
		if secretName(k) && v != "" {
			t.Errorf(".env: %s has a value; secrets go in .env.local only (specs/003)", k)
		}
	}
	for _, v := range limitVars {
		if _, ok := r.dotenv[v]; !ok {
			t.Errorf(".env: %s is missing; the limits of the containers come from it", v)
		}
	}
	problems := envLimitProblems(r.dotenv)
	for _, p := range problems {
		t.Errorf(".env: %s", p)
	}
	if len(problems) == 0 {
		t.Logf(".env holds the limits of specs/003: %s CPU, %d bytes, %d processes, nofile %d/%d", specLimits.cpus,
			specLimits.memory, specLimits.pids, specLimits.nofileSoft, specLimits.nofileHard)
	}
}

// checkComposeSecrets: every secret variable of the Compose files is ${VAR:?message}, and
// Compose refuses to run without each of the three secrets.
func (r *run) checkComposeSecrets(t *testing.T) {
	res := r.cmd([]string{"COMPOSE_ENV_FILES=.env"}, nil, "docker", "compose", "-p", r.project,
		"config", "--no-interpolate", "--format", "json")
	if res.err != nil {
		t.Fatal(res.err)
	}
	var raw struct {
		Services map[string]struct {
			Environment map[string]*string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &raw); err != nil {
		t.Fatalf("docker compose config --no-interpolate: %v", err)
	}
	required := map[string]bool{}
	for _, name := range sortedKeys(raw.Services) {
		for _, k := range sortedKeys(raw.Services[name].Environment) {
			if !secretName(k) {
				continue
			}
			v := raw.Services[name].Environment[k]
			if v == nil {
				t.Errorf("service %s: %s is passed from the environment without ${%s:?message}", name, k, k)
				continue
			}
			ref, ok := requiredRef(*v)
			if !ok {
				t.Errorf("service %s: %s = %q; a secret must be ${VAR:?message} (specs/003)", name, k, *v)
				continue
			}
			required[ref] = true
		}
	}
	for _, v := range secretVars {
		if !required[v] {
			t.Errorf("no service requires %s with ${%s:?message}", v, v)
		}
	}

	// Without .env.local, Compose stops and names the missing secret, for each of them.
	for _, missing := range sortedKeys(required) {
		env := []string{"COMPOSE_ENV_FILES=.env"}
		for _, other := range sortedKeys(required) {
			if other != missing {
				env = append(env, other+"=placeholder-for-the-check")
			}
		}
		res := r.cmd(env, nil, "docker", "compose", "-p", r.project, "config", "--quiet")
		switch {
		case res.err == nil:
			t.Errorf("docker compose config without %s succeeded; it must fail", missing)
		case !strings.Contains(res.stderr, missing):
			t.Errorf("docker compose config without %s failed without naming it:\n%s", missing, res.stderr)
		default:
			t.Logf("without %s: docker compose config fails and names it", missing)
		}
	}
}

// checkComposeLimits: every service of `docker compose config` has the limits and options of
// specs/003, no other health check, and publishes ports only on 127.0.0.1, above 1024. The
// ports are those of .env, not the ones of the run.
func (r *run) checkComposeLimits(t *testing.T) {
	res := r.cmd([]string{"COMPOSE_ENV_FILES=.env," + r.secrets}, nil, "docker", "compose", "-p", r.project,
		"config", "--format", "json")
	if res.err != nil {
		t.Fatal(res.err)
	}
	services, err := decodeServices(res.stdout)
	if err != nil {
		t.Fatal(err)
	}
	if len(services) < 3 {
		t.Errorf("docker compose config has %d services, want the three servers of the group", len(services))
	}
	for _, name := range sortedKeys(services) {
		for _, p := range composeProblems(services[name], r.limits) {
			t.Errorf("service %s: %s", name, p)
		}
	}
	if !t.Failed() {
		t.Logf("%d services: cpus %s, memory %d bytes without swap, %d processes, nofile %d/%d, read-only root, "+
			"user %s, cap_drop ALL, no-new-privileges, ipc none, tmpfs /run and /tmp noexec,nosuid,nodev, "+
			"log driver %s (%s x %s), ports on %s above 1024", len(services), r.limits.cpus, r.limits.memory,
			r.limits.pids, r.limits.nofileSoft, r.limits.nofileHard, serviceUser, logDriver, logMaxFile, logMaxSize,
			bindAddress)
	}
}

// --- Build ---------------------------------------------------------------------------------------

// checkBuildContext: in a copy of the repository with files planted in cmd/, internal/, web/,
// docs/ and deploy/, no file that Git ignores reaches the build context nor the source stage
// of the Dockerfile, nor any file of the folders of the speed block of .dockerignore or of
// web/dist and web/coverage, outside cmd/, internal/ and web/ both hold exactly
// contextOutside, and both hold every Go test file that Git lists in cmd/, internal/ and web/.
func (r *run) checkBuildContext(t *testing.T) {
	copyDir := filepath.Join(r.tmp, "context")
	files := r.cmd(nil, nil, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if files.err != nil {
		t.Fatal(files.err)
	}
	listed := strings.Split(strings.TrimRight(files.stdout, "\x00"), "\x00")
	if err := copyTree(r.root, copyDir, listed); err != nil {
		t.Fatal(err)
	}
	baits := plantBaits(t, copyDir, r.project)
	speedBaits := plantSpeedBaits(t, copyDir, r.project)

	ignored := r.gitIgnored(t, baits)
	for _, b := range mustBeIgnored(baits) {
		if !ignored[b] {
			t.Errorf("%s is not ignored by Git; the files of specs/003, \"Arquivos fora do Git\", must be", b)
		}
	}

	// The whole build context, exported to a folder by a Dockerfile that copies it as it is:
	// no image is created.
	contextDir := filepath.Join(r.tmp, "context-files")
	dockerfile := filepath.Join(r.tmp, "context.Dockerfile")
	if err := os.WriteFile(dockerfile, []byte("FROM scratch\nCOPY . /\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	builder := strings.TrimSpace(r.cmd(nil, nil, "docker", "context", "show").stdout)
	export := r.cmd(nil, nil, "docker", "buildx", "build", "--builder", builder, "--quiet", "--file", dockerfile,
		"--output", "type=local,dest="+contextDir, copyDir)
	if export.err != nil {
		t.Fatal(export.err)
	}
	contextFiles, err := listFiles(contextDir)
	if err != nil {
		t.Fatal(err)
	}
	inContext := map[string]bool{}
	for _, f := range contextFiles {
		inContext[f] = true
	}
	// Before the source stage is built, which such a file could break.
	speedProblem := func(b, where string) {
		t.Errorf("%s reached %s: no file of %s or %s may. Each line of the speed block of .dockerignore needs its "+
			"folder line (**/node_modules/**) after the last exception, and web/dist and web/coverage stay out of the "+
			"speed block", b, where, strings.Join(prefixed("**/", speedBaitFolders), ", "), strings.Join(speedBaitFixed, ", "))
	}
	for _, b := range speedBaits {
		if inContext[b] {
			speedProblem(b, "the build context")
		}
	}

	t.Logf("building the source stage from a copy with %d planted files (%d ignored by Git) and %d in folders that must "+
		"stay out (%s in %s, %s)", len(baits), len(ignored), len(speedBaits), strings.Join(speedBaitFolders, ", "),
		strings.Join(speedBaitBases, ", "), strings.Join(speedBaitFixed, ", "))
	build := r.cmd(nil, nil, "docker", "build", "--quiet", "--target", "source", "--label", r.label,
		"-t", r.source, copyDir)
	if build.err != nil {
		t.Fatal(build.err)
	}
	list := r.ownContainer("run", "--rm", "--network", "none", r.source, "find", "/src", "-type", "f")
	if list.err != nil {
		t.Fatal(list.err)
	}
	var sourceFiles []string
	for _, p := range strings.Split(strings.TrimSpace(list.stdout), "\n") {
		sourceFiles = append(sourceFiles, strings.TrimPrefix(p, "/src/"))
	}
	inSource := map[string]bool{}
	for _, f := range sourceFiles {
		inSource[f] = true
	}
	if !inSource["cmd/udns-server/main.go"] || !inSource["web/dist/index.html"] {
		t.Fatalf("the listing of /src lacks cmd/udns-server/main.go or web/dist/index.html:\n%s", list.stdout)
	}
	if !inContext["cmd/udns-server/main.go"] {
		t.Fatalf("the exported build context lacks cmd/udns-server/main.go (%d files)", len(contextFiles))
	}
	reached := 0
	for _, b := range baits {
		switch {
		case ignored[b] && inContext[b]:
			t.Errorf("%s is ignored by Git but reached the build context; add it to .dockerignore", b)
		case ignored[b] && inSource[b]:
			t.Errorf("%s is ignored by Git but reached the source stage; add it to .dockerignore", b)
		case inSource[b]:
			reached++
		}
	}
	for _, b := range speedBaits {
		if !inContext[b] && inSource[b] {
			speedProblem(b, "the source stage")
		}
	}
	for _, p := range outsideProblems("the build context", contextFiles) {
		t.Error(p)
	}
	for _, p := range outsideProblems("the source stage", sourceFiles) {
		t.Error(p)
	}
	// Every test file of the copy, as Git lists it, reaches both (task 055).
	var copied []string
	for _, f := range listed {
		if info, err := os.Lstat(filepath.Join(copyDir, f)); err == nil && info.Mode().IsRegular() {
			copied = append(copied, f)
		}
	}
	tests := testFiles(copied)
	for _, p := range testFileProblems("the build context", tests, inContext) {
		t.Error(p)
	}
	for _, p := range testFileProblems("the source stage", tests, inSource) {
		t.Error(p)
	}
	if !t.Failed() {
		t.Logf("none of the %d files ignored by Git nor of the %d in folders that must stay out reached the build context "+
			"(%d files) or the source stage (%d files that Git does not ignore did); outside cmd/, internal/ and web/ both "+
			"hold only %s; both hold the %d Go test files that Git lists in cmd/, internal/ and web/", len(ignored),
			len(speedBaits), len(contextFiles), reached, strings.Join(contextOutside, ", "), len(tests))
	}
}

// checkTestStage builds the stage test again, without the build cache of that stage only, and
// reads the result lines of go test in its output (task 055): every package of cmd/, internal/ and
// web/ that has tests for Linux (go list) must print ok, with no [no tests to run] nor
// [no test files]. The build exports nothing, as the step image-test of make check, which does not
// see the results when the stage comes from the cache; this step runs in make check-full only.
func (r *run) checkTestStage(t *testing.T) {
	list := r.cmd([]string{"GOOS=linux", "CGO_ENABLED=0", "GOFLAGS="}, nil, "go", "list", "-f",
		"{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}", "./cmd/...", "./internal/...", "./web/...")
	if list.err != nil {
		t.Fatal(list.err)
	}
	packages := strings.Fields(list.stdout)
	start := time.Now()
	builder := strings.TrimSpace(r.cmd(nil, nil, "docker", "context", "show").stdout)
	build := r.cmd(nil, nil, "docker", "buildx", "build", "--builder", builder, "--target", "test",
		"--no-cache-filter", "test", "--output", "type=cacheonly", "--progress", "plain", "--file",
		filepath.Join(r.root, "Dockerfile"), r.root)
	if build.err != nil {
		t.Fatal(build.err)
	}
	ok, problems := testOutputProblems(build.stdout+build.stderr, packages)
	for _, p := range problems {
		t.Error(p)
	}
	if !t.Failed() {
		t.Logf("the stage test ran again in %s: ok for the %d packages with tests (%s)",
			time.Since(start).Round(time.Second), len(ok), strings.Join(ok, " "))
	}
}

// listFiles returns the regular files under dir, relative to it, with forward slashes.
func listFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	return files, err
}

func (r *run) gitIgnored(t *testing.T, paths []string) map[string]bool {
	t.Helper()
	c := exec.CommandContext(r.ctx, "git", "check-ignore", "--no-index", "--stdin")
	c.Dir = r.root
	c.Stdin = strings.NewReader(strings.Join(paths, "\n") + "\n")
	out, err := c.Output()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		t.Fatalf("git check-ignore: %v", err)
	}
	ignored := map[string]bool{}
	for _, p := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if p != "" {
			ignored[p] = true
		}
	}
	return ignored
}

// buildImage builds the image of the group with the image name and tag of the run.
func (r *run) buildImage(t *testing.T) {
	start := time.Now()
	res := r.compose("build")
	if res.err != nil {
		t.Fatal(res.err)
	}
	inspect := r.cmd(nil, nil, "docker", "image", "inspect", "--format", "{{.Architecture}}", r.imageRef())
	if inspect.err != nil {
		t.Fatal(inspect.err)
	}
	r.arch = strings.TrimSpace(inspect.stdout)
	t.Logf("image %s built in %s (linux/%s), with the tests of the Dockerfile", r.imageRef(),
		time.Since(start).Round(time.Second), r.arch)

	r.probe = filepath.Join(r.shared, "probe")
	// Without -buildvcs=false, the go command asks Git about the main package and fails in
	// containers where Git rejects the ownership of the mounted repository.
	build := r.cmd([]string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + r.arch}, nil,
		"go", "build", "-trimpath", "-buildvcs=false", "-o", r.probe, "./test/containers/probe")
	if build.err != nil {
		t.Fatal(build.err)
	}
	// Under a restrictive umask such as 077, `go build` writes 0700; UID 10001 needs 0755 to run
	// the bind-mounted /probe inside the container.
	if err := os.Chmod(r.probe, 0o755); err != nil {
		t.Fatal(err)
	}
}

func (r *run) imageRef() string { return r.image + ":" + r.tag }

// checkImage: the image runs as 10001, has no shell, and its only program is the
// binary, owned by root and not writable.
func (r *run) checkImage(t *testing.T) {
	res := r.cmd(nil, nil, "docker", "image", "inspect", "--format", "{{json .Config}}", r.imageRef())
	if res.err != nil {
		t.Fatal(res.err)
	}
	var cfg struct {
		User        string       `json:"User"`
		Entrypoint  []string     `json:"Entrypoint"`
		Healthcheck *healthcheck `json:"Healthcheck"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.User != serviceUser {
		t.Errorf("image Config.User = %q, want %q", cfg.User, serviceUser)
	}
	var health []string
	if cfg.Healthcheck != nil {
		health = cfg.Healthcheck.Test
	}
	for _, p := range healthcheckProblems("image", cfg.Healthcheck) {
		t.Error(p)
	}

	name := r.project + "-export"
	if res := r.ownContainer("create", "--name", name, r.imageRef()); res.err != nil {
		t.Fatal(res.err)
	}
	defer func() { _ = r.cmdCtx(context.Background(), nil, nil, "docker", "rm", "-f", "-v", name) }()
	var tarball bytes.Buffer
	if res := r.cmd(nil, &tarball, "docker", "export", name); res.err != nil {
		t.Fatal(res.err)
	}
	entries, err := readTar(&tarball)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range imageProblems(entries) {
		t.Error(p)
	}
	if !t.Failed() {
		var files []string
		for _, e := range entries {
			if e.regular && e.size > 0 {
				files = append(files, "/"+e.name)
			}
		}
		t.Logf("image: user %s, health check %q (%s), no shell, files %s; the binary is 0555 and owned by root", cfg.User,
			health, specHealthTiming, strings.Join(files, " "))
	}
}

// checkConfigCheck: the variables of .env, which only Compose reads, do not make the
// server refuse the environment.
func (r *run) checkConfigCheck(t *testing.T) {
	res := r.ownContainer("run", "--rm", "--network", "none",
		"--env-file", filepath.Join(r.root, ".env"), r.imageRef(), "config", "check")
	out := res.stdout + res.stderr
	if res.err != nil {
		t.Fatalf("udns-server config check with --env-file .env failed: %v\n%s", res.err, out)
	}
	for k := range r.dotenv {
		if strings.Contains(out, k) {
			t.Errorf("udns-server config check mentions %s of .env:\n%s", k, out)
		}
	}
	if !t.Failed() {
		t.Log("udns-server config check with --env-file .env: no unknown variable")
	}
}

// --- Running group -------------------------------------------------------------------------------

// up starts the group and waits until the three servers are healthy, each within
// healthyWithin of its start.
func (r *run) up(t *testing.T) {
	r.watchEvents(t)
	start := time.Now()
	if res := r.compose("up", "-d", "--no-build", "--pull", "never"); res.err != nil {
		t.Fatal(res.err)
	}
	ids := r.compose("ps", "-a", "-q")
	if ids.err != nil {
		t.Fatal(ids.err)
	}
	for _, id := range strings.Fields(ids.stdout) {
		c := r.inspect(t, id)
		r.containers[c.Config.Labels["com.docker.compose.service"]] = id
	}
	if len(r.containers) < 3 {
		t.Fatalf("docker compose ps lists %d containers, want three", len(r.containers))
	}

	deadline := time.Now().Add(healthyWithin + 15*time.Second)
	for _, svc := range sortedKeys(r.containers) {
		for {
			c := r.inspect(t, r.containers[svc])
			status := ""
			if c.State.Health != nil {
				status = c.State.Health.Status
			}
			if status == "healthy" {
				break
			}
			if !c.State.Running || time.Now().After(deadline) {
				t.Fatalf("%s is %q (running %v) %s after docker compose up; logs:\n%s", svc, status,
					c.State.Running, time.Since(start).Round(time.Second), r.logs(r.containers[svc]))
			}
			select {
			case <-r.ctx.Done():
				t.Fatal(r.ctx.Err())
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	for _, svc := range sortedKeys(r.containers) {
		started, ok1 := r.awaitEvent(r.containers[svc], "start", nil)
		healthy, ok2 := r.awaitEvent(r.containers[svc], "health_status: healthy", nil)
		if !ok1 || !ok2 {
			t.Errorf("%s: no start or healthy event from Docker", svc)
			continue
		}
		d := healthy.Sub(started)
		if d > healthyWithin {
			t.Errorf("%s became healthy %s after it started, over %s", svc, d.Round(time.Millisecond), healthyWithin)
		} else {
			t.Logf("%s: healthy %s after it started", svc, d.Round(time.Millisecond))
		}
	}
	t.Logf("group up and healthy in %s (each server waits for the ones before it)", time.Since(start).Round(time.Second))
}

// checkInspect: each running container has the limits and options in its HostConfig.
func (r *run) checkInspect(t *testing.T) {
	for _, svc := range sortedKeys(r.containers) {
		c := r.inspect(t, r.containers[svc])
		for _, p := range inspectProblems(c, r.limits) {
			t.Errorf("%s: %s", svc, p)
		}
		if !t.Failed() {
			t.Logf("%s: HostConfig has the limits of specs/003, user %s, read-only root, cap_drop ALL, "+
				"no-new-privileges, ipc none, tmpfs, log driver; health check %q (%s); ports %s", svc, c.Config.User,
				c.Config.Healthcheck.Test, specHealthTiming, publishedPorts(c))
		}
	}
}

// checkProcess: seen from a helper container in the PID namespace of each server, the
// process runs as 10001, without capabilities, with no_new_privs and a read-only root.
func (r *run) checkProcess(t *testing.T) {
	for _, svc := range sortedKeys(r.containers) {
		res := r.ownContainer("run", "--rm", "--name", r.project+"-proc-"+svc,
			"--pid", "container:"+r.containers[svc], "--network", "none", "--user", serviceUser, "--read-only",
			"--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
			"-v", r.probe+":/probe:ro", "--entrypoint", "/probe", r.imageRef(), "proc", "1")
		if res.err != nil {
			t.Fatal(res.err)
		}
		recs, err := decodeRecords(res.stdout)
		if err != nil {
			t.Fatal(err)
		}
		problems := processProblems(recs, r.limits)
		if cmd := find(recs, "cmdline", "/proc/1"); !strings.Contains(cmd.Value, "udns-server") {
			problems = append(problems, fmt.Sprintf("PID 1 is %q, not udns-server", cmd.Value))
		}
		for _, p := range problems {
			t.Errorf("%s, PID 1: %s", svc, p)
		}
		if len(problems) == 0 {
			t.Logf("%s, PID 1 (%s): Uid and Gid 10001, CapEff, CapPrm and CapBnd 0, NoNewPrivs 1, root mounted ro, "+
				"open files %s", svc, find(recs, "cmdline", "/proc/1").Value, find(recs, "limit", "nofile").Value)
		}
	}
}

// checkProbe runs the probe as the service udns2, with its options, in the network of the
// group: where it can write and execute, what it reads and resolves, and its limits.
func (r *run) checkProbe(t *testing.T) {
	svc := "udns2"
	var peers []string
	for _, s := range sortedKeys(r.containers) {
		if s != svc {
			peers = append(peers, s)
		}
	}
	args := append([]string{"run", "--rm", "--no-deps", "--pull", "never", "-T", "--name", r.project + "-probe",
		"-v", r.probe + ":/probe:ro", "--entrypoint", "/probe", svc, "scan"}, peers...)
	res := r.compose(args...)
	if res.err != nil {
		t.Fatal(res.err)
	}
	recs, err := decodeRecords(res.stdout)
	if err != nil {
		t.Fatal(err)
	}
	problems := probeProblems(recs, peers, r.limits, r.cgroup2)
	for _, p := range problems {
		t.Errorf("probe as %s: %s", svc, p)
	}
	t.Logf("probe as %s, with the options of the service:\n%s", svc, summarize(recs, r.cgroup2))
}

// checkStarted: each server wrote the line "started", with the configuration file it
// read, to the standard output and to /data/logs/service.log (exit criterion of F0).
func (r *run) checkStarted(t *testing.T) {
	for _, svc := range sortedKeys(r.containers) {
		id := r.containers[svc]
		stdout := r.cmd(nil, nil, "docker", "logs", id)
		if stdout.err != nil {
			t.Fatal(stdout.err)
		}
		if line, ok := startedLine(stdout.stdout); ok {
			t.Logf("%s, standard output: %s", svc, line)
		} else {
			t.Errorf("%s: no line \"started\" with config /data/config.yaml on the standard output:\n%s", svc,
				stdout.stdout+stdout.stderr)
		}
		var found string
		var lastErr error
		for i := 0; i < 40 && found == ""; i++ {
			content, err := r.copyOut(id, "/data/logs/service.log")
			lastErr = err
			if err == nil {
				if line, ok := startedLine(content); ok {
					found = line
					break
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
		if found == "" {
			t.Errorf("%s: no line \"started\" with config /data/config.yaml in /data/logs/service.log (%v)", svc, lastErr)
		} else {
			t.Logf("%s, /data/logs/service.log: %s", svc, found)
		}
	}
}

// checkStop: docker compose stop ends each server with SIGTERM, within stopWithin, with
// exit code 0 and no SIGKILL.
func (r *run) checkStop(t *testing.T) {
	start := time.Now()
	if res := r.compose("stop"); res.err != nil {
		t.Fatal(res.err)
	}
	total := time.Since(start)
	for _, svc := range sortedKeys(r.containers) {
		id := r.containers[svc]
		c := r.inspect(t, id)
		term, ok1 := r.awaitEvent(id, "kill", map[string]string{"signal": "15"})
		died, ok2 := r.awaitEvent(id, "die", nil)
		_, killed := r.eventTime(id, "kill", map[string]string{"signal": "9"})
		switch {
		case !ok1 || !ok2:
			t.Errorf("%s: no SIGTERM or exit event from Docker", svc)
		case killed:
			t.Errorf("%s: Docker sent SIGKILL: the server did not stop within the grace period", svc)
		case c.State.ExitCode != 0 || c.State.OOMKilled:
			t.Errorf("%s: exit code %d (OOM killed %v), want 0", svc, c.State.ExitCode, c.State.OOMKilled)
		case died.Sub(term) >= stopWithin:
			t.Errorf("%s stopped %s after SIGTERM, want less than %s", svc, died.Sub(term).Round(time.Millisecond), stopWithin)
		default:
			t.Logf("%s: stopped %s after SIGTERM, exit code 0", svc, died.Sub(term).Round(time.Millisecond))
		}
	}
	t.Logf("docker compose stop took %s for the group", total.Round(time.Millisecond))
}

// --- Docker helpers --------------------------------------------------------------------------------

// container is the part of `docker inspect` that the test reads.
type container struct {
	Config struct {
		User        string            `json:"User"`
		Labels      map[string]string `json:"Labels"`
		Healthcheck *healthcheck      `json:"Healthcheck"`
	} `json:"Config"`
	State struct {
		Running   bool `json:"Running"`
		ExitCode  int  `json:"ExitCode"`
		OOMKilled bool `json:"OOMKilled"`
		Health    *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	HostConfig      hostConfig `json:"HostConfig"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

type hostConfig struct {
	NanoCPUs       int64             `json:"NanoCpus"`
	Memory         int64             `json:"Memory"`
	MemorySwap     int64             `json:"MemorySwap"`
	PidsLimit      *int64            `json:"PidsLimit"`
	Ulimits        []ulimit          `json:"Ulimits"`
	ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
	CapDrop        []string          `json:"CapDrop"`
	CapAdd         []string          `json:"CapAdd"`
	Privileged     bool              `json:"Privileged"`
	SecurityOpt    []string          `json:"SecurityOpt"`
	Tmpfs          map[string]string `json:"Tmpfs"`
	IpcMode        string            `json:"IpcMode"`
	PidMode        string            `json:"PidMode"`
	NetworkMode    string            `json:"NetworkMode"`
	LogConfig      struct {
		Type   string            `json:"Type"`
		Config map[string]string `json:"Config"`
	} `json:"LogConfig"`
	PortBindings map[string][]struct {
		HostIP   string `json:"HostIp"`
		HostPort string `json:"HostPort"`
	} `json:"PortBindings"`
}

type ulimit struct {
	Name string `json:"Name"`
	Soft int64  `json:"Soft"`
	Hard int64  `json:"Hard"`
}

func (r *run) inspect(t *testing.T, id string) container {
	t.Helper()
	res := r.cmd(nil, nil, "docker", "inspect", "--type", "container", id)
	if res.err != nil {
		t.Fatal(res.err)
	}
	var cs []container
	if err := json.Unmarshal([]byte(res.stdout), &cs); err != nil || len(cs) != 1 {
		t.Fatalf("docker inspect %s: %v", id, err)
	}
	return cs[0]
}

func (r *run) logs(id string) string {
	res := r.cmdCtx(context.Background(), nil, nil, "docker", "logs", "--tail", "40", id)
	return res.stdout + res.stderr
}

// copyOut returns the content of a file of a container, read with docker cp.
func (r *run) copyOut(id, path string) (string, error) {
	var buf bytes.Buffer
	if res := r.cmd(nil, &buf, "docker", "cp", id+":"+path, "-"); res.err != nil {
		return "", res.err
	}
	return tarFile(&buf)
}

// event is one line of `docker events --format '{{json .}}'`.
type event struct {
	Action string `json:"Action"`
	Actor  struct {
		ID         string            `json:"ID"`
		Attributes map[string]string `json:"Attributes"`
	} `json:"Actor"`
	TimeNano int64 `json:"timeNano"`
}

// watchEvents records the container events of the project until the run ends.
func (r *run) watchEvents(t *testing.T) {
	t.Helper()
	c := exec.CommandContext(r.ctx, "docker", "events", "--format", "{{json .}}", //nolint:gosec // G204: fixed program, filters built by the test
		"--filter", "type=container", "--filter", "label=com.docker.compose.project="+r.project)
	c.Env = cmdEnv(nil)
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	r.watched = make(chan struct{})
	go func() {
		defer close(r.watched)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		close(ready)
		for sc.Scan() {
			var e event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				r.mu.Lock()
				r.events = append(r.events, e)
				r.mu.Unlock()
			}
		}
		_ = c.Wait()
	}()
	<-ready
	// docker events subscribes asynchronously; give it a moment before the first event.
	time.Sleep(500 * time.Millisecond)
}

// awaitEvent is eventTime, waiting up to 3 seconds for the event, which Docker may deliver
// after the command that caused it returns.
func (r *run) awaitEvent(id, action string, attrs map[string]string) (time.Time, bool) {
	deadline := time.Now().Add(3 * time.Second)
	for {
		if at, ok := r.eventTime(id, action, attrs); ok || time.Now().After(deadline) {
			return at, ok
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// eventTime returns the time of the first event of the container with the given action
// and attributes.
func (r *run) eventTime(id, action string, attrs map[string]string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
next:
	for _, e := range r.events {
		if e.Actor.ID != id || e.Action != action {
			continue
		}
		for k, v := range attrs {
			if e.Actor.Attributes[k] != v {
				continue next
			}
		}
		return time.Unix(0, e.TimeNano), true
	}
	return time.Time{}, false
}

// cleanup removes everything the run created, with a context of its own, so that it runs
// after a failure, a timeout or Ctrl-C. What it cannot remove fails the test.
func (r *run) cleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	do := func(extra []string, args ...string) result { return r.cmdCtx(ctx, extra, nil, "docker", args...) }
	lines := func(res result) []string { return strings.Fields(res.stdout) }

	if res := do(r.composeEnv(), "compose", "-p", r.project, "down", "--volumes", "--remove-orphans",
		"--rmi", "all", "--timeout", "10"); res.err != nil {
		t.Logf("cleanup: %v", res.err)
	}
	projectLabel, runLabel := "label=com.docker.compose.project="+r.project, "label="+r.label
	for _, filter := range []string{projectLabel, runLabel} {
		if ids := lines(do(nil, "ps", "-a", "-q", "--filter", filter)); len(ids) > 0 {
			_ = do(nil, append([]string{"rm", "-f", "-v"}, ids...)...)
		}
	}
	if ids := lines(do(nil, "volume", "ls", "-q", "--filter", projectLabel)); len(ids) > 0 {
		_ = do(nil, append([]string{"volume", "rm", "-f"}, ids...)...)
	}
	// Every container is gone, and its anonymous volume should have gone with it: a volume still
	// here was left by the test. It fails the run, and is removed all the same. After Ctrl-C,
	// Docker may still be removing a container of `docker run --rm`: it gets a moment to finish.
	orphans := func() result { return do(nil, "volume", "ls", "-q", "--filter", runLabel) }
	res := orphans()
	for i := 0; i < 12 && res.err == nil && len(lines(res)) > 0; i++ {
		time.Sleep(250 * time.Millisecond)
		res = orphans()
	}
	if res.err != nil {
		t.Errorf("cleanup: the volumes of the run are unknown: %v", res.err)
	}
	if ids := lines(res); len(ids) > 0 {
		t.Errorf("the test removed a container without its anonymous volume (docker rm without -v?); "+
			"the cleanup removes what was left: volume %s", strings.Join(ids, ", volume "))
		_ = do(nil, append([]string{"volume", "rm", "-f"}, ids...)...)
	}
	if ids := lines(do(nil, "network", "ls", "-q", "--filter", projectLabel)); len(ids) > 0 {
		_ = do(nil, append([]string{"network", "rm"}, ids...)...)
	}
	for _, img := range []string{r.imageRef(), r.source} {
		if do(nil, "image", "inspect", img).err == nil {
			if res := do(nil, "image", "rm", "-f", img); res.err != nil {
				t.Logf("cleanup: %v", res.err)
			}
		}
	}
	for _, dir := range []string{r.tmp, r.shared} {
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}
	// .cache/containers holds the folders of the runs; removed when no other run uses it.
	parent := filepath.Dir(r.shared)
	_ = os.Remove(parent)

	// What is left fails the test.
	var left []string
	for _, filter := range []string{projectLabel, runLabel} {
		left = append(left, prefixed("container ", lines(do(nil, "ps", "-a", "-q", "--filter", filter)))...)
		left = append(left, prefixed("volume ", lines(do(nil, "volume", "ls", "-q", "--filter", filter)))...)
	}
	left = append(left, prefixed("network ", lines(do(nil, "network", "ls", "-q", "--filter", projectLabel)))...)
	for _, img := range []string{r.imageRef(), r.source} {
		if do(nil, "image", "inspect", img).err == nil {
			left = append(left, "image "+img)
		}
	}
	for _, dir := range []string{r.tmp, r.shared} {
		if _, err := os.Stat(dir); err == nil {
			left = append(left, "folder "+dir)
		}
	}
	if entries, err := os.ReadDir(parent); err == nil && len(entries) == 0 {
		left = append(left, "empty folder "+parent)
	}
	if len(left) > 0 {
		t.Errorf("cleanup left: %s", strings.Join(left, ", "))
	} else {
		t.Logf("cleanup: removed the containers, network, volumes, images and files of %s", r.project)
	}
}

func prefixed(prefix string, items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = prefix + s
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
