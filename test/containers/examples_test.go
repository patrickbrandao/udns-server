package containers

// Validation of the production Compose examples (deploy/examples/{direct,traefik,host-network}/)
// and the host systemd unit (deploy/systemd/udns-server.service) against specs/003 and D-0053
// (task 192). Pure check helpers live here so examples_unit_test.go proves them in `make check`
// without Docker, while TestContainers runs `docker compose config` against every example.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/config"
)

const udnsImagePrefix = "tmsoftbrasil/udns-server:"

// productionExample describes one directory under deploy/examples/.
type productionExample struct {
	name             string
	services         []string // sorted list of expected services
	udnsService      string
	hasTraefik       bool
	allowHostNetwork bool
	requiredSecrets  []string
	extraRequired    []string // non-secret required vars needed when rendering without .env.example
}

var productionExamples = []productionExample{
	{
		name:            "direct",
		services:        []string{"udns"},
		udnsService:     "udns",
		requiredSecrets: []string{"UDNS_SYNC_GROUP_SECRET", "UDNS_BACKUP_KEY"},
		extraRequired:   []string{"UDNS_SERVER_NAME=ns1.example.net"},
	},
	{
		name:            "traefik",
		services:        []string{"traefik", "udns"},
		udnsService:     "udns",
		hasTraefik:      true,
		requiredSecrets: []string{"UDNS_SYNC_GROUP_SECRET", "UDNS_BACKUP_KEY"},
		extraRequired:   []string{"UDNS_SERVER_NAME=ns1.example.net", "ACME_EMAIL=ops@example.net"},
	},
	{
		name:             "host-network",
		services:         []string{"udns"},
		udnsService:      "udns",
		allowHostNetwork: true,
		requiredSecrets:  []string{"UDNS_SYNC_GROUP_SECRET", "UDNS_BACKUP_KEY"},
		extraRequired:    []string{"UDNS_SERVER_NAME=ns1.example.net"},
	},
}

// exampleSysctls are the IPC sysctls that zero System V IPC in the private IPC namespace (D-0053).
var exampleSysctls = map[string]string{
	"kernel.shmmax": "0",
	"kernel.shmall": "0",
	"kernel.shmmni": "0",
	"kernel.msgmax": "0",
	"kernel.msgmnb": "0",
	"kernel.msgmni": "0",
	"kernel.sem":    "0 0 0 0",
}

// systemdServiceDirectives are the exact directives required in [Service] of
// deploy/systemd/udns-server.service (specs/003:52-57, task 192).
var systemdServiceDirectives = []struct {
	key  string
	want string
}{
	{"Type", "notify"},
	{"User", "udns"},
	{"Group", "udns"},
	{"AmbientCapabilities", "CAP_NET_BIND_SERVICE"},
	{"CapabilityBoundingSet", "CAP_NET_BIND_SERVICE"},
	{"NoNewPrivileges", "yes"},
	{"ProtectSystem", "strict"},
	{"ReadWritePaths", "/var/lib/udns/server"},
	{"ReadOnlyPaths", "/etc/udns/server"},
	{"MemoryMax", "256M"},
	{"MemorySwapMax", "0"},
	{"TasksMax", "256"},
	{"LimitNOFILE", "4096:8192"},
	{"Restart", "on-failure"},
	{"ExecStart", "/usr/local/bin/udns-server serve --config /etc/udns/server/config.yaml"},
}

// --- Pure checks (also tested in examples_unit_test.go without Docker) ------------------------

// unknownUDNSVars checks every name with the UDNS_ prefix against the real binary schema in
// internal/config (D-0053: non-binary Compose variables must use CONTAINER_* or similar, never
// UDNS_*).
func unknownUDNSVars(names []string) []string {
	var envList []string
	envMap := map[string]string{}
	for _, name := range names {
		if !strings.HasPrefix(name, "UDNS_") {
			continue
		}
		envList = append(envList, name+"=")
		envMap[name] = ""
	}
	if len(envList) == 0 {
		return nil
	}
	_, err := config.Load(config.Options{
		Profile:   config.ProfileContainer,
		LookupEnv: func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		Environ:   func() []string { return envList },
		Hostname:  func() (string, error) { return "test-host", nil },
	})
	if err == nil {
		return nil
	}
	var cfgErr *config.Error
	if !errors.As(err, &cfgErr) {
		return []string{err.Error()}
	}
	var unknown []string
	for _, prob := range cfgErr.Problems {
		if strings.Contains(prob.Message, "unknown variable") ||
			strings.Contains(prob.Message, "starts with UDNS_") ||
			strings.Contains(prob.Message, "variables whose names start with UDNS_") {
			if prob.Where != "" {
				unknown = append(unknown, prob.Where)
			} else {
				unknown = append(unknown, prob.Message)
			}
		}
	}
	sort.Strings(unknown)
	return unknown
}

// exampleEnvFileProblems checks a production .env.example:
//   - no secret variable has a value (specs/003);
//   - every UDNS_* variable belongs to the binary configuration contract (D-0053);
//   - the container limit defaults match specLimits.
func exampleEnvFileProblems(content string, hasTraefik bool) []string {
	env := parseDotenv(content)
	var p []string
	keys := sortedKeys(env)
	for _, k := range keys {
		if secretName(k) && env[k] != "" {
			p = append(p, fmt.Sprintf("%s has a value; secrets must never be set in .env.example (specs/003)", k))
		}
	}
	for _, u := range unknownUDNSVars(keys) {
		p = append(p, fmt.Sprintf("%s is not a binary configuration variable; use CONTAINER_* (never UDNS_*) for Compose settings (D-0053)", u))
	}

	prefixes := []string{"CONTAINER"}
	if hasTraefik {
		prefixes = append(prefixes, "TRAEFIK")
	}
	for _, prefix := range prefixes {
		p = append(p, checkEnvLimitTriple(env, prefix, specLimits)...)
	}
	return p
}

func checkEnvLimitTriple(env map[string]string, prefix string, want limits) []string {
	var p []string
	cpuKey := prefix + "_CPUS"
	memKey := prefix + "_MEM_LIMIT"
	pidKey := prefix + "_PIDS_LIMIT"

	if raw, ok := env[cpuKey]; !ok {
		p = append(p, fmt.Sprintf("%s is missing", cpuKey))
	} else if cpus, err := strconv.ParseFloat(raw, 64); err != nil || int64(math.Round(cpus*1e9)) != want.nanoCPUs {
		p = append(p, fmt.Sprintf("%s = %q, want %s (specs/003)", cpuKey, raw, want.cpus))
	}

	if raw, ok := env[memKey]; !ok {
		p = append(p, fmt.Sprintf("%s is missing", memKey))
	} else if mem, err := parseBytes(raw); err != nil || mem != want.memory {
		p = append(p, fmt.Sprintf("%s = %q, want 256m (specs/003)", memKey, raw))
	}

	if raw, ok := env[pidKey]; !ok {
		p = append(p, fmt.Sprintf("%s is missing", pidKey))
	} else if pids, err := strconv.ParseInt(raw, 10, 64); err != nil || pids != want.pids {
		p = append(p, fmt.Sprintf("%s = %q, want %d (specs/003)", pidKey, raw, want.pids))
	}
	return p
}

// exampleComposeNoInterpolateProblems checks the output of
// `docker compose config --no-interpolate --format json` for a production example:
//   - expected services are present;
//   - every secret variable in any service uses ${VAR:?message} with no default or literal;
//   - every required secret of ex is required on ex.udnsService;
//   - every UDNS_* variable in ex.udnsService environment belongs to internal/config.
func exampleComposeNoInterpolateProblems(rawJSON string, ex productionExample) []string {
	var raw struct {
		Services map[string]struct {
			Environment map[string]*string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &raw); err != nil {
		return []string{fmt.Sprintf("decode --no-interpolate JSON: %v", err)}
	}
	var p []string
	gotServices := sortedKeys(raw.Services)
	if !slices.Equal(gotServices, ex.services) {
		p = append(p, fmt.Sprintf("services = %v, want %v", gotServices, ex.services))
	}

	requiredOnUDNS := map[string]bool{}
	for _, svcName := range gotServices {
		envMap := raw.Services[svcName].Environment
		envKeys := sortedKeys(envMap)
		for _, k := range envKeys {
			if !secretName(k) {
				continue
			}
			v := envMap[k]
			if v == nil {
				p = append(p, fmt.Sprintf("service %s: %s is passed without ${%s:?message} (specs/003)", svcName, k, k))
				continue
			}
			ref, ok := requiredRef(*v)
			if !ok {
				p = append(p, fmt.Sprintf("service %s: %s = %q; a secret must be ${VAR:?message} with no default or literal (specs/003)", svcName, k, *v))
				continue
			}
			if svcName == ex.udnsService {
				requiredOnUDNS[ref] = true
			}
		}
		if svcName == ex.udnsService {
			for _, u := range unknownUDNSVars(envKeys) {
				p = append(p, fmt.Sprintf("service %s: environment variable %s is not recognized by udns-server (D-0053)", svcName, u))
			}
		}
	}
	for _, secret := range ex.requiredSecrets {
		if !requiredOnUDNS[secret] {
			p = append(p, fmt.Sprintf("service %s: missing required secret %s as ${%s:?message}", ex.udnsService, secret, secret))
		}
	}
	return p
}

// exampleServiceLimitsProblems checks the mandatory resource limits and logging required on
// EVERY service of a production Compose example (including reverse proxies such as traefik)
// per specs/003:161 and task 192.
func exampleServiceLimitsProblems(svc map[string]any, l limits) []string {
	var p []string
	if cpus, err := strconv.ParseFloat(str(svc["cpus"]), 64); err != nil || int64(math.Round(cpus*1e9)) != l.nanoCPUs {
		p = append(p, fmt.Sprintf("cpus = %q, want %s (specs/003)", str(svc["cpus"]), l.cpus))
	}

	memRaw := str(svc["mem_limit"])
	mem, memErr := strconv.ParseInt(memRaw, 10, 64)
	if memErr != nil || mem != l.memory {
		p = append(p, fmt.Sprintf("mem_limit = %q, want %d (specs/003)", memRaw, l.memory))
	}

	swapRaw := str(svc["memswap_limit"])
	swap, swapErr := strconv.ParseInt(swapRaw, 10, 64)
	if swapErr != nil || swap <= 0 || (memErr == nil && swap != mem) || swap != l.memory {
		p = append(p, fmt.Sprintf("memswap_limit = %q, want %d equal to mem_limit (no swap, specs/003)", swapRaw, l.memory))
	}

	pidsRaw := str(svc["pids_limit"])
	if pids, err := strconv.ParseInt(pidsRaw, 10, 64); err != nil || pids != l.pids {
		p = append(p, fmt.Sprintf("pids_limit = %q, want %d (specs/003)", pidsRaw, l.pids))
	}

	ulimits, _ := svc["ulimits"].(map[string]any)
	nofile, _ := ulimits["nofile"].(map[string]any)
	if str(nofile["soft"]) != strconv.FormatInt(l.nofileSoft, 10) || str(nofile["hard"]) != strconv.FormatInt(l.nofileHard, 10) {
		p = append(p, fmt.Sprintf("ulimits.nofile = %v, want soft %d and hard %d (specs/003)", ulimits["nofile"], l.nofileSoft, l.nofileHard))
	}

	logging, _ := svc["logging"].(map[string]any)
	opts, _ := logging["options"].(map[string]any)
	if str(logging["driver"]) != logDriver || str(opts["max-size"]) != logMaxSize || str(opts["max-file"]) != logMaxFile {
		p = append(p, fmt.Sprintf("logging = %v, want driver %s with max-size %s and max-file %s (specs/003)",
			svc["logging"], logDriver, logMaxSize, logMaxFile))
	}
	return p
}

// isZeroUlimit reports whether a rendered Compose JSON ulimit value represents zero
// (either scalar 0/"0", an empty object {} emitted by Compose v2 for 0, or {"soft":0,"hard":0}).
func isZeroUlimit(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if (k != "soft" && k != "hard") || str(val) != "0" {
				return false
			}
		}
		return true
	default:
		return str(v) == "0"
	}
}

// isLoopbackMetricsListen reports whether addr is strictly a loopback IP on port 2055
// (such as 127.0.0.1:2055 or [::1]:2055), never a wildcard (:2055, 0.0.0.0:2055, [::]:2055).
func isLoopbackMetricsListen(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "2055" || host == "" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// exampleUdnsProblems checks the udns-server container hardening requirements in a production
// Compose example (specs/003:59-73, task 192).
func exampleUdnsProblems(svc map[string]any, allowHostNetwork bool) []string {
	var p []string
	img := str(svc["image"])
	if tag, ok := strings.CutPrefix(img, udnsImagePrefix); !ok || tag == "" || strings.ContainsAny(tag, " \t/") {
		p = append(p, fmt.Sprintf("image = %q, want %s<tag> (specs/003)", img, udnsImagePrefix))
	}
	eq := func(key, want string) {
		if got := str(svc[key]); got != want {
			p = append(p, fmt.Sprintf("%s = %q, want %q", key, got, want))
		}
	}
	eq("read_only", "true")
	eq("user", serviceUser)
	eq("ipc", "none")

	ulimits, _ := svc["ulimits"].(map[string]any)
	if mq, ok := ulimits["msgqueue"]; !ok || !isZeroUlimit(mq) {
		p = append(p, fmt.Sprintf("ulimits.msgqueue = %v, want 0 (D-0053)", ulimits["msgqueue"]))
	}

	if drop := strList(svc["cap_drop"]); len(drop) != 1 || drop[0] != "ALL" {
		p = append(p, fmt.Sprintf("cap_drop = %v, want [ALL]", drop))
	}
	if add := strList(svc["cap_add"]); len(add) > 0 {
		p = append(p, fmt.Sprintf("cap_add = %v, want none", add))
	}
	if str(svc["privileged"]) == "true" {
		p = append(p, "privileged is set")
	}
	for _, key := range []string{"pid", "userns_mode"} {
		if str(svc[key]) == "host" {
			p = append(p, key+" is host")
		}
	}
	netMode := str(svc["network_mode"])
	if allowHostNetwork {
		if netMode != "host" {
			p = append(p, fmt.Sprintf("network_mode = %q, want %q for host-network example", netMode, "host"))
		}
	} else if netMode == "host" {
		p = append(p, "network_mode is host")
	}

	if !contains(strList(svc["security_opt"]), "no-new-privileges:true") {
		p = append(p, fmt.Sprintf("security_opt = %v, want no-new-privileges:true", strList(svc["security_opt"])))
	}

	tmpfs := map[string]string{}
	for _, e := range strList(svc["tmpfs"]) {
		dir, opts, _ := strings.Cut(e, ":")
		tmpfs[dir] = opts
	}
	for _, dir := range []string{"/run", "/tmp"} {
		if opts, ok := tmpfs[dir]; !ok || !hasAll(opts, "noexec", "nosuid", "nodev") {
			p = append(p, fmt.Sprintf("tmpfs %s = %q, want noexec,nosuid,nodev", dir, opts))
		}
	}
	if opts, ok := tmpfs["/dev/mqueue"]; !ok || !hasAll(opts, "ro", "noexec", "nosuid", "nodev") {
		p = append(p, fmt.Sprintf("tmpfs /dev/mqueue = %q, want ro,noexec,nosuid,nodev (D-0053)", opts))
	}
	for _, dir := range sortedKeys(tmpfs) {
		switch dir {
		case "/run", "/tmp", "/dev/mqueue":
		default:
			p = append(p, fmt.Sprintf("unexpected tmpfs mount %s; only /run, /tmp and read-only /dev/mqueue are allowed", dir))
		}
	}

	sysctls, _ := svc["sysctls"].(map[string]any)
	for _, k := range sortedKeys(exampleSysctls) {
		if got := str(sysctls[k]); got != exampleSysctls[k] {
			p = append(p, fmt.Sprintf("sysctls[%s] = %q, want %q (D-0053)", k, got, exampleSysctls[k]))
		}
	}

	// Write access must be restricted to /data only (specs/003:68).
	vols, _ := svc["volumes"].([]any)
	writableData := 0
	for _, e := range vols {
		vol, ok := e.(map[string]any)
		if !ok {
			p = append(p, fmt.Sprintf("unexpected volume entry %v", e))
			continue
		}
		target := str(vol["target"])
		ro := str(vol["read_only"]) == "true"
		if target == "/data" {
			if ro {
				p = append(p, "volume /data is read_only; /data must be writable for database and config")
			} else {
				writableData++
			}
			continue
		}
		if !ro {
			p = append(p, fmt.Sprintf("writable volume mounted at %q; writes are restricted to /data (specs/003)", target))
		}
	}
	if writableData != 1 {
		p = append(p, fmt.Sprintf("found %d writable /data volumes, want exactly 1 (specs/003)", writableData))
	}

	// Do not disable or weaken the image healthcheck.
	if hc, ok := svc["healthcheck"].(map[string]any); ok {
		if str(hc["disable"]) == "true" {
			p = append(p, "healthcheck is disabled; want the health check of specs/003")
		} else {
			if _, set := hc["test"]; set {
				p = append(p, healthProblems("Compose", strList(hc["test"]))...)
			}
			p = append(p, composeHealthTimingProblems(hc)...)
		}
	}

	// Metrics port 2055, when published, must bind to 127.0.0.1 only (specs/003:28).
	// In host-network mode there are no published port mappings, so UDNS_METRICS_LISTEN itself
	// must bind strictly to loopback (127.0.0.1:2055 or [::1]:2055).
	if allowHostNetwork {
		envRaw, _ := svc["environment"].(map[string]any)
		metricsListen := str(envRaw["UDNS_METRICS_LISTEN"])
		if !isLoopbackMetricsListen(metricsListen) {
			p = append(p, fmt.Sprintf("UDNS_METRICS_LISTEN = %q in host-network mode, want loopback 127.0.0.1:2055 or [::1]:2055 (specs/003)", metricsListen))
		}
	}
	ports, _ := svc["ports"].([]any)
	for _, e := range ports {
		port, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if str(port["target"]) == "2055" && str(port["host_ip"]) != bindAddress {
			p = append(p, fmt.Sprintf("metrics port 2055 is published on %q, want %s only (specs/003)", str(port["host_ip"]), bindAddress))
		}
	}
	return p
}

// exampleProxyProblems checks hardening requirements for companion internet-facing services
// (such as Traefik) in production Compose examples (specs/003, D-0053): non-root UID 10001,
// read-only root, zero capabilities, no-new-privileges, private IPC namespace with zeroed
// sysctls and read-only /dev/mqueue, and no Docker socket mount or Docker provider.
func exampleProxyProblems(svc map[string]any) []string {
	var p []string
	eq := func(key, want string) {
		if got := str(svc[key]); got != want {
			p = append(p, fmt.Sprintf("%s = %q, want %q", key, got, want))
		}
	}
	eq("read_only", "true")
	eq("user", serviceUser)
	eq("ipc", "none")

	ulimits, _ := svc["ulimits"].(map[string]any)
	if mq, ok := ulimits["msgqueue"]; !ok || !isZeroUlimit(mq) {
		p = append(p, fmt.Sprintf("ulimits.msgqueue = %v, want 0 (D-0053)", ulimits["msgqueue"]))
	}
	if drop := strList(svc["cap_drop"]); len(drop) != 1 || drop[0] != "ALL" {
		p = append(p, fmt.Sprintf("cap_drop = %v, want [ALL]", drop))
	}
	if add := strList(svc["cap_add"]); len(add) > 0 {
		p = append(p, fmt.Sprintf("cap_add = %v, want none", add))
	}
	if str(svc["privileged"]) == "true" {
		p = append(p, "privileged is set")
	}
	if !contains(strList(svc["security_opt"]), "no-new-privileges:true") {
		p = append(p, fmt.Sprintf("security_opt = %v, want no-new-privileges:true", strList(svc["security_opt"])))
	}

	tmpfs := map[string]string{}
	for _, e := range strList(svc["tmpfs"]) {
		dir, opts, _ := strings.Cut(e, ":")
		tmpfs[dir] = opts
	}
	if opts, ok := tmpfs["/tmp"]; !ok || !hasAll(opts, "noexec", "nosuid", "nodev") {
		p = append(p, fmt.Sprintf("tmpfs /tmp = %q, want noexec,nosuid,nodev", opts))
	}
	if opts, ok := tmpfs["/dev/mqueue"]; !ok || !hasAll(opts, "ro", "noexec", "nosuid", "nodev") {
		p = append(p, fmt.Sprintf("tmpfs /dev/mqueue = %q, want ro,noexec,nosuid,nodev (D-0053)", opts))
	}

	sysctls, _ := svc["sysctls"].(map[string]any)
	for _, k := range sortedKeys(exampleSysctls) {
		if got := str(sysctls[k]); got != exampleSysctls[k] {
			p = append(p, fmt.Sprintf("sysctls[%s] = %q, want %q (D-0053)", k, got, exampleSysctls[k]))
		}
	}

	vols, _ := svc["volumes"].([]any)
	for _, e := range vols {
		vol, ok := e.(map[string]any)
		if !ok {
			continue
		}
		src := str(vol["source"])
		target := str(vol["target"])
		if strings.Contains(src, "docker.sock") || strings.Contains(target, "docker.sock") {
			p = append(p, fmt.Sprintf("volume mounts Docker socket (%s -> %s); use static file provider instead", src, target))
		}
	}

	for _, arg := range strList(svc["command"]) {
		if strings.HasPrefix(arg, "--providers.docker") {
			p = append(p, fmt.Sprintf("command enables Docker provider (%s); use static file provider instead", arg))
		}
	}
	return p
}

// parseSystemdUnit parses a systemd unit file into sections[section][key] = []values.
func parseSystemdUnit(content string) map[string]map[string][]string {
	sections := map[string]map[string][]string{}
	section := ""
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			if _, ok := sections[section]; !ok {
				sections[section] = map[string][]string{}
			}
			continue
		}
		if section == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		sections[section][key] = append(sections[section][key], val)
	}
	return sections
}

// systemdUnitProblems validates deploy/systemd/udns-server.service against specs/003:52-57
// and task 192.
func systemdUnitProblems(content string) []string {
	sections := parseSystemdUnit(content)
	var p []string
	if _, ok := sections["Unit"]; !ok {
		p = append(p, "missing [Unit] section")
	}
	svc, ok := sections["Service"]
	if !ok {
		return append(p, "missing [Service] section")
	}
	for _, d := range systemdServiceDirectives {
		vals := svc[d.key]
		switch {
		case len(vals) == 0:
			p = append(p, fmt.Sprintf("[Service] is missing %s=%s", d.key, d.want))
		case len(vals) > 1:
			p = append(p, fmt.Sprintf("[Service] defines %s %d times (%v), want a single %s=%s", d.key, len(vals), vals, d.key, d.want))
		case vals[0] != d.want:
			p = append(p, fmt.Sprintf("[Service] %s=%q, want %q", d.key, vals[0], d.want))
		}
	}
	install, ok := sections["Install"]
	if !ok {
		p = append(p, "missing [Install] section")
	} else if vals := install["WantedBy"]; len(vals) != 1 || vals[0] != "multi-user.target" {
		p = append(p, fmt.Sprintf("[Install] WantedBy=%v, want [multi-user.target]", vals))
	}
	return p
}

// --- TestContainers subtests (run with CHECK_CONTAINERS=1 / `make containers`) ----------------

func (r *run) checkExamples(t *testing.T) {
	for _, ex := range productionExamples {
		t.Run(ex.name, func(t *testing.T) {
			r.checkProductionExample(t, ex)
		})
	}
}

func (r *run) checkProductionExample(t *testing.T, ex productionExample) {
	dir := filepath.Join(r.root, "deploy", "examples", ex.name)
	composeFile := filepath.Join(dir, "docker-compose.yml")
	envExample := filepath.Join(dir, ".env.example")

	// 1. Validate .env.example statically (secrets, UDNS_* contract, default limits).
	envData, err := os.ReadFile(envExample)
	if err != nil {
		t.Fatal(err)
	}
	for _, prob := range exampleEnvFileProblems(string(envData), ex.hasTraefik) {
		t.Errorf("%s/.env.example: %s", ex.name, prob)
	}

	// 2. Inspect uninterpolated Compose config: every secret must use ${VAR:?message}, and
	// every UDNS_* variable must belong to the binary contract.
	noInterp := r.cmd(nil, nil, "docker", "compose", "-f", composeFile, "config", "--no-interpolate", "--format", "json")
	if noInterp.err != nil {
		t.Fatalf("docker compose -f %s config --no-interpolate: %v", composeFile, noInterp.err)
	}
	for _, prob := range exampleComposeNoInterpolateProblems(noInterp.stdout, ex) {
		t.Errorf("%s/docker-compose.yml: %s", ex.name, prob)
	}

	// 3. `docker compose --env-file .env.example -f docker-compose.yml config` must FAIL when
	// required secrets are missing (both all missing and each secret missing individually).
	resAllMissing := r.cmd(nil, nil, "docker", "compose", "--env-file", envExample, "-f", composeFile, "config", "--quiet")
	if resAllMissing.err == nil {
		t.Errorf("%s: docker compose --env-file .env.example config succeeded without secrets; it must fail", ex.name)
	}
	for _, missing := range ex.requiredSecrets {
		var env []string
		for _, other := range ex.requiredSecrets {
			if other != missing {
				env = append(env, other+"="+strings.Repeat("a", 64))
			}
		}
		res := r.cmd(env, nil, "docker", "compose", "--env-file", envExample, "-f", composeFile, "config", "--quiet")
		switch {
		case res.err == nil:
			t.Errorf("%s: docker compose --env-file .env.example config without %s succeeded; it must fail", ex.name, missing)
		case !strings.Contains(res.stderr, missing):
			t.Errorf("%s: docker compose config without %s failed without naming it:\n%s", ex.name, missing, res.stderr)
		default:
			t.Logf("%s: without %s, docker compose config fails and names it", ex.name, missing)
		}
	}

	// 4. Render with .env.example + synthetic test secrets, and also without .env.example
	// (testing the Compose inline defaults), and validate every service.
	syntheticSecrets := make([]string, 0, len(ex.requiredSecrets))
	for _, s := range ex.requiredSecrets {
		syntheticSecrets = append(syntheticSecrets, s+"="+randomHex(t, 32))
	}

	renderCases := []struct {
		label string
		env   []string
		args  []string
	}{
		{
			label: "with-.env.example",
			env:   syntheticSecrets,
			args:  []string{"compose", "--env-file", envExample, "-f", composeFile, "config", "--format", "json"},
		},
		{
			label: "inline-defaults",
			env:   append(slices.Clone(syntheticSecrets), ex.extraRequired...),
			args:  []string{"compose", "-f", composeFile, "config", "--format", "json"},
		},
	}

	for _, rc := range renderCases {
		res := r.cmd(rc.env, nil, "docker", rc.args...)
		if res.err != nil {
			t.Fatalf("%s (%s): docker compose config failed: %v", ex.name, rc.label, res.err)
		}
		services, err := decodeServices(res.stdout)
		if err != nil {
			t.Fatalf("%s (%s): %v", ex.name, rc.label, err)
		}
		gotNames := sortedKeys(services)
		if !slices.Equal(gotNames, ex.services) {
			t.Errorf("%s (%s): services = %v, want %v", ex.name, rc.label, gotNames, ex.services)
		}
		for _, svcName := range gotNames {
			svc := services[svcName]
			for _, prob := range exampleServiceLimitsProblems(svc, specLimits) {
				t.Errorf("%s (%s) service %s: %s", ex.name, rc.label, svcName, prob)
			}
			if svcName == ex.udnsService {
				for _, prob := range exampleUdnsProblems(svc, ex.allowHostNetwork) {
					t.Errorf("%s (%s) service %s: %s", ex.name, rc.label, svcName, prob)
				}
				verifyRenderedUdnsConfig(t, ex.name+"/"+rc.label, svc)
			} else {
				for _, prob := range exampleProxyProblems(svc) {
					t.Errorf("%s (%s) service %s: %s", ex.name, rc.label, svcName, prob)
				}
			}
		}
	}
	if !t.Failed() {
		t.Logf("%s: %d service(s) (%s) validated against specs/003 limits, hardening, secrets and binary env contract",
			ex.name, len(ex.services), strings.Join(ex.services, ", "))
	}
}

// verifyRenderedUdnsConfig proves that the final environment rendered for the udns service is
// accepted by internal/config.Load with zero problems (valid values and zero unknown UDNS_* vars).
func verifyRenderedUdnsConfig(t *testing.T, label string, svc map[string]any) {
	t.Helper()
	envRaw, ok := svc["environment"].(map[string]any)
	if !ok {
		t.Errorf("%s: udns service has no environment map", label)
		return
	}
	envMap := map[string]string{}
	var envList []string
	for _, k := range sortedKeys(envRaw) {
		v := str(envRaw[k])
		envMap[k] = v
		envList = append(envList, k+"="+v)
	}
	emptyCfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(emptyCfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(config.Options{
		Path:      emptyCfg,
		Profile:   config.ProfileContainer,
		LookupEnv: func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		Environ:   func() []string { return envList },
		Hostname:  func() (string, error) { return "test-host", nil },
	}); err != nil {
		t.Errorf("%s: internal/config.Load rejected rendered udns environment: %v", label, err)
	}
}

func (r *run) checkSystemdUnit(t *testing.T) {
	unitPath := filepath.Join(r.root, "deploy", "systemd", "udns-server.service")
	data, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	problems := systemdUnitProblems(string(data))
	for _, prob := range problems {
		t.Errorf("deploy/systemd/udns-server.service: %s", prob)
	}
	if len(problems) == 0 {
		t.Logf("deploy/systemd/udns-server.service: all %d required [Service] directives and sections validated", len(systemdServiceDirectives))
	}
}
