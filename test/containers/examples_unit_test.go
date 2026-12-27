package containers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These unit tests run in `make check` without Docker. They validate the repository's
// deploy/systemd/udns-server.service and deploy/examples/*/.env.example directly, and prove that
// every production Compose and systemd check reports its defect.

func TestSystemdUnit(t *testing.T) {
	unitPath := filepath.Join("..", "..", "deploy", "systemd", "udns-server.service")
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	unit := string(raw)
	if problems := systemdUnitProblems(unit); len(problems) != 0 {
		t.Fatalf("deploy/systemd/udns-server.service has problems:\n%s", strings.Join(problems, "\n"))
	}

	// Each mutation must be caught by systemdUnitProblems.
	cases := []struct {
		name string
		from string
		to   string
		want string
	}{
		{"User=root", "User=udns", "User=root", `User="root", want "udns"`},
		{"Group=root", "Group=udns", "Group=root", `Group="root", want "udns"`},
		{"extra AmbientCapabilities", "AmbientCapabilities=CAP_NET_BIND_SERVICE",
			"AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN", "AmbientCapabilities="},
		{"extra CapabilityBoundingSet", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
			"CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SYS_ADMIN", "CapabilityBoundingSet="},
		{"NoNewPrivileges=no", "NoNewPrivileges=yes", "NoNewPrivileges=no", `NoNewPrivileges="no"`},
		{"ProtectSystem=full", "ProtectSystem=strict", "ProtectSystem=full", `ProtectSystem="full"`},
		{"extra ReadWritePaths", "ReadWritePaths=/var/lib/udns/server",
			"ReadWritePaths=/var/lib/udns/server /etc/udns/server", "ReadWritePaths="},
		{"duplicate ReadWritePaths", "ReadWritePaths=/var/lib/udns/server",
			"ReadWritePaths=/var/lib/udns/server\nReadWritePaths=/tmp", "defines ReadWritePaths 2 times"},
		{"missing ReadOnlyPaths", "ReadOnlyPaths=/etc/udns/server\n", "", "missing ReadOnlyPaths=/etc/udns/server"},
		{"MemoryMax=512M", "MemoryMax=256M", "MemoryMax=512M", `MemoryMax="512M"`},
		{"MemorySwapMax=128M", "MemorySwapMax=0", "MemorySwapMax=128M", `MemorySwapMax="128M"`},
		{"TasksMax=512", "TasksMax=256", "TasksMax=512", `TasksMax="512"`},
		{"LimitNOFILE lowered", "LimitNOFILE=4096:8192", "LimitNOFILE=1024:2048", `LimitNOFILE="1024:2048"`},
		{"Restart=no", "Restart=on-failure", "Restart=no", `Restart="no"`},
		{"wrong ExecStart", "ExecStart=/usr/local/bin/udns-server serve --config /etc/udns/server/config.yaml",
			"ExecStart=/usr/bin/udns-server serve", "ExecStart="},
		{"duplicate User override", "User=udns", "User=udns\nUser=root", "defines User 2 times"},
		{"missing [Install]", "[Install]\nWantedBy=multi-user.target", "", "missing [Install] section"},
		{"Type=simple", "Type=notify", "Type=simple", `Type="simple", want "notify"`},
		{"directive outside [Service]", "[Service]\nType=notify\nUser=udns", "User=udns\n[Service]\nType=notify",
			"missing User=udns"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mutated := strings.Replace(unit, c.from, c.to, 1)
			if mutated == unit {
				t.Fatalf("%q not found in unit file", c.from)
			}
			got := strings.Join(systemdUnitProblems(mutated), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("problems = %q, want one containing %q", got, c.want)
			}
		})
	}
}

func TestExampleEnvFiles(t *testing.T) {
	for _, ex := range productionExamples {
		t.Run("repo/"+ex.name, func(t *testing.T) {
			p := filepath.Join("..", "..", "deploy", "examples", ex.name, ".env.example")
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if problems := exampleEnvFileProblems(string(raw), ex.hasTraefik); len(problems) != 0 {
				t.Errorf("deploy/examples/%s/.env.example has problems:\n%s", ex.name, strings.Join(problems, "\n"))
			}
		})
	}

	base := strings.Join([]string{
		"CONTAINER_VERSION=0.1.0",
		"CONTAINER_CPUS=1",
		"CONTAINER_MEM_LIMIT=256m",
		"CONTAINER_PIDS_LIMIT=256",
		"UDNS_SERVER_NAME=ns1.example.net",
		"# UDNS_SYNC_GROUP_SECRET=",
		"# UDNS_BACKUP_KEY=",
	}, "\n") + "\n"

	if problems := exampleEnvFileProblems(base, false); len(problems) != 0 {
		t.Fatalf("valid base .env.example: %v", problems)
	}

	badCases := []struct {
		name       string
		content    string
		hasTraefik bool
		want       string
	}{
		{"UDNS_VERSION forbidden (D-0053)", base + "UDNS_VERSION=0.1.0\n", false, "UDNS_VERSION is not a binary configuration variable"},
		{"UDNS_CPUS forbidden (D-0053)", base + "UDNS_CPUS=1\n", false, "UDNS_CPUS is not a binary configuration variable"},
		{"multiple invalid lowercase UDNS_ vars (plural message)", base + "UDNS_bad1=1\nUDNS_bad2=2\n", false, "variables whose names start with UDNS_"},
		{"UDNS_SYNC_GROUP_SECRET with value", base + "UDNS_SYNC_GROUP_SECRET=leaked\n", false, "UDNS_SYNC_GROUP_SECRET has a value"},
		{"UDNS_BACKUP_KEY with value", base + "UDNS_BACKUP_KEY=deadbeef\n", false, "UDNS_BACKUP_KEY has a value"},
		{"CONTAINER_MEM_LIMIT raised", strings.Replace(base, "CONTAINER_MEM_LIMIT=256m", "CONTAINER_MEM_LIMIT=1g", 1), false, "CONTAINER_MEM_LIMIT"},
		{"missing TRAEFIK limits", base, true, "TRAEFIK_CPUS is missing"},
	}
	for _, c := range badCases {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(exampleEnvFileProblems(c.content, c.hasTraefik), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("problems = %q, want one containing %q", got, c.want)
			}
		})
	}
}

func TestExampleComposeProblems(t *testing.T) {
	validUdns := func() map[string]any {
		return map[string]any{
			"image":         "tmsoftbrasil/udns-server:0.1.0",
			"cpus":          1,
			"mem_limit":     "268435456",
			"memswap_limit": "268435456",
			"pids_limit":    256,
			"ulimits": map[string]any{
				"nofile":   map[string]any{"soft": 4096, "hard": 8192},
				"msgqueue": map[string]any{},
			},
			"read_only":    true,
			"user":         "10001:10001",
			"cap_drop":     []any{"ALL"},
			"security_opt": []any{"no-new-privileges:true"},
			"ipc":          "none",
			"sysctls": map[string]any{
				"kernel.shmmax": "0",
				"kernel.shmall": "0",
				"kernel.shmmni": "0",
				"kernel.msgmax": "0",
				"kernel.msgmnb": "0",
				"kernel.msgmni": "0",
				"kernel.sem":    "0 0 0 0",
			},
			"tmpfs": []any{
				"/run:rw,noexec,nosuid,nodev,size=16m",
				"/tmp:rw,noexec,nosuid,nodev,size=16m",
				"/dev/mqueue:ro,noexec,nosuid,nodev,size=4k,mode=0555",
			},
			"logging": map[string]any{
				"driver":  "local",
				"options": map[string]any{"max-size": "10m", "max-file": "3"},
			},
			"volumes": []any{
				map[string]any{"type": "volume", "source": "udns-data", "target": "/data"},
			},
			"ports": []any{
				map[string]any{"host_ip": "127.0.0.1", "target": 2055, "published": "2055", "protocol": "tcp"},
			},
		}
	}

	if p := exampleServiceLimitsProblems(validUdns(), specLimits); len(p) != 0 {
		t.Fatalf("valid service limits: %v", p)
	}
	if p := exampleUdnsProblems(validUdns(), false); len(p) != 0 {
		t.Fatalf("valid udns service: %v", p)
	}

	limitCases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"missing cpus", func(s map[string]any) { delete(s, "cpus") }, "cpus ="},
		{"missing mem_limit", func(s map[string]any) { delete(s, "mem_limit") }, "mem_limit ="},
		{"swap enabled", func(s map[string]any) { s["memswap_limit"] = "536870912" }, "memswap_limit ="},
		{"missing pids_limit", func(s map[string]any) { delete(s, "pids_limit") }, "pids_limit ="},
		{"wrong nofile", func(s map[string]any) {
			s["ulimits"] = map[string]any{"nofile": map[string]any{"soft": 1024, "hard": 2048}}
		}, "ulimits.nofile ="},
		{"wrong logging driver", func(s map[string]any) { s["logging"] = map[string]any{"driver": "json-file"} }, "logging ="},
	}
	for _, c := range limitCases {
		t.Run("limits/"+c.name, func(t *testing.T) {
			s := validUdns()
			c.mutate(s)
			got := strings.Join(exampleServiceLimitsProblems(s, specLimits), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("problems = %q, want one containing %q", got, c.want)
			}
		})
	}

	udnsCases := []struct {
		name             string
		allowHostNetwork bool
		mutate           func(map[string]any)
		want             string
	}{
		{"read_only false", false, func(s map[string]any) { s["read_only"] = false }, `read_only = "false"`},
		{"untrusted image evil/other:latest", false, func(s map[string]any) { s["image"] = "evil/other:latest" }, `image = "evil/other:latest"`},
		{"missing image", false, func(s map[string]any) { delete(s, "image") }, `image = ""`},
		{"empty image tag", false, func(s map[string]any) { s["image"] = "tmsoftbrasil/udns-server:" }, `image = "tmsoftbrasil/udns-server:"`},
		{"root user", false, func(s map[string]any) { s["user"] = "0:0" }, `user = "0:0"`},
		{"missing ulimits.msgqueue", false, func(s map[string]any) {
			ulimits, _ := s["ulimits"].(map[string]any)
			delete(ulimits, "msgqueue")
		}, "ulimits.msgqueue ="},
		{"non-zero scalar ulimits.msgqueue", false, func(s map[string]any) {
			ulimits, _ := s["ulimits"].(map[string]any)
			ulimits["msgqueue"] = 819200
		}, "ulimits.msgqueue ="},
		{"non-zero map ulimits.msgqueue", false, func(s map[string]any) {
			ulimits, _ := s["ulimits"].(map[string]any)
			ulimits["msgqueue"] = map[string]any{"soft": 0, "hard": 1024}
		}, "ulimits.msgqueue ="},
		{"missing /dev/mqueue tmpfs", false, func(s map[string]any) {
			s["tmpfs"] = []any{
				"/run:rw,noexec,nosuid,nodev,size=16m",
				"/tmp:rw,noexec,nosuid,nodev,size=16m",
			}
		}, "tmpfs /dev/mqueue ="},
		{"writable /dev/mqueue tmpfs", false, func(s map[string]any) {
			s["tmpfs"] = []any{
				"/run:rw,noexec,nosuid,nodev,size=16m",
				"/tmp:rw,noexec,nosuid,nodev,size=16m",
				"/dev/mqueue:rw,noexec,nosuid,nodev,size=4k",
			}
		}, "tmpfs /dev/mqueue ="},
		{"cap_drop empty", false, func(s map[string]any) { delete(s, "cap_drop") }, "cap_drop ="},
		{"cap_add set", false, func(s map[string]any) { s["cap_add"] = []any{"NET_BIND_SERVICE"} }, "cap_add ="},
		{"privileged true", false, func(s map[string]any) { s["privileged"] = true }, "privileged is set"},
		{"missing no-new-privileges", false, func(s map[string]any) { s["security_opt"] = []any{} }, "no-new-privileges:true"},
		{"ipc shareable", false, func(s map[string]any) { s["ipc"] = "shareable" }, `ipc = "shareable"`},
		{"host network disallowed", false, func(s map[string]any) { s["network_mode"] = "host" }, "network_mode is host"},
		{"host network required", true, func(s map[string]any) {
			s["environment"] = map[string]any{"UDNS_METRICS_LISTEN": "127.0.0.1:2055"}
		}, `network_mode = "", want "host"`},
		{"host network metrics wildcard :2055", true, func(s map[string]any) {
			s["network_mode"] = "host"
			s["environment"] = map[string]any{"UDNS_METRICS_LISTEN": ":2055"}
		}, `UDNS_METRICS_LISTEN = ":2055"`},
		{"host network metrics 0.0.0.0:2055", true, func(s map[string]any) {
			s["network_mode"] = "host"
			s["environment"] = map[string]any{"UDNS_METRICS_LISTEN": "0.0.0.0:2055"}
		}, `UDNS_METRICS_LISTEN = "0.0.0.0:2055"`},
		{"host network metrics missing", true, func(s map[string]any) {
			s["network_mode"] = "host"
		}, `UDNS_METRICS_LISTEN = ""`},
		{"writable volume outside /data", false, func(s map[string]any) {
			s["volumes"] = []any{
				map[string]any{"type": "volume", "source": "udns-data", "target": "/data"},
				map[string]any{"type": "bind", "source": "/var/log/udns", "target": "/var/log/udns"},
			}
		}, `writable volume mounted at "/var/log/udns"`},
		{"/data mounted read_only", false, func(s map[string]any) {
			s["volumes"] = []any{
				map[string]any{"type": "volume", "source": "udns-data", "target": "/data", "read_only": true},
			}
		}, "volume /data is read_only"},
		{"no /data volume", false, func(s map[string]any) { delete(s, "volumes") }, "found 0 writable /data volumes"},
		{"tmpfs without noexec", false, func(s map[string]any) {
			s["tmpfs"] = []any{"/run:rw,nosuid,nodev", "/tmp:rw,noexec,nosuid,nodev"}
		}, "tmpfs /run ="},
		{"metrics port exposed publicly", false, func(s map[string]any) {
			s["ports"] = []any{map[string]any{"target": 2055, "published": "2055", "protocol": "tcp"}}
		}, "metrics port 2055 is published on"},
		{"missing IPC sysctl", false, func(s map[string]any) {
			sysctls, _ := s["sysctls"].(map[string]any)
			delete(sysctls, "kernel.shmmax")
		}, "sysctls[kernel.shmmax]"},
	}
	for _, c := range udnsCases {
		t.Run("udns/"+c.name, func(t *testing.T) {
			s := validUdns()
			c.mutate(s)
			got := strings.Join(exampleUdnsProblems(s, c.allowHostNetwork), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("problems = %q, want one containing %q", got, c.want)
			}
		})
	}

	// Extra read-only volume (e.g. /certs:ro) is allowed alongside /data.
	withCerts := validUdns()
	withCerts["volumes"] = []any{
		map[string]any{"type": "volume", "source": "udns-data", "target": "/data"},
		map[string]any{"type": "bind", "source": "/etc/certs", "target": "/certs", "read_only": true},
	}
	if p := exampleUdnsProblems(withCerts, false); len(p) != 0 {
		t.Errorf("read-only /certs volume should be allowed: %v", p)
	}

	// Valid host-network examples with loopback IPv4/IPv6 metrics listen and scalar/object zero msgqueue.
	for _, tc := range []struct {
		name     string
		metrics  string
		msgqueue any
	}{
		{"ipv4 loopback + scalar 0", "127.0.0.1:2055", 0},
		{"ipv6 loopback + soft/hard 0", "[::1]:2055", map[string]any{"soft": 0, "hard": 0}},
	} {
		t.Run("udns/host-network-valid/"+tc.name, func(t *testing.T) {
			s := validUdns()
			s["network_mode"] = "host"
			delete(s, "ports")
			s["environment"] = map[string]any{"UDNS_METRICS_LISTEN": tc.metrics}
			ulimits, _ := s["ulimits"].(map[string]any)
			ulimits["msgqueue"] = tc.msgqueue
			if p := exampleUdnsProblems(s, true); len(p) != 0 {
				t.Errorf("valid host-network service reported problems: %v", p)
			}
		})
	}

	// Uninterpolated Compose secret and UDNS_* checks.
	exDirect := productionExamples[0]
	goodNoInterp := `{
		"services": {
			"udns": {
				"environment": {
					"UDNS_SERVER_NAME": "${UDNS_SERVER_NAME:?set it}",
					"UDNS_SYNC_GROUP_SECRET": "${UDNS_SYNC_GROUP_SECRET:?set it}",
					"UDNS_BACKUP_KEY": "${UDNS_BACKUP_KEY:?set it}"
				}
			}
		}
	}`
	if p := exampleComposeNoInterpolateProblems(goodNoInterp, exDirect); len(p) != 0 {
		t.Fatalf("valid --no-interpolate JSON: %v", p)
	}

	noInterpBad := []struct {
		name string
		json string
		want string
	}{
		{
			name: "literal secret",
			json: `{"services":{"udns":{"environment":{"UDNS_SYNC_GROUP_SECRET":"hardcoded","UDNS_BACKUP_KEY":"${UDNS_BACKUP_KEY:?set}"}}}}`,
			want: `UDNS_SYNC_GROUP_SECRET = "hardcoded"`,
		},
		{
			name: "secret with default",
			json: `{"services":{"udns":{"environment":{"UDNS_SYNC_GROUP_SECRET":"${UDNS_SYNC_GROUP_SECRET:-default}","UDNS_BACKUP_KEY":"${UDNS_BACKUP_KEY:?set}"}}}}`,
			want: "must be ${VAR:?message}",
		},
		{
			name: "missing required secret",
			json: `{"services":{"udns":{"environment":{"UDNS_SYNC_GROUP_SECRET":"${UDNS_SYNC_GROUP_SECRET:?set}"}}}}`,
			want: "missing required secret UDNS_BACKUP_KEY",
		},
		{
			name: "unknown UDNS_ env var",
			json: `{"services":{"udns":{"environment":{"UDNS_VERSION":"0.1.0","UDNS_SYNC_GROUP_SECRET":"${UDNS_SYNC_GROUP_SECRET:?set}","UDNS_BACKUP_KEY":"${UDNS_BACKUP_KEY:?set}"}}}}`,
			want: "UDNS_VERSION is not recognized",
		},
	}
	for _, c := range noInterpBad {
		t.Run("no-interpolate/"+c.name, func(t *testing.T) {
			got := strings.Join(exampleComposeNoInterpolateProblems(c.json, exDirect), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("problems = %q, want one containing %q", got, c.want)
			}
		})
	}

	// Companion proxy (Traefik) hardening checks.
	validProxy := func() map[string]any {
		return map[string]any{
			"read_only":    true,
			"user":         "10001:10001",
			"cap_drop":     []any{"ALL"},
			"security_opt": []any{"no-new-privileges:true"},
			"ipc":          "none",
			"ulimits": map[string]any{
				"nofile":   map[string]any{"soft": 4096, "hard": 8192},
				"msgqueue": map[string]any{},
			},
			"sysctls": map[string]any{
				"kernel.shmmax": "0",
				"kernel.shmall": "0",
				"kernel.shmmni": "0",
				"kernel.msgmax": "0",
				"kernel.msgmnb": "0",
				"kernel.msgmni": "0",
				"kernel.sem":    "0 0 0 0",
			},
			"tmpfs": []any{
				"/tmp:rw,noexec,nosuid,nodev,size=16m",
				"/dev/mqueue:ro,noexec,nosuid,nodev,size=4k,mode=0555",
			},
			"command": []any{
				"--providers.file.filename=/etc/traefik/dynamic.yml",
				"--providers.file.watch=false",
			},
			"volumes": []any{
				map[string]any{"type": "bind", "source": "./dynamic.yml", "target": "/etc/traefik/dynamic.yml", "read_only": true},
				map[string]any{"type": "volume", "source": "traefik-letsencrypt", "target": "/letsencrypt"},
			},
		}
	}
	if p := exampleProxyProblems(validProxy()); len(p) != 0 {
		t.Fatalf("valid proxy service: %v", p)
	}
	proxyCases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"missing user (root)", func(s map[string]any) { delete(s, "user") }, `user = "", want "10001:10001"`},
		{"docker.sock mount", func(s map[string]any) {
			s["volumes"] = []any{map[string]any{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock", "read_only": true}}
		}, "mounts Docker socket"},
		{"docker provider flag", func(s map[string]any) { s["command"] = []any{"--providers.docker=true"} }, "enables Docker provider"},
		{"missing IPC sysctls", func(s map[string]any) { delete(s, "sysctls") }, "sysctls[kernel.msgmax]"},
		{"missing /dev/mqueue", func(s map[string]any) { s["tmpfs"] = []any{"/tmp:rw,noexec,nosuid,nodev,size=16m"} }, "tmpfs /dev/mqueue"},
	}
	for _, c := range proxyCases {
		t.Run("proxy/"+c.name, func(t *testing.T) {
			s := validProxy()
			c.mutate(s)
			got := strings.Join(exampleProxyProblems(s), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("problems = %q, want one containing %q", got, c.want)
			}
		})
	}

	// Verify static Traefik dynamic routing file exists and routes UDNS_SERVER_NAME to udns:2080.
	dynPath := filepath.Join("..", "..", "deploy", "examples", "traefik", "dynamic.yml")
	dynRaw, err := os.ReadFile(dynPath)
	if err != nil {
		t.Fatalf("read %s: %v", dynPath, err)
	}
	dyn := string(dynRaw)
	for _, want := range []string{`env "UDNS_SERVER_NAME"`, `http://udns:2080`, `certResolver: letsencrypt`} {
		if !strings.Contains(dyn, want) {
			t.Errorf("%s missing %q", dynPath, want)
		}
	}
}
