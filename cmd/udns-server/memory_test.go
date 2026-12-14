package main

import (
	"io/fs"
	"math"
	"testing"
	"testing/fstest"
)

func TestContainerMemory(t *testing.T) {
	const v2, v1 = "sys/fs/cgroup/", "sys/fs/cgroup/memory/"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  int64
	}{
		{"not Linux", nil, 0},
		{"container", map[string]string{"proc/self/cgroup": "0::/\n", v2 + "memory.max": "268435456\n"}, 256 << 20},
		{"without a limit", map[string]string{"proc/self/cgroup": "0::/\n", v2 + "memory.max": "max\n"}, 0},
		{"a file that is not there", map[string]string{"proc/self/cgroup": "0::/a/b\n"}, 0},
		{"systemd unit", map[string]string{"proc/self/cgroup": "0::/system.slice/udns.service\n", v2 + "system.slice/udns.service/memory.max": "1000\n"}, 1000},
		{"the group above has less", map[string]string{"proc/self/cgroup": "0::/a/b\n", v2 + "a/b/memory.max": "2000", v2 + "a/memory.max": "1000", v2 + "memory.max": "max"}, 1000},
		{"outside of the group seen", map[string]string{"proc/self/cgroup": "0::/../x\n", v2 + "memory.max": "1000"}, 1000},
		{"version 1", map[string]string{"proc/self/cgroup": "5:cpu,cpuacct:/a\n4:memory:/a\n0::/\n", v1 + "a/memory.limit_in_bytes": "3000\n"}, 3000},
		{"version 1, without a limit", map[string]string{"proc/self/cgroup": "4:memory:/\n", v1 + "memory.limit_in_bytes": "9223372036854771712\n"}, 0},
		{"something else", map[string]string{"proc/self/cgroup": "x\n0::/", v2 + "memory.max": "-5 or so"}, 0},
	} {
		root := fstest.MapFS{}
		for name, text := range c.files {
			root[name] = &fstest.MapFile{Data: []byte(text)}
		}
		if got := containerMemory(root); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestLimitMemory(t *testing.T) {
	container := fstest.MapFS{"proc/self/cgroup": {Data: []byte("0::/\n")}, "sys/fs/cgroup/memory.max": {Data: []byte("268435456\n")}}
	for _, c := range []struct {
		name       string
		gomemlimit string
		root       fs.FS
		initial    int64
		want       int64
	}{
		{"container of 256 MB", "", container, math.MaxInt64, 160 << 20},
		{"the operator chose", "100MiB", container, 100 << 20, 100 << 20},
		{"no limit", "", fstest.MapFS{}, math.MaxInt64, 0},
	} {
		limit := c.initial
		sys := &system{root: c.root, setMemoryLimit: func(n int64) int64 {
			before := limit
			if n >= 0 {
				limit = n
			}
			return before
		}, lookupEnv: func(name string) (string, bool) { return c.gomemlimit, name == "GOMEMLIMIT" && c.gomemlimit != "" }}
		if got := sys.limitMemory(); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
