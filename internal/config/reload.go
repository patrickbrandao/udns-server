package config

import (
	"slices"
	"strconv"
	"strings"
)

// reloadableKeys lists the configuration keys that SIGHUP can apply without
// restarting the server (specs/008, specs/016, specs/017, D-0053).
//
// Keys not in this list — including dot.listen, doq.listen, doh.enabled and doh.http3 —
// require a process restart to take effect.
var reloadableKeys = []string{
	"dns.proxy_protocol",
	"dns.firewall",
	"dns.confine_to_zone",
	"dns.report_channel",
	"geoip.file",
	"http.trusted_proxies",
	"https.cert_file",
	"https.key_file",
	"sync.group_secret",
	"sync.group_secret_previous",
	"log.level",
}

// ReloadableKeys returns a copy of the configuration keys that SIGHUP applies
// without restarting the server.
func ReloadableKeys() []string {
	return slices.Clone(reloadableKeys)
}

// IsReloadable reports whether key can be reloaded on SIGHUP without restarting
// the server.
func IsReloadable(key string) bool {
	return slices.Contains(reloadableKeys, key)
}

// RestartRequired returns the non-reloadable keys whose value or kind of source
// changed between running and next. Secrets are compared with Secret.Equal and
// are never revealed. Line or column shifts within the same file do not count as
// a change.
func RestartRequired(running, next *Config) []string {
	if running == nil || next == nil {
		return nil
	}
	var keys []string
	for i := range fields {
		f := &fields[i]
		if IsReloadable(f.key) {
			continue
		}
		changed := f.show(running) != f.show(next) ||
			sourceKind(running.sources[f.key]) != sourceKind(next.sources[f.key])
		if f.secret && !changed {
			changed = !f.secretVal(running).Equal(f.secretVal(next))
		}
		if changed {
			keys = append(keys, f.key)
		}
	}
	keys = append(keys, zoneCertProfilesRestartRequired(running, next)...)
	return keys
}

// sourceKind returns the source of a configuration entry without its file line
// and column: "default", "env <variable>" or "file <file>".
func sourceKind(source string) string {
	rest, ok := strings.CutPrefix(source, "file ")
	if !ok {
		return source
	}
	for range 2 { // column, then line
		i := strings.LastIndexByte(rest, ':')
		if i < 0 {
			return source
		}
		if _, err := strconv.Atoi(rest[i+1:]); err != nil {
			return source
		}
		rest = rest[:i]
	}
	return "file " + rest
}
