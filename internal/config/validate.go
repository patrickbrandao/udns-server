package config

import (
	"net/netip"
	"slices"
	"strings"
)

// where returns the sources of the keys that were not left at their default, to
// locate a problem that involves several keys.
func (l *loader) where(keys ...string) string {
	var parts []string
	for _, k := range keys {
		src := l.cfg.sources[k]
		if loc, ok := strings.CutPrefix(src, "file "); ok {
			parts = append(parts, loc)
		} else if v, ok := strings.CutPrefix(src, "env "); ok {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ", ")
}

func (l *loader) combination(format string, keys []string, a ...any) {
	l.problem(l.where(keys...), strings.Join(keys, ", "), format, a...)
}

// validate checks the combinations of keys that make no sense (RF-02 of specs/016).
func (l *loader) validate() {
	c := l.cfg

	if c.Server.Name == "" {
		l.combination("is required: the machine name could not be used; set the name of this server", []string{"server.name"})
	}
	if c.DataDir == "" {
		l.combination("is required", []string{"data_dir"})
	}
	if c.Log.File.Dir == "" {
		l.combination("is required; leave it out to use logs/ in the data folder", []string{"log.file.dir"})
	}

	l.validateHTTPS()
	l.validateSync()
	l.validateAdmin()

	if c.Auth.SessionIdle > c.Auth.SessionMax {
		l.combination("the idle time (%s) is longer than the maximum session time (%s)",
			[]string{"auth.session_idle", "auth.session_max"},
			formatDuration(c.Auth.SessionIdle), formatDuration(c.Auth.SessionMax))
	}

	remote := slices.Contains(c.Log.Service, DestSyslogRemote) || slices.Contains(c.Log.Query, DestSyslogRemote) ||
		slices.Contains(c.Log.Debug, DestSyslogRemote)
	switch {
	case remote && c.Log.Syslog.Address == "":
		l.combination("syslog-remote is used as a log destination, but log.syslog.address is empty",
			[]string{"log.service", "log.query", "log.debug", "log.syslog.address"})
	case !remote && c.Log.Syslog.Address != "":
		l.warn("log.syslog.address is set, but no log type uses the syslog-remote destination")
	}

	l.validateBackup()
	l.validateListeners()
}

func (l *loader) validateHTTPS() {
	h := l.cfg.HTTPS
	if (h.CertFile == "") != (h.KeyFile == "") {
		l.combination("set both the certificate and the key files, or neither", []string{"https.cert_file", "https.key_file"})
	}
	if !h.ACME.Enabled {
		return
	}
	if h.CertFile != "" {
		l.combination("the certificate comes from a file or from ACME, not both; remove the files or disable ACME",
			[]string{"https.acme.enabled", "https.cert_file"})
	}
	if !h.ACME.AcceptTerms {
		l.combination("ACME requires accepting the terms of service of the issuer; set https.acme.accept_terms to true after reading them",
			[]string{"https.acme.enabled", "https.acme.accept_terms"})
	}
	if h.Listen == "" {
		l.combination("ACME issues the certificate of the HTTPS service, which is off", []string{"https.acme.enabled", "https.listen"})
	}
}

func (l *loader) validateSync() {
	s := l.cfg.Sync
	switch {
	case len(s.Peers) > 0 && !s.GroupSecret.IsSet():
		l.combination("the group secret is required to connect to other servers; generate one with 'udns-server group secret'",
			[]string{"sync.peers", "sync.group_secret"})
	case s.NewGroup && s.Listen != "" && !s.GroupSecret.IsSet():
		l.warn("sync.group_secret is not set: other servers cannot join this group until it is")
	}
	if s.GroupSecretPrevious.IsSet() {
		if !s.GroupSecret.IsSet() {
			l.combination("the previous group secret is set without the current one",
				[]string{"sync.group_secret_previous", "sync.group_secret"})
		} else if s.GroupSecretPrevious.Equal(s.GroupSecret) {
			l.combination("the previous group secret equals the current one; remove the previous secret",
				[]string{"sync.group_secret_previous", "sync.group_secret"})
		}
	}
}

func (l *loader) validateAdmin() {
	a := l.cfg.Admin
	if (a.Username != "") != a.Password.IsSet() {
		l.combination("set both the user name and the password of the first administrator, or neither",
			[]string{"admin.username", "admin.password"})
		return
	}
	if a.Username == "" {
		return
	}
	if strings.Contains(strings.ToLower(a.Password.Reveal()), strings.ToLower(a.Username)) {
		l.combination("the password must not contain the user name", []string{"admin.password"})
	}
	if !l.cfg.Sync.NewGroup {
		l.warn("admin.username and admin.password are used only on a server with sync.new_group; they are ignored here")
	}
}

func (l *loader) validateBackup() {
	b := l.cfg.Backup
	s3 := b.S3
	anyS3 := s3.Endpoint != "" || s3.Bucket != "" || s3.Prefix != "" || s3.Region != "" ||
		s3.AccessKey.IsSet() || s3.SecretKey.IsSet()
	if anyS3 {
		var missing []string
		for key, set := range map[string]bool{
			"backup.s3.endpoint":   s3.Endpoint != "",
			"backup.s3.bucket":     s3.Bucket != "",
			"backup.s3.access_key": s3.AccessKey.IsSet(),
			"backup.s3.secret_key": s3.SecretKey.IsSet(),
		} {
			if !set {
				missing = append(missing, key)
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			l.problem(l.where("backup.s3.endpoint", "backup.s3.bucket", "backup.s3.prefix", "backup.s3.region",
				"backup.s3.access_key", "backup.s3.secret_key"),
				strings.Join(missing, ", "), "required to send backups to S3")
		}
	}
	if !b.Key.IsSet() {
		if anyS3 {
			l.warn("backup.key is not set: there are no automatic backups, so nothing is sent to S3")
		} else {
			l.warn("backup.key is not set: there are no automatic backups")
		}
	}
}

// listener is one service that listens on a TCP port.
type listener struct {
	key  string
	host string
	port int
}

// validateListeners refuses two services on the same TCP port and warns when the
// metrics endpoint is reachable from other machines.
func (l *loader) validateListeners() {
	c := l.cfg
	var ls []listener
	for _, s := range []struct{ key, addr string }{
		{"dns.listen", c.DNS.Listen},
		{"http.listen", c.HTTP.Listen},
		{"https.listen", c.HTTPS.Listen},
		{"sync.listen", c.Sync.Listen},
		{"metrics.listen", c.Metrics.Listen},
	} {
		if s.addr == "" {
			continue
		}
		host, port, err := splitHostPort(s.addr)
		if err != nil {
			continue
		}
		for _, other := range ls {
			if other.port == port && overlap(other.host, host) {
				l.combination("both services use TCP port %d", []string{other.key, s.key}, port)
			}
		}
		ls = append(ls, listener{key: s.key, host: host, port: port})
	}

	if c.Metrics.Listen != "" {
		host, _, err := splitHostPort(c.Metrics.Listen)
		if a, perr := netip.ParseAddr(host); err == nil && host != "localhost" && (perr != nil || !a.IsLoopback()) {
			l.warn("metrics.listen %s is reachable from other machines; the metrics and health endpoint has no authentication",
				quote(c.Metrics.Listen))
		}
	}
}

// overlap reports whether two listening hosts can receive the same connections.
func overlap(a, b string) bool {
	return a == b || wildcard(a) || wildcard(b)
}

func wildcard(host string) bool {
	if host == "" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsUnspecified()
}
