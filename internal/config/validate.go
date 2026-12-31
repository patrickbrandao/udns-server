package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/auth/rules"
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

// sourceOf names where a key got its value: the file position, the variable or
// "the default".
func (l *loader) sourceOf(key string) string {
	if w := l.where(key); w != "" {
		return w
	}
	return "the default"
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
	l.validateDoT()
	l.validateDoQ()
	l.validateDoH()
	l.validateSync()
	l.validateTransfer()
	l.validateAdmin()

	if c.Auth.SessionIdle > c.Auth.SessionMax {
		l.combination("the idle time is longer than the maximum session time",
			[]string{"auth.session_idle", "auth.session_max"})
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

	dnstap := slices.Contains(c.Log.Query, DestDNSTAP)
	switch {
	case dnstap && c.Log.DNSTAP.Address == "":
		l.combination("dnstap is used in log.query, but log.dnstap.address is empty",
			[]string{"log.query", "log.dnstap.address"})
	case !dnstap && c.Log.DNSTAP.Address != "":
		l.warn("log.dnstap.address is set, but log.query does not include the dnstap destination")
	}
	if (c.Log.DNSTAP.TLSCertFile == "") != (c.Log.DNSTAP.TLSKeyFile == "") {
		l.combination("set both log.dnstap.tls_cert_file and log.dnstap.tls_key_file, or neither",
			[]string{"log.dnstap.tls_cert_file", "log.dnstap.tls_key_file"})
	}
	if c.Log.DNSTAP.Network != "" && c.Log.DNSTAP.Network != "tls" &&
		(c.Log.DNSTAP.TLSCAFile != "" || c.Log.DNSTAP.TLSCertFile != "" || c.Log.DNSTAP.TLSKeyFile != "") {
		l.combination("log.dnstap.tls_* options require a tls:// address in log.dnstap.address",
			[]string{"log.dnstap.address", "log.dnstap.tls_ca_file", "log.dnstap.tls_cert_file", "log.dnstap.tls_key_file"})
	}

	l.validateBackup()
	l.validateZoneCertificates()
	l.validateServices()
	l.validateListeners()
}

// servingKeys are the listening addresses of the services that make a server useful.
// The metrics address is left out: alone, it serves nothing (D-0053).
var servingKeys = []string{"dns.listen", "dot.listen", "doq.listen", "http.listen", "http.unix_socket", "https.listen", "sync.listen"}

// validateServices refuses a server with every service turned off and warns about a
// service turned off while the rest of the configuration expects it (D-0053).
func (l *loader) validateServices() {
	c := l.cfg
	if c.DNS.Listen == "" && c.DoT.Listen == "" && c.DoQ.Listen == "" && c.HTTP.Listen == "" && c.HTTP.UnixSocket == "" && c.HTTPS.Listen == "" && c.Sync.Listen == "" {
		msg := "every service is off: the DNS, DoT, DoQ, HTTP, HTTPS and synchronization addresses are all empty, so the " +
			"server has nothing to serve; set at least one of them"
		if l.fromVariable(servingKeys...) {
			msg += ". An empty UDNS_*_LISTEN variable turns its service off: in Docker Compose, ${VAR:-} passes " +
				"an empty value when VAR is missing on the host; give it a default, as in ${DNS_LISTEN:-:2053}, " +
				"or leave the variable out"
		}
		l.combination("%s", servingKeys, msg)
		// The warnings below would only repeat the error.
		return
	}
	if c.DNS.Listen == "" && c.DoT.Listen == "" && c.DoQ.Listen == "" && !c.DoH.Enabled {
		l.warn("dns.listen is empty (set in %s): the DNS service is off, and this server answers no DNS queries",
			l.where("dns.listen"))
	}
	if c.Sync.Listen == "" && len(c.Sync.Peers) > 0 {
		l.warn("sync.listen is empty (set in %s) while sync.peers is set: this server connects to the other "+
			"servers, but they cannot connect to it", l.where("sync.listen"))
	}
	if c.HTTPS.Listen == "" && c.DoT.Listen == "" && c.DoQ.Listen == "" && c.HTTPS.CertFile != "" && c.HTTPS.KeyFile != "" {
		l.warn("https.listen is empty (set in %s) while https.cert_file and https.key_file are set: the HTTPS "+
			"service is off, and the certificate is not used", l.where("https.listen"))
	}
}

// fromVariable reports whether one of the keys takes its value from a variable.
func (l *loader) fromVariable(keys ...string) bool {
	for _, k := range keys {
		if strings.HasPrefix(l.cfg.sources[k], "env ") {
			return true
		}
	}
	return false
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
	if h.ACME.Directory != "" && !strings.HasPrefix(strings.ToLower(h.ACME.Directory), "https://") {
		l.combination("ACME directory URL must use https://",
			[]string{"https.acme.enabled", "https.acme.directory"})
	}
	if h.Listen == "" && l.cfg.DoT.Listen == "" && l.cfg.DoQ.Listen == "" {
		l.combination("ACME issues the certificate of the HTTPS, DoT or DoQ service, which are all off", []string{"https.acme.enabled", "https.listen"})
	} else if h.Listen == "" && l.cfg.HTTP.Listen == "" {
		l.combination("ACME requires http.listen (HTTP-01) or https.listen (TLS-ALPN-01) to solve validation challenges",
			[]string{"https.acme.enabled", "http.listen", "https.listen"})
	}
}

func hasManagedTLSCert(dataDir string) bool {
	if dataDir == "" {
		return false
	}
	certInfo, err := os.Stat(filepath.Join(dataDir, "tls", "managed.pem"))
	if err != nil || !certInfo.Mode().IsRegular() {
		return false
	}
	keyInfo, err := os.Stat(filepath.Join(dataDir, "tls", "managed.key.enc"))
	return err == nil && keyInfo.Mode().IsRegular()
}

func (l *loader) validateDoT() {
	if l.cfg.DoT.Listen == "" {
		return
	}
	h := l.cfg.HTTPS
	if (h.CertFile == "" || h.KeyFile == "") && !h.ACME.Enabled && !hasManagedTLSCert(l.cfg.DataDir) {
		l.combination("DoT requires a TLS certificate; configure https.cert_file and https.key_file, enable https.acme.enabled, or install a managed TLS certificate",
			[]string{"dot.listen"})
	}
}

func (l *loader) validateDoQ() {
	if l.cfg.DoQ.Listen == "" {
		return
	}
	h := l.cfg.HTTPS
	if (h.CertFile == "" || h.KeyFile == "") && !h.ACME.Enabled && !hasManagedTLSCert(l.cfg.DataDir) {
		l.combination("DoQ requires a TLS certificate; configure https.cert_file and https.key_file, enable https.acme.enabled, or install a managed TLS certificate",
			[]string{"doq.listen"})
	}
}

func (l *loader) validateDoH() {
	if !l.cfg.DoH.Enabled {
		return
	}
	c := l.cfg
	hasHTTP := c.HTTP.Listen != "" || c.HTTP.UnixSocket != ""
	if !hasHTTP && c.HTTPS.Listen == "" {
		l.combination("DoH requires http.listen, http.unix_socket or https.listen to be set; all are empty",
			[]string{"doh.enabled", "http.listen", "http.unix_socket", "https.listen"})
		return
	}
	if !c.HTTPS.Enabled() {
		if !hasHTTP {
			l.warn("doh.enabled is true with http.listen and http.unix_socket empty and no TLS certificate configured: configure https.cert_file and https.key_file, or enable https.acme.enabled")
		} else if len(c.HTTP.TrustedProxies) == 0 {
			l.warn("doh.enabled is true without HTTPS or http.trusted_proxies: DoH in production requires HTTPS or a trusted reverse proxy")
		}
	}
}

func (l *loader) validateTransfer() {
	t := l.cfg.Transfer
	if t.MinRefresh > t.MaxRefresh {
		l.combination("min_refresh must not be greater than max_refresh",
			[]string{"transfer.min_refresh", "transfer.max_refresh"})
	}
	if t.MinRetry > t.MaxRetry {
		l.combination("min_retry must not be greater than max_retry",
			[]string{"transfer.min_retry", "transfer.max_retry"})
	}
	if t.MinExpire > t.MaxExpire {
		l.combination("min_expire must not be greater than max_expire",
			[]string{"transfer.min_expire", "transfer.max_expire"})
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
	// checkPassword has already looked at the length.
	if err := rules.Password(a.Username, a.Password.Reveal()); err != nil {
		l.combination("%s", []string{"admin.password"}, err)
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
		{"dot.listen", c.DoT.Listen},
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
				l.combination("both services use the same TCP port on overlapping addresses",
					[]string{other.key, s.key})
			}
		}
		ls = append(ls, listener{key: s.key, host: host, port: port})
	}

	// Check UDP port collisions between dns.listen, doq.listen, and https.listen (when DoH HTTP/3 is active).
	var udpListeners []listener
	udpCandidates := []struct{ key, addr string }{
		{"dns.listen", c.DNS.Listen},
		{"doq.listen", c.DoQ.Listen},
	}
	if c.DoH.Enabled && c.DoH.HTTP3 && c.HTTPS.Enabled() {
		udpCandidates = append(udpCandidates, struct{ key, addr string }{"https.listen", c.HTTPS.Listen})
	}
	for _, s := range udpCandidates {
		if s.addr == "" {
			continue
		}
		host, port, err := splitHostPort(s.addr)
		if err != nil {
			continue
		}
		for _, other := range udpListeners {
			if other.port == port && overlap(other.host, host) {
				l.combination("both services use the same UDP port on overlapping addresses",
					[]string{other.key, s.key})
			}
		}
		udpListeners = append(udpListeners, listener{key: s.key, host: host, port: port})
	}

	if c.Metrics.Listen != "" {
		host, _, err := splitHostPort(c.Metrics.Listen)
		if a, perr := netip.ParseAddr(host); err == nil && host != "localhost" && (perr != nil || !a.IsLoopback()) {
			l.warn("metrics.listen (set in %s) is reachable from other machines; the metrics and health endpoint "+
				"has no authentication", l.sourceOf("metrics.listen"))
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
