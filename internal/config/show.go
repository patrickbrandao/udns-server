package config

// Entry is one key of the configuration, ready to be shown. Secret values are
// replaced by Redacted.
type Entry struct {
	Key   string `json:"key"`
	Env   string `json:"env"`
	Value string `json:"value"`
	// Source is "default", "file <file:line:column>" or "env <variable>".
	Source string `json:"source"`
	Secret bool   `json:"secret"`
}

// Entries returns every key with its final value and where it came from, in the
// order of specs/016. It never contains a secret value.
func (c *Config) Entries() []Entry {
	entries := make([]Entry, 0, len(fields))
	for i := range fields {
		f := &fields[i]
		entries = append(entries, Entry{
			Key:    f.key,
			Env:    f.env,
			Value:  f.show(c),
			Source: c.sources[f.key],
			Secret: f.secret,
		})
	}
	entries = append(entries, c.zoneCertProfileEntries()...)
	return entries
}

// Keys returns every configuration key with its variable, in the order of
// specs/016.
func Keys() []Entry {
	entries := make([]Entry, 0, len(fields))
	for i := range fields {
		entries = append(entries, Entry{Key: fields[i].key, Env: fields[i].env, Secret: fields[i].secret})
	}
	return entries
}
