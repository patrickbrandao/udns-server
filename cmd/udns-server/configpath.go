package main

import (
	"github.com/patrickbrandao/udns-server/internal/config"
)

// configPathEnv is the variable that names the configuration file (specs/016).
const configPathEnv = "UDNS_CONFIG"

// unsafePathReason says why a path of the configuration file was refused. The path
// itself is never shown.
const unsafePathReason = "the path of the configuration file holds a control character, a line break, an " +
	"invisible character or a mark that changes the direction of the text, or is not UTF-8 text; it is not shown"

// unsafePath reports whether a path of the configuration file must be refused: it is
// not UTF-8 text, or holds a control character (C0, tab included, DEL or C1), a line or
// paragraph separator, a mark that changes the direction of the text, or a code point
// ignorable by default, such as a format character or a variation selector (D-0053).
// The path shows up in messages, in the source of every key read from the file and in
// the logs, where such a character could forge a line, drive the terminal or hide in
// the path.
//
// It is the rule that internal/config applies to the values of keys that are not
// secret, and to the paths of secret files; TestUnsafePathMatchesConfig checks it.
func unsafePath(s string) bool {
	return config.UnsafeText(s)
}

// loadConfig reads the configuration for a command, from the --config value path
// (already checked by flagSet.checkConfig) or else from UDNS_CONFIG. A path in
// UDNS_CONFIG that unsafePath refuses makes the configuration invalid, with a
// *config.Error that names the variable and not its value.
func (s *system) loadConfig(path string) (*config.Config, config.Options, error) {
	opts := s.configOptions(path)
	if path == "" {
		if p, ok := s.lookupEnv(configPathEnv); ok && unsafePath(p) {
			return nil, opts, &config.Error{Problems: []config.Problem{{Where: configPathEnv, Message: unsafePathReason}}}
		}
	}
	cfg, err := s.load(opts)
	return cfg, opts, err
}
