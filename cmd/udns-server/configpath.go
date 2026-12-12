package main

import (
	"unicode/utf8"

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
// paragraph separator, a mark that changes the direction of the text, or an invisible
// format character (D-0053). The path shows up in messages, in the source of every key
// read from the file and in the logs, where such a character could forge a line, drive
// the terminal or hide in the path.
//
// It applies the rule that internal/config applies to the values of keys that are not
// secret; TestUnsafePathMatchesConfig keeps the two in step.
func unsafePath(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		switch {
		case r < 0x20, r >= 0x7f && r <= 0x9f:
			return true
		case r == 0x2028, r == 0x2029:
			return true
		case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return true
		case r == 0xfeff, r >= 0x200b && r <= 0x200d, r == 0x2060, r == 0x00ad, r == 0x180e:
			return true
		}
	}
	return false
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
