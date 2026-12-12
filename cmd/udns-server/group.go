package main

import (
	"crypto/rand"
	"encoding/hex"
	"io"
)

// groupSecretBytes is the number of random bytes of a group secret.
const groupSecretBytes = 32

// groupSecretResult is the output of group secret --json. The field name is part of the
// command line contract.
type groupSecretResult struct {
	Secret string `json:"secret"`
}

// newGroupSecret returns groupSecretBytes random bytes from r, as 64 lowercase
// hexadecimal digits: one line, safe in YAML, in variables and in the shell, and
// longer than the 32 characters that sync.group_secret requires.
func newGroupSecret(r io.Reader) (string, error) {
	b := make([]byte, groupSecretBytes)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func runGroupSecret(sys *system, args []string) int {
	fs := newFlagSet("group secret", "[--json]",
		"Generate a new group secret: 32 random bytes, printed as 64 hexadecimal digits.\n"+
			"Set the same value as sync.group_secret on every server of the group.")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}

	secret, err := newGroupSecret(rand.Reader)
	if err != nil {
		printf(sys.stderr, "%s group secret: cannot read random bytes: %v\n", programName, err)
		return exitFailure
	}
	if *asJSON {
		return writeJSON(sys, "group secret", groupSecretResult{Secret: secret}, exitOK)
	}
	if _, err := io.WriteString(sys.stdout, secret+"\n"); err != nil {
		printf(sys.stderr, "%s group secret: %v\n", programName, err)
		return exitFailure
	}
	return exitOK
}
