// Package api is the HTTP API (specs/009), whose contract is openapi.yaml, at the root of the
// repository.
package api

import _ "embed"

// openapi.json is openapi.yaml in JSON: `make contract-write` writes it, and `make check` fails when it
// is not the same.
//
//go:embed openapi.json
var contractJSON []byte

// Contract returns the answer of GET /api/v1/openapi.json. It must not be changed.
func Contract() []byte { return contractJSON }
