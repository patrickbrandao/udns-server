// Package contract checks the contract of the HTTP API, openapi.yaml, and whether the answers of a
// server follow it.
//
// Nothing of the product imports it: it is for `make check` (contractcheck, in the folder below) and for
// the tests of the API. A test finds the operation of each request with [Contract.Find], checks
// the answer with [Contract.Check], and what each role gets with [Operation.Refusal].
//
// It reads a part of OpenAPI 3.1 and of JSON Schema, and refuses any keyword that it does not
// check: what is written in the contract is checked, or is not in it. docs/api.md has the list.
package contract
