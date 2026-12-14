package web

import (
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var updateProblemCodes = flag.Bool("update-problem-codes", false, "write src/api/problem-codes.json from the contract")

// TestProblemCodes proves that the codes of errors that the interface knows are the ones of the
// contract, each with its status and with what became of the request: only some of them let a page
// say that nothing was saved (src/api/client.ts). It reads the copy of openapi.yaml in JSON, which
// is also there when the image is built. After a change to the contract:
//
//	go test ./web -run TestProblemCodes -update-problem-codes
func TestProblemCodes(t *testing.T) {
	t.Parallel()
	const file = "src/api/problem-codes.json"
	data, err := os.ReadFile("../internal/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	type facts struct {
		Status int    `json:"status"`
		Done   string `json:"done"`
	}
	var contract struct {
		Codes []struct {
			Code string `json:"code"`
			facts
		} `json:"x-problem-codes"`
	}
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatal(err)
	}
	codes := make(map[string]facts)
	for _, c := range contract.Codes {
		if c.Code == "" || c.Status < 400 || c.Done != "nothing" && c.Done != "unknown" {
			t.Errorf("the interface cannot use this code: %+v", c)
		}
		codes[c.Code] = c.facts
	}
	if len(codes) == 0 || len(codes) != len(contract.Codes) {
		t.Fatalf("%d different codes in a list of %d", len(codes), len(contract.Codes))
	}
	want, err := json.MarshalIndent(codes, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *updateProblemCodes {
		if err := os.WriteFile(file, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s is not the list of the contract: run go test ./web -run TestProblemCodes -update-problem-codes", file)
	}
}
