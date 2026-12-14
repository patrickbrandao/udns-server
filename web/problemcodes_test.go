package web

import (
	"encoding/json"
	"os"
	"testing"
)

// TestContractCodes proves that the codes of errors that the interface knows are the ones of the
// contract, each with its status and with what became of the request: only some of them let a page
// say that nothing was saved (src/api/client.ts). After a change to the contract:
//
//	go test ./web -run Contract -update-contract
func TestContractCodes(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(contractFile)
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
	compareGenerated(t, "problem-codes.json", string(want)+"\n")
}
