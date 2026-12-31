package dns

import (
	"errors"
	"strings"
	"testing"
)

func buildTestCAAZone(t *testing.T, origin string, extraSets ...RRset) *Zone {
	t.Helper()
	apex := mustName(t, origin)
	soa := SOA{
		MName:   mustName(t, "ns1."+origin),
		RName:   mustName(t, "hostmaster."+origin),
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minimum: 300,
	}
	soaSet, err := NewRRset(apex, TypeSOA, 3600, [][]byte{soa.AppendData(nil)})
	if err != nil {
		t.Fatalf("NewRRset SOA: %v", err)
	}
	nsSet, err := ParseRRset(apex, TypeNS, 3600, []string{"ns1." + origin}, apex)
	if err != nil {
		t.Fatalf("ParseRRset NS: %v", err)
	}
	sets := append([]RRset{soaSet, nsSet}, extraSets...)
	z, _ := NewZone(apex, sets)
	return z
}

func mustRRset(t *testing.T, owner string, typ Type, texts []string, origin string) RRset {
	t.Helper()
	s, err := ParseRRset(mustName(t, owner), typ, 300, texts, mustName(t, origin))
	if err != nil {
		t.Fatalf("ParseRRset(%s, %s): %v", owner, typ, err)
	}
	return s
}

func TestParseCAARData(t *testing.T) {
	wire := mustRData(t, TypeCAA, `128 issue "letsencrypt.org; validationmethods=dns-01"`)
	rec, err := ParseCAARData(wire)
	if err != nil {
		t.Fatalf("ParseCAARData: %v", err)
	}
	if !rec.Critical || rec.Flags != 128 || rec.Tag != "issue" || rec.Value != "letsencrypt.org; validationmethods=dns-01" {
		t.Fatalf("unexpected CAARecord: %+v", rec)
	}

	// Malformed inputs.
	badCases := [][]byte{
		{},
		{0},
		{0, 0},
		{0, 5, 'a', 'b'},
		{0, 3, 'a', '-', 'b'},
	}
	for i, raw := range badCases {
		if _, err := ParseCAARData(raw); !errors.Is(err, ErrInvalidCAA) {
			t.Fatalf("badCases[%d]: got err=%v, want ErrInvalidCAA", i, err)
		}
	}
}

func TestEvaluateCAANoRecordsAndNilZone(t *testing.T) {
	if res := EvaluateCAA(nil, mustName(t, "example.com."), false, CAACheckRequest{}); !res.Allowed {
		t.Fatalf("nil zone should allow, got %+v", res)
	}

	z := buildTestCAAZone(t, "example.com.")
	res := EvaluateCAA(z, mustName(t, "mail.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !res.Allowed || !res.EffectiveName.IsRoot() {
		t.Fatalf("expected allow when no CAA exists, got %+v", res)
	}

	// Outside zone rejected.
	out := EvaluateCAA(z, mustName(t, "other.org."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if out.Allowed || !strings.Contains(out.Reason, "outside zone") {
		t.Fatalf("outside zone should fail, got %+v", out)
	}
}

func TestEvaluateCAAHierarchyAndWildcardFallback(t *testing.T) {
	z := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "letsencrypt.org"`,
			`0 iodef "mailto:sec@example.com"`,
		}, "example.com."),
		mustRRset(t, "sub.example.com.", TypeCAA, []string{
			`0 issue "pki.goog"`,
		}, "example.com."),
	)

	// 1. Exact host under sub.example.com climbs to sub.example.com (stops before apex!).
	resGTS := EvaluateCAA(z, mustName(t, "api.sub.example.com."), false, CAACheckRequest{
		ProviderName:  "gts",
		CAAIdentities: []string{"pki.goog"},
	})
	if !resGTS.Allowed || !resGTS.EffectiveName.Equal(mustName(t, "sub.example.com.")) || resGTS.MatchedRecord == nil {
		t.Fatalf("expected GTS allowed at sub.example.com, got %+v", resGTS)
	}

	resLEBlockedAtSub := EvaluateCAA(z, mustName(t, "api.sub.example.com."), false, CAACheckRequest{
		ProviderName:  "letsencrypt",
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if resLEBlockedAtSub.Allowed || !resLEBlockedAtSub.EffectiveName.Equal(mustName(t, "sub.example.com.")) {
		t.Fatalf("expected LE blocked by sub.example.com CAA, got %+v", resLEBlockedAtSub)
	}

	// 2. Wildcard at apex with NO issuewild falls back to issue (RFC 8659 §3).
	resWildFallback := EvaluateCAA(z, mustName(t, "*.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !resWildFallback.Allowed || resWildFallback.MatchedRecord == nil || resWildFallback.MatchedRecord.Tag != "issue" {
		t.Fatalf("expected wildcard fallback to issue, got %+v", resWildFallback)
	}
}

func TestEvaluateCAAIssueWildPrecedenceAndExplicitDeny(t *testing.T) {
	z := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "letsencrypt.org"`,
			`0 issuewild ";"`,
		}, "example.com."),
	)

	// Non-wildcard allowed by issue.
	resExact := EvaluateCAA(z, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !resExact.Allowed {
		t.Fatalf("expected non-wildcard allowed, got %+v", resExact)
	}

	// Wildcard explicitly denied by issuewild ";" even though issue allows letsencrypt.org.
	resWild := EvaluateCAA(z, mustName(t, "example.com."), true, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if resWild.Allowed || !strings.Contains(resWild.Reason, `";"`) {
		t.Fatalf("expected wildcard denied by issuewild ';', got %+v", resWild)
	}

	// Zone with only iodef permits issuance.
	zIodef := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 iodef "mailto:security@example.com"`,
		}, "example.com."),
	)
	if res := EvaluateCAA(zIodef, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	}); !res.Allowed {
		t.Fatalf("only iodef should allow, got %+v", res)
	}

	// Zone with only issuewild permits non-wildcard issuance (RFC 8659 §3).
	zWildOnly := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issuewild "letsencrypt.org"`,
		}, "example.com."),
	)
	if res := EvaluateCAA(zWildOnly, mustName(t, "www.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"pki.goog"},
	}); !res.Allowed {
		t.Fatalf("only issuewild should not block non-wildcard, got %+v", res)
	}
}

func TestEvaluateCAARFC8657AccountURIAndValidationMethods(t *testing.T) {
	acct := "https://acme-v02.api.letsencrypt.org/acme/acct/123456"
	z := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "letsencrypt.org; accounturi=` + acct + `; validationmethods=dns-01,http-01"`,
		}, "example.com."),
	)

	// Exact match succeeds.
	ok := EvaluateCAA(z, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities:    []string{"letsencrypt.org"},
		AccountURI:       acct,
		ValidationMethod: "dns-01",
	})
	if !ok.Allowed {
		t.Fatalf("expected RFC 8657 exact match to allow, got %+v", ok)
	}

	// Account URI mismatch blocked with clear reason.
	badAcct := EvaluateCAA(z, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities:    []string{"letsencrypt.org"},
		AccountURI:       "https://acme-v02.api.letsencrypt.org/acme/acct/999999",
		ValidationMethod: "dns-01",
	})
	if badAcct.Allowed || !strings.Contains(badAcct.Reason, "accounturi") {
		t.Fatalf("expected accounturi mismatch block, got %+v", badAcct)
	}

	// Validation method mismatch blocked with clear reason.
	badMethod := EvaluateCAA(z, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities:    []string{"letsencrypt.org"},
		AccountURI:       acct,
		ValidationMethod: "tls-alpn-01",
	})
	if badMethod.Allowed || !strings.Contains(badMethod.Reason, "validationmethods") {
		t.Fatalf("expected validationmethods mismatch block, got %+v", badMethod)
	}

	// Duplicate accounturi or malformed parameters render record unsatisfiable (blocks issuance).
	zMalformed := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "letsencrypt.org; accounturi=a; accounturi=b"`,
			`0 issue "letsencrypt.org; badparamwithoutequals"`,
			`0 issue "letsencrypt.org; validationmethods=dns-01; validationmethods=http-01"`,
			`0 issue "letsencrypt.org; validationmethods=bad_method"`,
		}, "example.com."),
	)
	resMal := EvaluateCAA(zMalformed, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities:    []string{"letsencrypt.org"},
		AccountURI:       "a",
		ValidationMethod: "dns-01",
	})
	if resMal.Allowed || !strings.Contains(resMal.Reason, "malformed") {
		t.Fatalf("malformed CAA parameters should block, got %+v", resMal)
	}
}

func TestEvaluateCAACriticalFlagUnknownTag(t *testing.T) {
	// Critical unknown tag MUST block even when issue authorizes the CA.
	zCrit := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "letsencrypt.org"`,
			`128 unknownprop "future-policy"`,
		}, "example.com."),
	)
	resCrit := EvaluateCAA(zCrit, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if resCrit.Allowed || !strings.Contains(resCrit.Reason, "critical unknown CAA tag") {
		t.Fatalf("critical unknown tag must block, got %+v", resCrit)
	}

	// Non-critical unknown tag + critical known tag MUST allow.
	zNonCrit := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`128 issue "letsencrypt.org"`,
			`0 unknownprop "ignored"`,
		}, "example.com."),
	)
	resNonCrit := EvaluateCAA(zNonCrit, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !resNonCrit.Allowed {
		t.Fatalf("non-critical unknown tag + critical issue should allow, got %+v", resNonCrit)
	}
}

func TestEvaluateCAACNAMEAndDNAMECycleAndExternal(t *testing.T) {
	// 1. Intra-zone CNAME chain to target that has CAA.
	zChain := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "www.example.com.", TypeCNAME, []string{"edge.example.com."}, "example.com."),
		mustRRset(t, "edge.example.com.", TypeCAA, []string{`0 issue "pki.goog"`}, "example.com."),
		mustRRset(t, "example.com.", TypeCAA, []string{`0 issue "letsencrypt.org"`}, "example.com."),
	)
	resChain := EvaluateCAA(zChain, mustName(t, "www.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"pki.goog"},
	})
	if !resChain.Allowed || !resChain.EffectiveName.Equal(mustName(t, "edge.example.com.")) {
		t.Fatalf("intra-zone CNAME CAA: got %+v", resChain)
	}

	// 2. Intra-zone CNAME target has NO CAA -> climbs from Parent(original), NOT Parent(target) (RFC 8659 §3).
	zNoTargetCAA := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "app.sub.example.com.", TypeCNAME, []string{"target.other.example.com."}, "example.com."),
		mustRRset(t, "other.example.com.", TypeCAA, []string{`0 issue "digicert.com"`}, "example.com."),
		mustRRset(t, "sub.example.com.", TypeCAA, []string{`0 issue "letsencrypt.org"`}, "example.com."),
	)
	resClimb := EvaluateCAA(zNoTargetCAA, mustName(t, "app.sub.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !resClimb.Allowed || !resClimb.EffectiveName.Equal(mustName(t, "sub.example.com.")) {
		t.Fatalf("CNAME target without CAA must climb from original parent sub.example.com, got %+v", resClimb)
	}

	// 3. Intra-zone CNAME cycle fails closed.
	zCycle := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "a.example.com.", TypeCNAME, []string{"b.example.com."}, "example.com."),
		mustRRset(t, "b.example.com.", TypeCNAME, []string{"a.example.com."}, "example.com."),
	)
	resCycle := EvaluateCAA(zCycle, mustName(t, "a.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if resCycle.Allowed || !strings.Contains(resCycle.Reason, "CNAME cycle") {
		t.Fatalf("CNAME cycle must fail closed, got %+v", resCycle)
	}

	// 4. External CNAME warns and continues climbing to apex CAA.
	zExt := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "cdn.example.com.", TypeCNAME, []string{"cdn.provider.net."}, "example.com."),
		mustRRset(t, "example.com.", TypeCAA, []string{`0 issue "letsencrypt.org"`}, "example.com."),
	)
	resExt := EvaluateCAA(zExt, mustName(t, "cdn.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !resExt.Allowed || len(resExt.Warnings) == 0 || !strings.Contains(resExt.Warnings[0], "outside zone") {
		t.Fatalf("external CNAME should warn and climb to apex, got %+v", resExt)
	}

	// 5. Intra-zone DNAME redirect follows to target CAA.
	zDNAME := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "old.example.com.", TypeDNAME, []string{"new.example.com."}, "example.com."),
		mustRRset(t, "svc.new.example.com.", TypeCAA, []string{`0 issue "sectigo.com"`}, "example.com."),
	)
	resDNAME := EvaluateCAA(zDNAME, mustName(t, "svc.old.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"sectigo.com"},
	})
	if !resDNAME.Allowed || !resDNAME.EffectiveName.Equal(mustName(t, "svc.new.example.com.")) {
		t.Fatalf("DNAME CAA redirect: got %+v", resDNAME)
	}

	// 6. Delegated subzone warns and climbs to parent CAA.
	zDel := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "delegated.example.com.", TypeNS, []string{"ns1.delegated.example.com."}, "example.com."),
		mustRRset(t, "example.com.", TypeCAA, []string{`0 issue "letsencrypt.org"`}, "example.com."),
	)
	resDel := EvaluateCAA(zDel, mustName(t, "host.delegated.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !resDel.Allowed || len(resDel.Warnings) == 0 || !strings.Contains(resDel.Warnings[0], "delegated subzone") {
		t.Fatalf("delegated subzone should warn and climb to apex, got %+v", resDel)
	}
}

func TestEvaluateCAAProviderQuirksZeroSSLAndDigiCert(t *testing.T) {
	// ZeroSSL quirk: user mistakenly puts zerossl.com instead of sectigo.com.
	zZeroWrong := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "zerossl.com"`,
		}, "example.com."),
	)
	resZero := EvaluateCAA(zZeroWrong, mustName(t, "example.com."), false, CAACheckRequest{
		ProviderName:  "zerossl",
		CAAIdentities: []string{"sectigo.com", "trust-provider.com"},
	})
	if resZero.Allowed {
		t.Fatalf("ZeroSSL with zerossl.com CAA must be blocked, got %+v", resZero)
	}
	if len(resZero.Hints) == 0 || !strings.Contains(resZero.Hints[0], "sectigo.com") {
		t.Fatalf("ZeroSSL block must include sectigo.com hint, got %+v", resZero)
	}

	// ZeroSSL profile misconfigured with zerossl.com in CAAIdentities emits warning.
	resZeroWarn := EvaluateCAA(zZeroWrong, mustName(t, "example.com."), false, CAACheckRequest{
		ProviderName:  "zerossl",
		CAAIdentities: []string{"zerossl.com"},
	})
	if len(resZeroWarn.Warnings) == 0 || !strings.Contains(resZeroWarn.Warnings[0], "sectigo.com") {
		t.Fatalf("ZeroSSL misconfigured profile should warn, got %+v", resZeroWarn)
	}

	// DigiCert quirk 1: issuewild "digicert.com" + issue ";" blocks wildcard because DigiCert includes apex.
	zDigiBlock := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue ";"`,
			`0 issuewild "digicert.com"`,
		}, "example.com."),
	)
	resDigiBlock := EvaluateCAA(zDigiBlock, mustName(t, "example.com."), true, CAACheckRequest{
		ProviderName:  "digicert",
		CAAIdentities: []string{"digicert.com"},
	})
	if resDigiBlock.Allowed || len(resDigiBlock.Hints) == 0 || !strings.Contains(resDigiBlock.Hints[0], `issue "digicert.com"`) {
		t.Fatalf("DigiCert wildcard with issue ';' must block with hint, got %+v", resDigiBlock)
	}

	// DigiCert quirk 2: issuewild "digicert.com" with NO issue records allows but emits advisory warning/hint.
	zDigiWarn := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issuewild "digicert.com"`,
		}, "example.com."),
	)
	resDigiWarn := EvaluateCAA(zDigiWarn, mustName(t, "example.com."), true, CAACheckRequest{
		ProviderName:  "digicert",
		CAAIdentities: []string{"digicert.com"},
	})
	if !resDigiWarn.Allowed || len(resDigiWarn.Warnings) == 0 || len(resDigiWarn.Hints) == 0 {
		t.Fatalf("DigiCert wildcard without issue should allow with warning/hint, got %+v", resDigiWarn)
	}

	// DigiCert quirk 3: both issue "digicert.com" and issuewild "digicert.com" -> clean allow without warnings.
	zDigiClean := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "digicert.com"`,
			`0 issuewild "digicert.com"`,
		}, "example.com."),
	)
	resDigiClean := EvaluateCAA(zDigiClean, mustName(t, "example.com."), true, CAACheckRequest{
		ProviderName:  "digicert",
		CAAIdentities: []string{"digicert.com"},
		IncludeApex:   true,
	})
	if !resDigiClean.Allowed || len(resDigiClean.Warnings) != 0 {
		t.Fatalf("DigiCert with both issue and issuewild should allow cleanly, got %+v", resDigiClean)
	}

	// Generic CA with IncludeApex=true: issuewild allows wildcard, issue blocks apex -> blocked.
	zGenericApex := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue ";"`,
			`0 issuewild "letsencrypt.org"`,
		}, "example.com."),
	)
	resGenericApex := EvaluateCAA(zGenericApex, mustName(t, "example.com."), true, CAACheckRequest{
		ProviderName:  "letsencrypt",
		CAAIdentities: []string{"letsencrypt.org"},
		IncludeApex:   true,
	})
	if resGenericApex.Allowed || !strings.Contains(resGenericApex.Reason, "apex") {
		t.Fatalf("generic IncludeApex with blocked issue must fail, got %+v", resGenericApex)
	}

	// Empty CAAIdentities when CAA records exist blocks with clear reason.
	resNoIDs := EvaluateCAA(zDigiClean, mustName(t, "example.com."), false, CAACheckRequest{})
	if resNoIDs.Allowed || !strings.Contains(resNoIDs.Reason, "no CA identities") {
		t.Fatalf("empty identities with CAA records should fail, got %+v", resNoIDs)
	}
}

func TestEvaluateCAAEdgeCasesForHighCoverage(t *testing.T) {
	// 1. Both accounturi AND validationmethods mismatch across records in RRset.
	zBoth := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "letsencrypt.org; accounturi=https://acct/1"`,
			`0 issue "letsencrypt.org; validationmethods=http-01"`,
		}, "example.com."),
	)
	resBoth := EvaluateCAA(zBoth, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities:    []string{"letsencrypt.org"},
		AccountURI:       "https://acct/2",
		ValidationMethod: "dns-01",
	})
	if resBoth.Allowed || !strings.Contains(resBoth.Reason, "neither accounturi nor validationmethods") {
		t.Fatalf("expected combined accounturi+validationmethods reason, got %+v", resBoth)
	}

	// 2. Malformed issue values: invalid issuer domain, invalid param tag, invalid param value, empty validationmethods.
	zMal := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "."`,
			`0 issue "bad..domain"`,
			`0 issue "letsencrypt.org; =val"`,
			`0 issue "letsencrypt.org; bad!tag=val"`,
			`0 issue "letsencrypt.org; accounturi="`,
			`0 issue "letsencrypt.org; accounturi=has space"`,
			`0 issue "letsencrypt.org; validationmethods=dns-01,"`,
		}, "example.com."),
	)
	resMal := EvaluateCAA(zMal, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities:    []string{"letsencrypt.org"},
		ValidationMethod: "dns-01",
	})
	if resMal.Allowed || !strings.Contains(resMal.Reason, "malformed") {
		t.Fatalf("malformed issue values must block, got %+v", resMal)
	}

	// 3. DigiCert wildcard blocked when only issue ";" exists (no issuewild).
	zDigiNoWild := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "letsencrypt.org"`,
		}, "example.com."),
	)
	resDigiNoWild := EvaluateCAA(zDigiNoWild, mustName(t, "example.com."), true, CAACheckRequest{
		ProviderName:  "digicert",
		CAAIdentities: []string{"digicert.com"},
	})
	if resDigiNoWild.Allowed || len(resDigiNoWild.Hints) == 0 || !strings.Contains(resDigiNoWild.Hints[0], "digicert.com") {
		t.Fatalf("DigiCert wildcard without issuewild should include hint, got %+v", resDigiNoWild)
	}

	// 4. External DNAME warns and climbs to apex CAA.
	zExtDNAME := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "ext.example.com.", TypeDNAME, []string{"target.other.org."}, "example.com."),
		mustRRset(t, "example.com.", TypeCAA, []string{`0 issue "letsencrypt.org"`}, "example.com."),
	)
	resExtDNAME := EvaluateCAA(zExtDNAME, mustName(t, "a.ext.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if !resExtDNAME.Allowed || len(resExtDNAME.Warnings) == 0 || !strings.Contains(resExtDNAME.Warnings[0], "DNAME") {
		t.Fatalf("external DNAME should warn and climb, got %+v", resExtDNAME)
	}

	// 5. Intra-zone DNAME cycle fails closed.
	zDNAMECycle := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "x.example.com.", TypeDNAME, []string{"y.example.com."}, "example.com."),
		mustRRset(t, "y.example.com.", TypeDNAME, []string{"x.example.com."}, "example.com."),
	)
	resDNAMECycle := EvaluateCAA(zDNAMECycle, mustName(t, "a.x.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if resDNAMECycle.Allowed || !strings.Contains(resDNAMECycle.Reason, "DNAME cycle") {
		t.Fatalf("DNAME cycle must fail closed, got %+v", resDNAMECycle)
	}

	// 6. CNAME chain exceeding MaxAliases fails closed.
	chainSets := make([]RRset, 0, MaxAliases+2)
	for i := range MaxAliases + 2 {
		cur := "c" + string(rune('a'+i)) + ".example.com."
		next := "c" + string(rune('a'+i+1)) + ".example.com."
		chainSets = append(chainSets, mustRRset(t, cur, TypeCNAME, []string{next}, "example.com."))
	}
	zLongChain := buildTestCAAZone(t, "example.com.", chainSets...)
	resLong := EvaluateCAA(zLongChain, mustName(t, "ca.example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"letsencrypt.org"},
	})
	if resLong.Allowed || !strings.Contains(resLong.Reason, "maximum CNAME chain") {
		t.Fatalf("long CNAME chain must fail closed, got %+v", resLong)
	}
}

func TestEvaluateCAAStrictRFC8659AndZeroSSLIncludeApex(t *testing.T) {
	// 1. Strict RFC 8659 §4.2 issuer-domain-name and parameter parsing, plus RFC 8657 §4 lowercase validationmethods.
	longLabel := strings.Repeat("a", 64) + ".com"
	longDomain := strings.Repeat("a.", 128) + "com"
	invalidValues := []struct {
		name string
		val  string
	}{
		{"trailing dot", `0 issue "letsencrypt.org."`},
		{"underscore label", `0 issue "bad_label.example.com"`},
		{"leading hyphen", `0 issue "-bad.example.com"`},
		{"trailing hyphen", `0 issue "bad-.example.com"`},
		{"label over 63 chars", `0 issue "` + longLabel + `"`},
		{"domain over 253 chars", `0 issue "` + longDomain + `"`},
		{"double semicolon only", `0 issue ";;"`},
		{"empty leading param segment", `0 issue "letsencrypt.org;;validationmethods=dns-01"`},
		{"trailing semicolon after param", `0 issue "letsencrypt.org; validationmethods=dns-01;"`},
		{"middle empty param segment", `0 issue "letsencrypt.org; validationmethods=dns-01;;accounturi=https://a"`},
		{"whitespace empty param segment", `0 issue "letsencrypt.org; ;"`},
		{"uppercase validationmethods", `0 issue "letsencrypt.org; validationmethods=DNS-01"`},
		{"mixed case validationmethods", `0 issue "letsencrypt.org; validationmethods=dns-01,HTTP-01"`},
	}
	for _, tc := range invalidValues {
		t.Run(tc.name, func(t *testing.T) {
			z := buildTestCAAZone(t, "example.com.",
				mustRRset(t, "example.com.", TypeCAA, []string{tc.val}, "example.com."),
			)
			res := EvaluateCAA(z, mustName(t, "example.com."), false, CAACheckRequest{
				CAAIdentities:    []string{"letsencrypt.org", "bad_label.example.com", "-bad.example.com", "bad-.example.com", longLabel, longDomain},
				AccountURI:       "https://a",
				ValidationMethod: "dns-01",
			})
			if res.Allowed || !strings.Contains(res.Reason, "malformed") {
				t.Fatalf("%s (%s): expected malformed block, got %+v", tc.name, tc.val, res)
			}
		})
	}

	// Valid strict LDH with internal hyphens / punycode and optional bare semicolon without params.
	zValid := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "xn--ca-123.example.com;"`,
		}, "example.com."),
	)
	resValid := EvaluateCAA(zValid, mustName(t, "example.com."), false, CAACheckRequest{
		CAAIdentities: []string{"xn--ca-123.example.com"},
	})
	if !resValid.Allowed {
		t.Fatalf("expected valid strict LDH + bare semicolon to allow, got %+v", resValid)
	}

	// 2. ZeroSSL hint must also fire when IncludeApex fails due to issue "zerossl.com".
	zZeroApex := buildTestCAAZone(t, "example.com.",
		mustRRset(t, "example.com.", TypeCAA, []string{
			`0 issue "zerossl.com"`,
			`0 issuewild "sectigo.com"`,
		}, "example.com."),
	)
	resZeroApex := EvaluateCAA(zZeroApex, mustName(t, "example.com."), true, CAACheckRequest{
		ProviderName:  "zerossl",
		CAAIdentities: []string{"sectigo.com", "trust-provider.com"},
		IncludeApex:   true,
	})
	if resZeroApex.Allowed {
		t.Fatalf("ZeroSSL wildcard+apex with issue zerossl.com must fail, got %+v", resZeroApex)
	}
	if !strings.Contains(resZeroApex.Reason, "apex") {
		t.Fatalf("expected apex block reason, got %+v", resZeroApex)
	}
	if len(resZeroApex.Hints) == 0 || !strings.Contains(resZeroApex.Hints[0], "sectigo.com") {
		t.Fatalf("expected ZeroSSL sectigo.com hint in IncludeApex branch, got %+v", resZeroApex)
	}
}
