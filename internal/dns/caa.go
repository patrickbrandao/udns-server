package dns

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	// caaFlagCritical is the RFC 8659 §4.1.1 Issuer Critical flag (bit 0 = 0x80).
	caaFlagCritical = 0x80
)

// ErrInvalidCAA indicates malformed CAA RDATA.
var ErrInvalidCAA = errors.New("dns: invalid CAA record data")

// CAARecord represents a decoded RFC 8659 CAA resource record.
type CAARecord struct {
	Flags    uint8
	Critical bool
	Tag      string // Lowercase ASCII property tag (e.g. "issue", "issuewild", "iodef")
	Value    string // Raw property value
}

// CAACheckRequest specifies the ACME CA profile parameters checked against local CAA records.
type CAACheckRequest struct {
	// ProviderName is an optional provider/profile hint (e.g. "zerossl", "digicert",
	// "letsencrypt", "gts") used to produce provider-specific diagnostics.
	ProviderName string
	// CAAIdentities lists the CA's authorized issuer domain names (e.g. ["letsencrypt.org"],
	// ["sectigo.com"], ["digicert.com"], ["pki.goog"]).
	CAAIdentities []string
	// AccountURI is the ACME account URI used to evaluate RFC 8657 accounturi parameters.
	AccountURI string
	// ValidationMethod is the ACME validation method (e.g. "dns-01", "dns-account-01",
	// "dns-persist-01") used to evaluate RFC 8657 validationmethods parameters.
	ValidationMethod string
	// IncludeApex indicates that the certificate also requests the base domain alongside a
	// wildcard (e.g. [example.com, *.example.com]).
	IncludeApex bool
}

// CAACheckResult describes the outcome of EvaluateCAA.
type CAACheckResult struct {
	Allowed       bool
	EffectiveName Name
	Records       []CAARecord
	MatchedRecord *CAARecord
	Reason        string
	Warnings      []string
	Hints         []string
}

// ParseCAARData decodes wire-format RFC 8659 CAA RDATA into a CAARecord.
func ParseCAARData(data []byte) (CAARecord, error) {
	if len(data) < 2 {
		return CAARecord{}, fmt.Errorf("%w: truncated header", ErrInvalidCAA)
	}
	flags := data[0]
	tagLen := int(data[1])
	if tagLen == 0 || 2+tagLen > len(data) {
		return CAARecord{}, fmt.Errorf("%w: invalid tag length", ErrInvalidCAA)
	}
	rawTag := data[2 : 2+tagLen]
	if !isCAATag(rawTag) {
		return CAARecord{}, fmt.Errorf("%w: invalid tag characters", ErrInvalidCAA)
	}
	return CAARecord{
		Flags:    flags,
		Critical: flags&caaFlagCritical != 0,
		Tag:      strings.ToLower(string(rawTag)),
		Value:    string(data[2+tagLen:]),
	}, nil
}

func isCAATag(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit {
			return false
		}
	}
	return true
}

// EvaluateCAA performs local RFC 8659 + RFC 8657 CAA evaluation for target inside zone.
// It climbs from target up to zone.Name(), following intra-zone CNAME/DNAME chains with
// cycle detection, respects critical unknown tags (flags & 0x80), evaluates issue/issuewild
// (falling back from issuewild to issue when no issuewild exists), enforces RFC 8657
// accounturi and validationmethods parameters, and attaches clear provider diagnostics
// (such as ZeroSSL requiring sectigo.com and DigiCert requiring issue alongside issuewild).
func EvaluateCAA(zone *Zone, target Name, isWildcard bool, req CAACheckRequest) CAACheckResult {
	if zone == nil {
		return CAACheckResult{
			Allowed: true,
			Reason:  "no zone provided for CAA evaluation",
		}
	}

	// Normalize wildcard target such as "*.example.com." to its base domain "example.com.".
	target = target.Lower()
	if isWildcardName(target) {
		target = target.Parent()
		isWildcard = true
	}

	if !target.IsSubdomainOf(zone.Name()) {
		return CAACheckResult{
			Allowed: false,
			Reason:  fmt.Sprintf("target %s is outside zone %s", target, zone.Name()),
		}
	}

	// Climb hierarchy from target to zone apex (RFC 8659 §3).
	effectiveName, caaSet, warnings, loopErr := findEffectiveCAA(zone, target)
	if loopErr != nil {
		return CAACheckResult{
			Allowed:  false,
			Reason:   loopErr.Error(),
			Warnings: warnings,
		}
	}
	if caaSet == nil {
		return CAACheckResult{
			Allowed:  true,
			Reason:   "no CAA records found in zone",
			Warnings: warnings,
		}
	}

	records := make([]CAARecord, 0, caaSet.Len())
	for rec := range caaSet.Records() {
		parsed, err := ParseCAARData(rec.Data)
		if err != nil {
			return CAACheckResult{
				Allowed:       false,
				EffectiveName: effectiveName,
				Reason:        fmt.Sprintf("malformed CAA record at %s: %v", effectiveName, err),
				Warnings:      warnings,
			}
		}
		records = append(records, parsed)
	}

	return evaluateCAARecords(effectiveName, records, isWildcard, req, warnings)
}

func isWildcardName(n Name) bool {
	return len(n.wire) >= 2 && n.wire[0] == 1 && n.wire[1] == '*'
}

func findEffectiveCAA(zone *Zone, target Name) (effective Name, set *RRset, warnings []string, err error) {
	apex := zone.Name()
	cur := target
	for {
		foundName, foundSet, stepWarnings, stepErr := lookupCAAAtName(zone, cur)
		warnings = append(warnings, stepWarnings...)
		if stepErr != nil {
			return Name{}, nil, warnings, stepErr
		}
		if foundSet != nil {
			return foundName, foundSet, warnings, nil
		}
		if cur.Equal(apex) {
			return Name{}, nil, warnings, nil
		}
		cur = cur.Parent()
	}
}

// lookupCAAAtName resolves CAA at name following intra-zone CNAME/DNAME aliases with cycle
// detection. Per RFC 8659 §3, if an alias target has no CAA records, the caller continues
// tree climbing from Parent(name), not Parent(aliasTarget).
func lookupCAAAtName(zone *Zone, name Name) (effective Name, set *RRset, warnings []string, err error) {
	cur := name.Lower()
	seen := map[string]bool{cur.wire: true}
	for hops := 0; hops <= MaxAliases; hops++ {
		r := zone.Lookup(cur, TypeCAA)
		switch r.Kind {
		case Found:
			s := r.Set
			return cur, &s, warnings, nil
		case Alias:
			next := r.Target().Lower()
			if !next.IsSubdomainOf(zone.Name()) {
				warnings = append(warnings, fmt.Sprintf("CNAME %s -> %s points outside zone %s; external CAA cannot be checked locally", cur, next, zone.Name()))
				return Name{}, nil, warnings, nil
			}
			if seen[next.wire] {
				return Name{}, nil, warnings, fmt.Errorf("CAA evaluation detected CNAME cycle at %s", next)
			}
			seen[next.wire] = true
			cur = next
		case Redirect:
			_, next, synthErr := r.SynthesizeCNAME(cur)
			if synthErr != nil {
				return Name{}, nil, warnings, fmt.Errorf("CAA DNAME synthesis failed at %s: %w", cur, synthErr)
			}
			next = next.Lower()
			if !next.IsSubdomainOf(zone.Name()) {
				warnings = append(warnings, fmt.Sprintf("DNAME %s -> %s points outside zone %s; external CAA cannot be checked locally", cur, next, zone.Name()))
				return Name{}, nil, warnings, nil
			}
			if seen[next.wire] {
				return Name{}, nil, warnings, fmt.Errorf("CAA evaluation detected DNAME cycle at %s", next)
			}
			seen[next.wire] = true
			cur = next
		case Referral:
			warnings = append(warnings, fmt.Sprintf("%s is below a delegated subzone; checking parent CAA in %s", cur, zone.Name()))
			return Name{}, nil, warnings, nil
		default:
			return Name{}, nil, warnings, nil
		}
	}
	return Name{}, nil, warnings, fmt.Errorf("CAA evaluation exceeded maximum CNAME chain length (%d) at %s", MaxAliases, name)
}

func evaluateCAARecords(
	effectiveName Name,
	records []CAARecord,
	isWildcard bool,
	req CAACheckRequest,
	warnings []string,
) CAACheckResult {
	res := CAACheckResult{
		EffectiveName: effectiveName,
		Records:       records,
		Warnings:      warnings,
	}

	// Step 1 (RFC 8659 §4.1.1): Any unknown property tag with the Issuer Critical bit (0x80)
	// MUST cause the CA to refuse issuance.
	for _, r := range records {
		if r.Critical && !isKnownCAATag(r.Tag) {
			res.Allowed = false
			res.Reason = fmt.Sprintf("critical unknown CAA tag %q at %s blocks issuance (RFC 8659 §4.1.1)", r.Tag, effectiveName)
			return res
		}
	}

	var issueRecs, issueWildRecs []CAARecord
	for _, r := range records {
		switch r.Tag {
		case "issue":
			issueRecs = append(issueRecs, r)
		case "issuewild":
			issueWildRecs = append(issueWildRecs, r)
		}
	}

	identities := normalizeCAAIdentities(req.CAAIdentities)
	isZeroSSL := isZeroSSLProfile(req.ProviderName, identities)
	isDigiCert := isDigiCertProfile(req.ProviderName, identities)

	if isZeroSSL && slices.Contains(identities, "zerossl.com") {
		res.Warnings = append(res.Warnings, `ZeroSSL profile CAA identities should use "sectigo.com" instead of "zerossl.com"`)
	}

	// Select governing records for the requested target (RFC 8659 §3).
	relevant := issueRecs
	relevantTag := "issue"
	if isWildcard {
		if len(issueWildRecs) > 0 {
			relevant = issueWildRecs
			relevantTag = "issuewild"
		} else {
			relevant = issueRecs
			relevantTag = "issue"
		}
	}

	// If no governing issue/issuewild property exists (e.g. only iodef, or only issuewild
	// when checking a non-wildcard name), issuance is unrestricted (RFC 8659 §3).
	if len(relevant) == 0 {
		res.Allowed = true
		res.Reason = fmt.Sprintf("CAA at %s contains no governing %s property; issuance permitted", effectiveName, relevantTag)
		return res
	}

	if len(identities) == 0 {
		res.Allowed = false
		res.Reason = fmt.Sprintf("CAA %s records exist at %s but no CA identities were configured", relevantTag, effectiveName)
		return res
	}

	eval := matchCAASet(relevant, identities, req.AccountURI, req.ValidationMethod)
	if eval.matched != nil {
		matchedCopy := *eval.matched
		res.MatchedRecord = &matchedCopy

		// If issuing a wildcard alongside the apex (or DigiCert, which implicitly includes apex
		// with every wildcard), also verify `issue` records when present.
		if isWildcard && len(issueWildRecs) > 0 {
			if len(issueRecs) > 0 {
				apexEval := matchCAASet(issueRecs, identities, req.AccountURI, req.ValidationMethod)
				if apexEval.matched == nil {
					if req.IncludeApex || isDigiCert {
						res.Allowed = false
						res.MatchedRecord = nil
						if isDigiCert {
							res.Reason = fmt.Sprintf("DigiCert wildcard issuance at %s also includes the base domain, which is blocked by CAA issue records", effectiveName)
							res.Hints = append(res.Hints, `DigiCert automatically includes the base domain on wildcard certificates and requires CAA 'issue "digicert.com"' in addition to 'issuewild "digicert.com"'`)
						} else {
							res.Reason = fmt.Sprintf("CAA issuewild at %s allows wildcard, but CAA issue blocks the apex domain", effectiveName)
							if isZeroSSL && apexEval.sawZeroSSL {
								res.Hints = append(res.Hints, `ZeroSSL issues certificates through Sectigo and requires CAA identity "sectigo.com" (using "zerossl.com" causes CA validation failure)`)
							}
						}
						return res
					}
				}
			} else if isDigiCert {
				res.Warnings = append(res.Warnings, `DigiCert automatically includes the base domain on wildcard certificates; keep 'issue "digicert.com"' if you add any CAA issue records`)
				res.Hints = append(res.Hints, `DigiCert recommends adding CAA 'issue "digicert.com"' alongside 'issuewild "digicert.com"'`)
			}
		}

		res.Allowed = true
		res.Reason = fmt.Sprintf("authorized by CAA %s %q at %s", matchedCopy.Tag, matchedCopy.Value, effectiveName)
		return res
	}

	// Issuance blocked: build precise RFC 8659 / RFC 8657 / provider diagnostics.
	res.Allowed = false
	res.Reason = buildCAABlockReason(effectiveName, relevantTag, identities, req, eval)

	if isZeroSSL && eval.sawZeroSSL {
		res.Hints = append(res.Hints, `ZeroSSL issues certificates through Sectigo and requires CAA identity "sectigo.com" (using "zerossl.com" causes CA validation failure)`)
	}
	if isDigiCert && isWildcard && len(issueWildRecs) == 0 {
		res.Hints = append(res.Hints, `DigiCert requires CAA 'issue "digicert.com"' (and optionally 'issuewild "digicert.com"') for wildcard certificates`)
	}
	return res
}

type caaMatchOutcome struct {
	matched          *CAARecord
	hasExplicitDeny  bool
	accountMismatch  bool
	methodMismatch   bool
	malformedCount   int
	sawZeroSSL       bool
	authorizedDomain []string
}

func matchCAASet(records []CAARecord, identities []string, accountURI, validationMethod string) caaMatchOutcome {
	var out caaMatchOutcome
	wantMethod := strings.ToLower(strings.TrimSpace(validationMethod))

	for i := range records {
		rec := &records[i]
		parsed, ok := parseCAAIssueValue(rec.Value)
		if !ok {
			out.malformedCount++
			continue
		}
		if parsed.issuer == "" {
			out.hasExplicitDeny = true
			continue
		}
		if parsed.issuer == "zerossl.com" {
			out.sawZeroSSL = true
		}
		if !slices.Contains(out.authorizedDomain, parsed.issuer) {
			out.authorizedDomain = append(out.authorizedDomain, parsed.issuer)
		}
		if !slices.Contains(identities, parsed.issuer) {
			continue
		}

		// RFC 8657 §3: accounturi exact match when specified in CAA.
		if parsed.hasAccountURI {
			if accountURI == "" || parsed.accountURI != accountURI {
				out.accountMismatch = true
				continue
			}
		}

		// RFC 8657 §4: validationmethods comma-separated match when specified in CAA.
		if parsed.hasValidationMethods {
			if wantMethod == "" || !slices.Contains(parsed.validationMethods, wantMethod) {
				out.methodMismatch = true
				continue
			}
		}

		out.matched = rec
		return out
	}
	return out
}

type parsedCAAIssue struct {
	issuer               string
	hasAccountURI        bool
	accountURI           string
	hasValidationMethods bool
	validationMethods    []string
}

// parseCAAIssueValue parses an RFC 8659 §4.2 / RFC 8657 issue or issuewild property value:
//
//	issue-value = *WSP [issuer-domain-name *WSP] [";" *WSP [parameters *WSP]]
func parseCAAIssueValue(value string) (parsedCAAIssue, bool) {
	var out parsedCAAIssue

	issuerPart, paramPart, hasSemi := strings.Cut(value, ";")
	issuer := strings.ToLower(strings.Trim(issuerPart, " \t"))
	if issuer != "" {
		// RFC 8659 §4.2: issuer-domain-name = label *("." label)
		// Strict LDH labels with no trailing dot.
		if !isCAAIssuerDomain(issuer) {
			return parsedCAAIssue{}, false
		}
		out.issuer = issuer
	}

	if !hasSemi {
		return out, true
	}

	// RFC 8659 §4.2: issue-value = *WSP [issuer-domain-name *WSP] [";" *WSP [parameters *WSP]]
	// Parameters after ";" are optional (e.g. ";" for explicit deny), but when present,
	// empty parameter segments (e.g. ";;" or trailing ";") are invalid.
	if strings.Trim(paramPart, " \t") == "" {
		return out, true
	}

	rawParams := strings.Split(paramPart, ";")
	for _, raw := range rawParams {
		p := strings.Trim(raw, " \t")
		if p == "" {
			return parsedCAAIssue{}, false
		}
		key, val, hasEq := strings.Cut(p, "=")
		if !hasEq {
			return parsedCAAIssue{}, false
		}
		key = strings.ToLower(strings.Trim(key, " \t"))
		val = strings.Trim(val, " \t")
		if !isCAAParamTag(key) || !isCAAParamValue(val) {
			return parsedCAAIssue{}, false
		}

		switch key {
		case "accounturi":
			if out.hasAccountURI {
				// RFC 8657 §3: multiple accounturi parameters render the record unsatisfiable.
				return parsedCAAIssue{}, false
			}
			out.hasAccountURI = true
			out.accountURI = val
		case "validationmethods":
			if out.hasValidationMethods {
				// RFC 8657 §4: multiple validationmethods parameters render the record unsatisfiable.
				return parsedCAAIssue{}, false
			}
			out.hasValidationMethods = true
			// RFC 8657 §4: label = 1*( %x61-7a / DIGIT / "-" ) (strict lowercase ASCII).
			methods := strings.Split(val, ",")
			for _, m := range methods {
				if m == "" || !isCAAMethodLabel(m) {
					return parsedCAAIssue{}, false
				}
				out.validationMethods = append(out.validationMethods, m)
			}
		}
	}

	return out, true
}

func isCAAIssuerDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if !isLowerAlphaNum(lbl[0]) || !isLowerAlphaNum(lbl[len(lbl)-1]) {
			return false
		}
		for i := 1; i < len(lbl)-1; i++ {
			c := lbl[i]
			if !isLowerAlphaNum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func isLowerAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isCAAParamTag(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func isCAAParamValue(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == ';' {
			return false
		}
	}
	return true
}

func isCAAMethodLabel(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func isKnownCAATag(tag string) bool {
	switch tag {
	case "issue", "issuewild", "iodef":
		return true
	default:
		return false
	}
}

func normalizeCAAIdentities(ids []string) []string {
	var out []string
	for _, raw := range ids {
		s := strings.ToLower(strings.TrimSpace(raw))
		s = strings.TrimSuffix(s, ".")
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func isZeroSSLProfile(provider string, identities []string) bool {
	if strings.Contains(strings.ToLower(provider), "zerossl") {
		return true
	}
	return slices.Contains(identities, "sectigo.com") || slices.Contains(identities, "trust-provider.com")
}

func isDigiCertProfile(provider string, identities []string) bool {
	if strings.Contains(strings.ToLower(provider), "digicert") {
		return true
	}
	return slices.Contains(identities, "digicert.com")
}

func buildCAABlockReason(
	effectiveName Name,
	tag string,
	identities []string,
	req CAACheckRequest,
	eval caaMatchOutcome,
) string {
	switch {
	case eval.accountMismatch && eval.methodMismatch:
		return fmt.Sprintf("CAA %s at %s matches CA identity but neither accounturi nor validationmethods (%q) matched", tag, effectiveName, req.ValidationMethod)
	case eval.accountMismatch:
		return fmt.Sprintf("CAA %s at %s restricts issuance by accounturi (RFC 8657), which does not match account %q", tag, effectiveName, req.AccountURI)
	case eval.methodMismatch:
		return fmt.Sprintf("CAA %s at %s restricts validationmethods (RFC 8657), which does not allow %q", tag, effectiveName, req.ValidationMethod)
	case len(eval.authorizedDomain) == 0 && eval.hasExplicitDeny:
		return fmt.Sprintf("CAA %s at %s explicitly prohibits issuance (\";\")", tag, effectiveName)
	case len(eval.authorizedDomain) == 0 && eval.malformedCount > 0:
		return fmt.Sprintf("CAA %s at %s contains only malformed/unsatisfiable values", tag, effectiveName)
	default:
		return fmt.Sprintf("CAA %s at %s authorizes [%s], which does not include [%s]",
			tag, effectiveName, strings.Join(eval.authorizedDomain, ", "), strings.Join(identities, ", "))
	}
}
