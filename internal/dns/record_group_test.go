package dns

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestValidRecordGroupName(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"std-site-01",
		"mail_m365",
		"a-b_c-0",
		"9z",
		strings.Repeat("a", 63),
	}
	for _, name := range valid {
		if !ValidRecordGroupName(name) {
			t.Errorf("ValidRecordGroupName(%q) = false, want true", name)
		}
	}

	invalid := []string{
		"",
		"-leading-hyphen",
		"_leading_underscore",
		"UpperCase",
		"std.site",
		"std site",
		"a/b",
		"a\n",
		"café",
		strings.Repeat("a", 64),
	}
	for _, name := range invalid {
		if ValidRecordGroupName(name) {
			t.Errorf("ValidRecordGroupName(%q) = true, want false", name)
		}
	}
}

func TestParseFormatResolveGroupOwner(t *testing.T) {
	origin := mustName(t, "cliente1.com.")

	tests := []struct {
		rel      string
		wantName string
		wantFmt  string
		wantRes  string
	}{
		{"@", ".", "@", "cliente1.com."},
		{"www", "www.", "www", "www.cliente1.com."},
		{"_dmarc", "_dmarc.", "_dmarc", "_dmarc.cliente1.com."},
		{"*", "*.", "*", "*.cliente1.com."},
		{"*.sub", "*.sub.", "*.sub", "*.sub.cliente1.com."},
		{"a.b.c", "a.b.c.", "a.b.c", "a.b.c.cliente1.com."},
		{`a\.`, `a\..`, `a\.`, `a\..cliente1.com.`},
		{`a\\`, `a\\.`, `a\\`, `a\\.cliente1.com.`},
	}
	for _, tc := range tests {
		n, err := ParseGroupOwner(tc.rel)
		if err != nil {
			t.Fatalf("ParseGroupOwner(%q) unexpected error: %v", tc.rel, err)
		}
		if got := n.String(); got != tc.wantName {
			t.Errorf("ParseGroupOwner(%q).String() = %q, want %q", tc.rel, got, tc.wantName)
		}
		if got := FormatGroupOwner(n); got != tc.wantFmt {
			t.Errorf("FormatGroupOwner(%q) = %q, want %q", n, got, tc.wantFmt)
		}
		res, err := ResolveGroupOwner(n, origin)
		if err != nil {
			t.Fatalf("ResolveGroupOwner(%q, %q) unexpected error: %v", n, origin, err)
		}
		if got := res.String(); got != tc.wantRes {
			t.Errorf("ResolveGroupOwner(%q, %q) = %q, want %q", n, origin, got, tc.wantRes)
		}
	}

	invalid := []string{
		"",
		".",
		"www.",
		"a.b.",
		"@.",
		"@.sub",
		`www\\.`,
		`www\..`,
		".www",
		"a..b",
		"bad name",
		strings.Repeat("a", 64),
		strings.Repeat("a.", 128) + "b",
	}
	for _, rel := range invalid {
		if _, err := ParseGroupOwner(rel); !errors.Is(err, ErrGroupOwner) {
			t.Errorf("ParseGroupOwner(%q) error = %v, want ErrGroupOwner", rel, err)
		}
	}

	// ResolveGroupOwner enforces 255-byte wire limit.
	longRel, err := ParseGroupOwner(strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60))
	if err != nil {
		t.Fatalf("ParseGroupOwner longRel: %v", err)
	}
	if _, err := ResolveGroupOwner(longRel, origin); !errors.Is(err, ErrNameTooLong) {
		t.Errorf("ResolveGroupOwner overflow error = %v, want ErrNameTooLong", err)
	}
}

func TestExpandGroupPlaceholders(t *testing.T) {
	if got := groupValidationOrigin.String(); got != "example.invalid." {
		t.Fatalf("groupValidationOrigin = %q, want example.invalid.", got)
	}

	zone := mustName(t, "Cliente1.COM.")
	tests := []struct {
		raw  string
		zone Name
		want string
	}{
		{"plain text without braces", zone, "plain text without braces"},
		{"{{zone}}", zone, "cliente1.com"},
		{"{{zone_fqdn}}", zone, "cliente1.com."},
		{"v=DMARC1; p=none; rua=mailto:dmarc@{{zone}}", zone, "v=DMARC1; p=none; rua=mailto:dmarc@cliente1.com"},
		{"target={{zone_fqdn}}", zone, "target=cliente1.com."},
		{`\{{zone}}`, zone, `{{zone}}`},
		{`\{{zone_fqdn}}`, zone, `{{zone_fqdn}}`},
		{`\\{{zone}}`, zone, `\\cliente1.com`},
		{`\\{{zone_fqdn}}`, zone, `\\cliente1.com.`},
		{`\\\{{zone}}`, zone, `\\{{zone}}`},
		{`\\\{{zone_fqdn}}`, zone, `\\{{zone_fqdn}}`},
		{`\\\\{{zone}}`, zone, `\\\\cliente1.com`},
		{`{{zone}}{{zone_fqdn}}`, zone, `cliente1.comcliente1.com.`},
		{`\{{zone}}{{zone}}`, zone, `{{zone}}cliente1.com`},
		{`{{zone}}\{{zone_fqdn}}`, zone, `cliente1.com{{zone_fqdn}}`},
		{`\{{zone}}\{{zone_fqdn}}`, zone, `{{zone}}{{zone_fqdn}}`},
		{`{{{zone}}}`, zone, `{cliente1.com}`},
		{`{{{{zone_fqdn}}}}`, zone, `{{cliente1.com.}}`},
		{`\{{{zone}}}`, zone, `\{cliente1.com}`},
		{`foo{{`, zone, `foo{{`},
		{`{{unknown}}`, zone, `{{unknown}}`},
		{`{{ZONE}}`, zone, `{{ZONE}}`},
		{`foo\{{other}}`, zone, `foo\{{other}}`},
		{`"foo \"bar\" \065 {{zone}}"`, zone, `"foo \"bar\" \065 cliente1.com"`},
		{`{{zone}}`, Name{}, ``},
		{`{{zone_fqdn}}`, Name{}, `.`},
	}
	for _, tc := range tests {
		got := ExpandGroupPlaceholders(tc.raw, tc.zone)
		if got != tc.want {
			t.Errorf("ExpandGroupPlaceholders(%q, %q) = %q, want %q", tc.raw, tc.zone, got, tc.want)
		}
	}

	// Single-pass immunity: even if the zone name itself contains "{{zone}}",
	// expansion runs once without recursion or blowup.
	trickyZone := mustName(t, "{{zone}}.test.")
	if got := ExpandGroupPlaceholders("a={{zone}} b={{zone_fqdn}}", trickyZone); got != "a={{zone}}.test b={{zone}}.test." {
		t.Fatalf("single-pass check got %q", got)
	}

	// End-to-end TXT decoding with escaped backslash before numeric zone name.
	numZone := mustName(t, "123.example.")
	rr, err := CompileGroupRRset(GroupRRsetInput{
		Owner:   "@",
		Type:    TypeTXT,
		TTL:     300,
		Records: []string{`"a\{{zone}}"`, `"b\\{{zone}}"`, `"c\\\{{zone}}"`},
	}, numZone)
	if err != nil {
		t.Fatalf("CompileGroupRRset numeric zone TXT: %v", err)
	}
	var decoded []string
	for rec := range rr.Records() {
		// TXT wire format is length-prefixed character-string(s).
		decoded = append(decoded, string(rec.Data[1:]))
	}
	slices.Sort(decoded)
	wantDecoded := []string{`a{{zone}}`, `b\123.example`, `c\{{zone}}`}
	if !slices.Equal(decoded, wantDecoded) {
		t.Fatalf("decoded TXT = %q, want %q", decoded, wantDecoded)
	}
}

func TestCompileGroupRRsetRelativeAndAbsoluteNamesAllSpec021Types(t *testing.T) {
	origin := mustName(t, "Cliente1.COM.")

	cases := []struct {
		name    string
		owner   string
		typ     Type
		records []string
		want    []string
	}{
		{
			name:    "CNAME relative",
			owner:   "blog",
			typ:     TypeCNAME,
			records: []string{"web"},
			want:    []string{"web.cliente1.com."},
		},
		{
			name:    "CNAME apex ref",
			owner:   "www",
			typ:     TypeCNAME,
			records: []string{"@"},
			want:    []string{"cliente1.com."},
		},
		{
			name:    "CNAME absolute",
			owner:   "cdn",
			typ:     TypeCNAME,
			records: []string{"proxy.cdn.net."},
			want:    []string{"proxy.cdn.net."},
		},
		{
			name:    "MX relative apex and absolute",
			owner:   "@",
			typ:     TypeMX,
			records: []string{"10 mail", "20 @", "30 mx.external.net."},
			want:    []string{"10 mail.cliente1.com.", "20 cliente1.com.", "30 mx.external.net."},
		},
		{
			name:    "SRV relative apex and absolute",
			owner:   "_sip._tcp",
			typ:     TypeSRV,
			records: []string{"10 5 5060 sip", "20 5 5060 @", "30 5 5060 sip.external.net."},
			want:    []string{"10 5 5060 sip.cliente1.com.", "20 5 5060 cliente1.com.", "30 5 5060 sip.external.net."},
		},
		{
			name:    "PTR relative apex and absolute",
			owner:   "1",
			typ:     TypePTR,
			records: []string{"host", "@", "ptr.external.net."},
			want:    []string{"cliente1.com.", "host.cliente1.com.", "ptr.external.net."},
		},
		{
			name:    "NS subdelegation relative apex and absolute",
			owner:   "sub",
			typ:     TypeNS,
			records: []string{"ns1", "@", "ns1.external.net."},
			want:    []string{"cliente1.com.", "ns1.cliente1.com.", "ns1.external.net."},
		},
		{
			name:    "DNAME relative",
			owner:   "old",
			typ:     TypeDNAME,
			records: []string{"new"},
			want:    []string{"new.cliente1.com."},
		},
		{
			name:    "DNAME absolute",
			owner:   "legacy",
			typ:     TypeDNAME,
			records: []string{"target.external.net."},
			want:    []string{"target.external.net."},
		},
		{
			name:    "SVCB relative apex root absolute and params placeholder",
			owner:   "_svc",
			typ:     TypeSVCB,
			records: []string{`1 svc alpn="h2" dohpath="/dns/{{zone}}"`, `2 @ alpn="h2"`, `3 . alpn="h2" key65280="{{zone_fqdn}}"`, `4 cdn.net. alpn="h2"`},
			want:    []string{`1 svc.cliente1.com. alpn="h2" dohpath="/dns/cliente1.com"`, `2 cliente1.com. alpn="h2"`, `3 . alpn="h2" key65280="cliente1.com."`, `4 cdn.net. alpn="h2"`},
		},
		{
			name:    "HTTPS relative absolute and escaped placeholder",
			owner:   "@",
			typ:     TypeHTTPS,
			records: []string{`1 edge alpn="h2,h3" dohpath="/{{zone}}"`, `2 cdn.net. alpn="h2" key65280="lit=\{{zone}}&z={{zone_fqdn}}"`},
			want:    []string{`1 edge.cliente1.com. alpn="h2,h3" dohpath="/cliente1.com"`, `2 cdn.net. alpn="h2" key65280="lit={{zone}}&z=cliente1.com."`},
		},
		{
			name:    "NAPTR relative apex and absolute",
			owner:   "@",
			typ:     TypeNAPTR,
			records: []string{`10 10 "s" "SIP+D2U" "" _sip._udp`, `20 10 "s" "SIP+D2U" "" @`, `30 10 "s" "SIP+D2U" "" sip.external.net.`},
			want:    []string{`10 10 "s" "SIP+D2U" "" _sip._udp.cliente1.com.`, `20 10 "s" "SIP+D2U" "" cliente1.com.`, `30 10 "s" "SIP+D2U" "" sip.external.net.`},
		},
		{
			name:    "KX relative apex and absolute",
			owner:   "@",
			typ:     TypeKX,
			records: []string{"10 kx", "20 @", "30 kx.external.net."},
			want:    []string{"10 kx.cliente1.com.", "20 cliente1.com.", "30 kx.external.net."},
		},
		{
			name:    "AFSDB relative apex and absolute",
			owner:   "@",
			typ:     TypeAFSDB,
			records: []string{"1 afs", "2 @", "3 afs.external.net."},
			want:    []string{"1 afs.cliente1.com.", "2 cliente1.com.", "3 afs.external.net."},
		},
		{
			name:    "RP relative apex and absolute",
			owner:   "@",
			typ:     TypeRP,
			records: []string{"mbox txt", "@ @", "admin.ext.net. info.ext.net."},
			want:    []string{"admin.ext.net. info.ext.net.", "cliente1.com. cliente1.com.", "mbox.cliente1.com. txt.cliente1.com."},
		},
		{
			name:    "TXT placeholders",
			owner:   "_dmarc",
			typ:     TypeTXT,
			records: []string{`"v=DMARC1; p=reject; rua=mailto:dmarc@{{zone}}"`, `"fqdn={{zone_fqdn}} lit=\{{zone}}"`},
			want:    []string{`"fqdn=cliente1.com. lit={{zone}}"`, `"v=DMARC1; p=reject; rua=mailto:dmarc@cliente1.com"`},
		},
		{
			name:    "CAA placeholders",
			owner:   "@",
			typ:     TypeCAA,
			records: []string{`0 iodef "mailto:security@{{zone}}"`, `0 issue "{{zone}}"`},
			want:    []string{`0 iodef "mailto:security@cliente1.com"`, `0 issue "cliente1.com"`},
		},
		{
			name:    "URI placeholders",
			owner:   "_http._tcp",
			typ:     TypeURI,
			records: []string{`10 1 "https://{{zone}}/app"`, `20 1 "https://{{zone_fqdn}}"`},
			want:    []string{`10 1 "https://cliente1.com/app"`, `20 1 "https://cliente1.com."`},
		},
		{
			name:    "RESINFO placeholders",
			owner:   "@",
			typ:     TypeRESINFO,
			records: []string{`"qname-minimization=yes" "infourl=https://{{zone}}/info"`},
			want:    []string{`"qname-minimization=yes" "infourl=https://cliente1.com/info"`},
		},
		{
			name:    "HINFO does not expand placeholders",
			owner:   "@",
			typ:     TypeHINFO,
			records: []string{`"{{zone}}" "linux"`},
			want:    []string{`"{{zone}}" "linux"`},
		},
		{
			name:    "generic RFC 3597 TYPE731",
			owner:   "custom",
			typ:     Type(731),
			records: []string{`\# 4 0a000001`},
			want:    []string{`\# 4 0a000001`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := GroupRRsetInput{
				Owner:   tc.owner,
				Type:    tc.typ,
				TTL:     300,
				Records: tc.records,
			}
			if err := ValidateGroupRRset(in); err != nil {
				t.Fatalf("ValidateGroupRRset(%s): %v", tc.name, err)
			}
			rr, err := CompileGroupRRset(in, origin)
			if err != nil {
				t.Fatalf("CompileGroupRRset(%s): %v", tc.name, err)
			}
			var got []string
			for rec := range rr.Records() {
				got = append(got, string(AppendData(nil, rec.Type, rec.Data)))
			}
			slices.Sort(got)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("records = %q, want %q", got, want)
			}
		})
	}
}

func TestValidateGroupRRsetErrors(t *testing.T) {
	tests := []struct {
		name string
		in   GroupRRsetInput
		want error
	}{
		{
			name: "invalid owner trailing dot",
			in:   GroupRRsetInput{Owner: "www.", Type: TypeA, TTL: 300, Records: []string{"192.0.2.1"}},
			want: ErrGroupOwner,
		},
		{
			name: "SOA forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeSOA, TTL: 300, Records: []string{"ns1.example. admin.example. 1 3600 600 86400 300"}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "RRSIG forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeRRSIG, TTL: 300, Records: []string{`\# 1 00`}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "NSEC forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeNSEC, TTL: 300, Records: []string{"next.example. A"}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "DNSKEY forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeDNSKEY, TTL: 300, Records: []string{"257 3 13 AAAA"}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "NSEC3 forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeNSEC3, TTL: 300, Records: []string{`\# 1 00`}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "NSEC3PARAM forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeNSEC3PARAM, TTL: 300, Records: []string{"1 0 0 -"}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "OPT forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeOPT, TTL: 300, Records: []string{`\# 0`}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "obsolete SPF forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeSPF, TTL: 300, Records: []string{`"v=spf1 -all"`}},
			want: ErrGroupTypeForbidden,
		},
		{
			name: "apex NS forbidden by default",
			in:   GroupRRsetInput{Owner: "@", Type: TypeNS, TTL: 300, Records: []string{"ns1.example.net."}},
			want: ErrGroupApexNSForbidden,
		},
		{
			name: "merge on CNAME forbidden",
			in:   GroupRRsetInput{Owner: "www", Type: TypeCNAME, TTL: 300, Records: []string{"target.example.net."}, Merge: true},
			want: ErrGroupMergeSingleton,
		},
		{
			name: "merge on DNAME forbidden",
			in:   GroupRRsetInput{Owner: "sub", Type: TypeDNAME, TTL: 300, Records: []string{"target.example.net."}, Merge: true},
			want: ErrGroupMergeSingleton,
		},
		{
			name: "apex CNAME forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeCNAME, TTL: 300, Records: []string{"target.example.net."}},
			want: ErrApexCNAME,
		},
		{
			name: "empty records",
			in:   GroupRRsetInput{Owner: "www", Type: TypeA, TTL: 300},
			want: ErrRRsetEmpty,
		},
		{
			name: "TTL exceeds MaxTTL",
			in:   GroupRRsetInput{Owner: "www", Type: TypeA, TTL: MaxTTL + 1, Records: []string{"192.0.2.1"}},
			want: ErrTTL,
		},
		{
			name: "weights on TXT forbidden",
			in:   GroupRRsetInput{Owner: "@", Type: TypeTXT, TTL: 300, Records: []string{`"a"`}, Weights: []uint32{10}},
			want: ErrWeightedType,
		},
		{
			name: "weights count mismatch",
			in:   GroupRRsetInput{Owner: "www", Type: TypeA, TTL: 300, Records: []string{"192.0.2.1", "192.0.2.2"}, Weights: []uint32{10}},
			want: ErrWeightedWeight,
		},
		{
			name: "weights zero value",
			in:   GroupRRsetInput{Owner: "www", Type: TypeAAAA, TTL: 300, Records: []string{"2001:db8::1"}, Weights: []uint32{0}},
			want: ErrWeightedWeight,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateGroupRRset(tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateGroupRRset(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// Apex NS allowed when AllowApexNS is true.
	if err := ValidateGroupRRset(GroupRRsetInput{
		Owner:       "@",
		Type:        TypeNS,
		TTL:         3600,
		Records:     []string{"ns1.example.net."},
		AllowApexNS: true,
	}); err != nil {
		t.Fatalf("apex NS with AllowApexNS=true failed: %v", err)
	}

	// Valid weighted A RRset passes.
	if err := ValidateGroupRRset(GroupRRsetInput{
		Owner:   "www",
		Type:    TypeA,
		TTL:     300,
		Records: []string{"192.0.2.2", "192.0.2.1"},
		Weights: []uint32{80, 20},
	}); err != nil {
		t.Fatalf("weighted A RRset failed: %v", err)
	}

	// Invalid syntax returns *RecordError.
	var recErr *RecordError
	if err := ValidateGroupRRset(GroupRRsetInput{
		Owner:   "www",
		Type:    TypeA,
		TTL:     300,
		Records: []string{"not-an-ip"},
	}); !errors.As(err, &recErr) {
		t.Fatalf("invalid syntax error = %v, want *RecordError", err)
	}
}

func TestLayerKindString(t *testing.T) {
	tests := []struct {
		kind LayerKind
		want string
	}{
		{LayerViewOwn, "view_own"},
		{LayerViewGroup, "view_group"},
		{LayerZoneOwn, "zone_own"},
		{LayerZoneGroup, "zone_group"},
		{LayerTemplate, "template"},
		{LayerKind(99), "unknown"},
	}
	for _, tc := range tests {
		if got := tc.kind.String(); got != tc.want {
			t.Errorf("LayerKind(%d).String() = %q, want %q", tc.kind, got, tc.want)
		}
	}
}

func TestComposeZoneLayersPrecedenceAndGroupOrder(t *testing.T) {
	origin := mustName(t, "cliente1.com.")
	tplOrigin := mustName(t, "tpl.example.")

	soa := mustParseRRset(t, origin, TypeSOA, 3600, []string{"ns1.cliente1.com. admin.cliente1.com. 1 3600 600 86400 300"}, origin)
	ns := mustParseRRset(t, origin, TypeNS, 3600, []string{"ns1.cliente1.com."}, origin)
	viewOwnA := mustParseRRset(t, mustName(t, "app.cliente1.com."), TypeA, 60, []string{"10.0.0.1"}, origin)
	zoneOwnA := mustParseRRset(t, mustName(t, "app.cliente1.com."), TypeA, 300, []string{"203.0.113.1"}, origin)
	zoneOwnWeb := mustParseRRset(t, mustName(t, "web.cliente1.com."), TypeA, 300, []string{"203.0.113.2"}, origin)
	tplA := mustParseRRset(t, mustName(t, "tplonly.tpl.example."), TypeA, 600, []string{"198.51.100.9"}, tplOrigin)
	tplShadowed := mustParseRRset(t, mustName(t, "web.tpl.example."), TypeA, 600, []string{"198.51.100.8"}, tplOrigin)
	tplSOA := mustParseRRset(t, tplOrigin, TypeSOA, 3600, []string{"ns1.tpl.example. admin.tpl.example. 99 3600 600 86400 300"}, tplOrigin)

	layers := []CompositionLayer{
		{
			Kind: LayerViewOwn,
			Sets: []CompositionSet{{RRset: viewOwnA}},
		},
		{
			Kind:      LayerViewGroup,
			GroupName: "vg-internal",
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "app", Type: TypeA, TTL: 120, Records: []string{"10.0.0.99"}}},
				{Group: &GroupRRsetInput{Owner: "vpn", Type: TypeA, TTL: 120, Records: []string{"10.0.1.1"}}},
			},
		},
		{
			Kind:      LayerViewGroup,
			GroupName: "vg-disabled",
			Disabled:  true,
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "never", Type: TypeA, TTL: 120, Records: []string{"10.0.9.9"}}},
			},
		},
		{
			Kind: LayerZoneOwn,
			Sets: []CompositionSet{{RRset: soa}, {RRset: ns}, {RRset: zoneOwnA}, {RRset: zoneOwnWeb}},
		},
		{
			Kind:      LayerZoneGroup,
			GroupName: "g1",
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "web", Type: TypeA, TTL: 300, Records: []string{"192.0.2.10"}}},
				{Group: &GroupRRsetInput{Owner: "shared", Type: TypeA, TTL: 300, Records: []string{"192.0.2.11"}}},
				{Group: &GroupRRsetInput{Owner: "off", Type: TypeA, TTL: 300, Records: []string{"192.0.2.12"}, Disabled: true}},
			},
		},
		{
			Kind:      LayerZoneGroup,
			GroupName: "g2",
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "shared", Type: TypeA, TTL: 600, Records: []string{"192.0.2.22"}}},
			},
		},
		{
			Kind:           LayerTemplate,
			TemplateOrigin: tplOrigin,
			Sets:           []CompositionSet{{RRset: tplSOA}, {RRset: tplA}, {RRset: tplShadowed}},
		},
	}

	comp := ComposeZoneLayers(origin, layers)
	if len(comp.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", comp.Warnings)
	}

	z, problems := NewZone(origin, comp.Sets)
	for _, p := range problems {
		if !p.Warning {
			t.Fatalf("unexpected zone error: %v", p)
		}
	}

	assertSingleRecord(t, z, "app.cliente1.com.", TypeA, "10.0.0.1")         // view_own beats view_group and zone_own
	assertSingleRecord(t, z, "vpn.cliente1.com.", TypeA, "10.0.1.1")         // view_group
	assertSingleRecord(t, z, "web.cliente1.com.", TypeA, "203.0.113.2")      // zone_own beats g1 and template
	assertSingleRecord(t, z, "shared.cliente1.com.", TypeA, "192.0.2.11")    // g1 beats g2
	assertSingleRecord(t, z, "tplonly.cliente1.com.", TypeA, "198.51.100.9") // template
	if _, ok := z.FindSet(mustName(t, "never.cliente1.com."), TypeA); ok {
		t.Fatal("disabled group layer leaked record")
	}
	if _, ok := z.FindSet(mustName(t, "off.cliente1.com."), TypeA); ok {
		t.Fatal("disabled group RRset leaked record")
	}

	// Verify Entries carry overridden provenance cleanly.
	var foundSharedActive, foundSharedOverridden bool
	for _, e := range comp.Entries {
		if e.Owner.Equal(mustName(t, "shared.cliente1.com.")) && e.Type == TypeA {
			if !e.Overridden && e.Origin == OriginGroup && e.SourceGroup == "g1" {
				foundSharedActive = true
			}
			if e.Overridden && e.Origin == OriginGroup && e.SourceGroup == "g2" {
				foundSharedOverridden = true
			}
		}
	}
	if !foundSharedActive || !foundSharedOverridden {
		t.Fatalf("expected active g1 and overridden g2 entries for shared.cliente1.com., got %+v", comp.Entries)
	}

	// Reversing [g1, g2] -> [g2, g1] flips shared.cliente1.com. to g2.
	layers[4], layers[5] = layers[5], layers[4]
	comp2 := ComposeZoneLayers(origin, layers)
	z2, _ := NewZone(origin, comp2.Sets)
	assertSingleRecord(t, z2, "shared.cliente1.com.", TypeA, "192.0.2.22")
}

func TestComposeZoneLayersMergeDeduplicationTTLAndOverrideGroups(t *testing.T) {
	origin := mustName(t, "cliente1.com.")
	soa := mustParseRRset(t, origin, TypeSOA, 3600, []string{"ns1.cliente1.com. admin.cliente1.com. 1 3600 600 86400 300"}, origin)
	ns := mustParseRRset(t, origin, TypeNS, 3600, []string{"ns1.cliente1.com."}, origin)
	zoneTXT := mustParseRRset(t, origin, TypeTXT, 120, []string{`"v=spf1 mx -all"`}, origin)
	zoneMX := mustParseRRset(t, origin, TypeMX, 300, []string{"10 MAIL.cliente1.com."}, origin)
	zoneOverrideTXT := mustParseRRset(t, mustName(t, "locked.cliente1.com."), TypeTXT, 180, []string{`"only-local"`}, origin)

	comp := ComposeZoneLayers(origin, []CompositionLayer{
		{
			Kind: LayerZoneOwn,
			Sets: []CompositionSet{
				{RRset: soa},
				{RRset: ns},
				{RRset: zoneTXT},
				{RRset: zoneMX},
				{RRset: zoneOverrideTXT, OverrideGroups: true},
			},
		},
		{
			Kind:      LayerZoneGroup,
			GroupName: "g1",
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{
					Owner:   "@",
					Type:    TypeTXT,
					TTL:     900,
					Records: []string{`"v=spf1 mx -all"`, `"verify={{zone}}"`},
					Merge:   true,
				}},
				{Group: &GroupRRsetInput{
					Owner:   "@",
					Type:    TypeMX,
					TTL:     900,
					Records: []string{"10 mail", "20 backup.mx.net."},
					Merge:   true,
				}},
				{Group: &GroupRRsetInput{
					Owner:   "locked",
					Type:    TypeTXT,
					TTL:     600,
					Records: []string{`"from-g1"`},
					Merge:   true,
				}},
				{Group: &GroupRRsetInput{
					Owner:   "groupsonly",
					Type:    TypeCAA,
					TTL:     400,
					Records: []string{`0 issue "ca1.example"`},
					Merge:   true,
				}},
			},
		},
		{
			Kind:      LayerZoneGroup,
			GroupName: "g2",
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{
					Owner:   "@",
					Type:    TypeTXT,
					TTL:     60,
					Records: []string{`"verify={{zone}}"`, `"dmarc={{zone_fqdn}}"`},
					Merge:   true,
				}},
				{Group: &GroupRRsetInput{
					Owner:   "@",
					Type:    TypeTXT,
					TTL:     60,
					Records: []string{`"shadowed-non-merge"`},
					Merge:   false,
				}},
				{Group: &GroupRRsetInput{
					Owner:   "groupsonly",
					Type:    TypeCAA,
					TTL:     900,
					Records: []string{`0 iodef "mailto:sec@{{zone}}"`},
					Merge:   true,
				}},
			},
		},
	})

	if len(comp.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", comp.Warnings)
	}
	z, _ := NewZone(origin, comp.Sets)

	// @ TXT merged zone + g1 + g2, deduplicated, preserving zone_own TTL=120.
	txtSet, ok := z.FindSet(origin, TypeTXT)
	if !ok {
		t.Fatal("@ TXT missing")
	}
	if txtSet.TTL != 120 {
		t.Fatalf("@ TXT TTL = %d, want 120 (highest precedence)", txtSet.TTL)
	}
	gotTXT := rrsetStrings(txtSet)
	wantTXT := []string{`"dmarc=cliente1.com."`, `"v=spf1 mx -all"`, `"verify=cliente1.com"`}
	if !slices.Equal(gotTXT, wantTXT) {
		t.Fatalf("@ TXT = %q, want %q", gotTXT, wantTXT)
	}

	// @ MX deduplicated case-insensitively (10 MAIL.cliente1.com. vs 10 mail.cliente1.com.).
	mxSet, ok := z.FindSet(origin, TypeMX)
	if !ok {
		t.Fatal("@ MX missing")
	}
	if mxSet.TTL != 300 || mxSet.Len() != 2 {
		t.Fatalf("@ MX ttl=%d len=%d records=%q", mxSet.TTL, mxSet.Len(), rrsetStrings(mxSet))
	}

	// locked TXT had override_groups: true, blocking g1's merge: true.
	assertSingleRecord(t, z, "locked.cliente1.com.", TypeTXT, `"only-local"`)

	// groupsonly CAA merged g1 + g2, preserving g1's TTL=400 and recording MergedFrom=[g1, g2].
	caaSet, ok := z.FindSet(mustName(t, "groupsonly.cliente1.com."), TypeCAA)
	if !ok {
		t.Fatal("groupsonly CAA missing")
	}
	if caaSet.TTL != 400 || caaSet.Len() != 2 {
		t.Fatalf("groupsonly CAA ttl=%d len=%d", caaSet.TTL, caaSet.Len())
	}

	var checkedApexTXT, checkedLockedOverridden, checkedGroupsOnly bool
	for _, e := range comp.Entries {
		switch {
		case e.Owner.Equal(origin) && e.Type == TypeTXT && !e.Overridden:
			checkedApexTXT = true
			if e.Origin != OriginDirect || !slices.Equal(e.MergedFrom, []string{"g1", "g2"}) || !e.Merge {
				t.Fatalf("unexpected apex TXT entry: %+v", e)
			}
		case e.Owner.Equal(mustName(t, "locked.cliente1.com.")) && e.Type == TypeTXT && e.Overridden:
			checkedLockedOverridden = true
			if e.SourceGroup != "g1" || !e.Merge {
				t.Fatalf("unexpected locked overridden entry: %+v", e)
			}
		case e.Owner.Equal(mustName(t, "groupsonly.cliente1.com.")) && e.Type == TypeCAA && !e.Overridden:
			checkedGroupsOnly = true
			if e.Origin != OriginGroup || e.SourceGroup != "g1" || !slices.Equal(e.MergedFrom, []string{"g1", "g2"}) {
				t.Fatalf("unexpected groupsonly CAA entry: %+v", e)
			}
		}
	}
	if !checkedApexTXT || !checkedLockedOverridden || !checkedGroupsOnly {
		t.Fatalf("missing expected entries: apex=%v locked=%v groupsonly=%v", checkedApexTXT, checkedLockedOverridden, checkedGroupsOnly)
	}
}

func TestComposeZoneLayersDisabledDirectAndOverrideGroups(t *testing.T) {
	origin := mustName(t, "cliente1.com.")
	disFallback := mustParseRRset(t, mustName(t, "a.cliente1.com."), TypeA, 300, []string{"192.0.2.1"}, origin)
	disBlocked := mustParseRRset(t, mustName(t, "b.cliente1.com."), TypeA, 300, []string{"192.0.2.2"}, origin)

	comp := ComposeZoneLayers(origin, []CompositionLayer{
		{
			Kind: LayerZoneOwn,
			Sets: []CompositionSet{
				{RRset: disFallback, Disabled: true, OverrideGroups: false, Weights: []uint32{50}},
				{RRset: disBlocked, Disabled: true, OverrideGroups: true},
				{Disabled: true}, // empty RRset skipped cleanly
			},
		},
		{
			Kind:      LayerZoneGroup,
			GroupName: "g1",
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "a", Type: TypeA, TTL: 300, Records: []string{"198.51.100.1"}}},
				{Group: &GroupRRsetInput{Owner: "b", Type: TypeA, TTL: 300, Records: []string{"198.51.100.2"}, Merge: true}},
			},
		},
	})

	z, _ := NewZone(origin, comp.Sets)
	// a.cliente1.com. falls back to g1 because disabled direct record had OverrideGroups=false.
	assertSingleRecord(t, z, "a.cliente1.com.", TypeA, "198.51.100.1")
	// b.cliente1.com. is absent from DNS because disabled direct record had OverrideGroups=true.
	if _, ok := z.FindSet(mustName(t, "b.cliente1.com."), TypeA); ok {
		t.Fatal("b.cliente1.com. should be suppressed by disabled direct OverrideGroups=true")
	}

	var sawDisabledB, sawOverriddenB bool
	for _, e := range comp.Entries {
		if e.Owner.Equal(mustName(t, "b.cliente1.com.")) && e.Type == TypeA {
			if e.Disabled && e.OverrideGroups && e.Origin == OriginDirect {
				sawDisabledB = true
			}
			if e.Overridden && e.Origin == OriginGroup && e.SourceGroup == "g1" {
				sawOverriddenB = true
			}
		}
	}
	if !sawDisabledB || !sawOverriddenB {
		t.Fatalf("expected disabled direct and overridden group entries for b, got %+v", comp.Entries)
	}
}

func TestComposeZoneLayersMerge32KBCap(t *testing.T) {
	origin := mustName(t, "cliente1.com.")
	owner := mustName(t, "big.cliente1.com.")

	// Fill ~30 KB in zone_own with 120 distinct TXT records (~250 bytes each).
	baseRecs := make([]string, 0, 110)
	for i := range 110 {
		payload := strings.Repeat("x", 240) + string(rune('a'+i/26)) + string(rune('a'+i%26))
		baseRecs = append(baseRecs, `"`+payload+`"`)
	}
	baseTXT := mustParseRRset(t, owner, TypeTXT, 300, baseRecs, origin)

	// Group adds 30 more 240-byte TXT records with merge: true; some fit, rest overflow 32 KB.
	extraRecs := make([]string, 0, 30)
	for i := range 30 {
		payload := strings.Repeat("y", 240) + string(rune('a'+i/26)) + string(rune('a'+i%26))
		extraRecs = append(extraRecs, `"`+payload+`"`)
	}

	comp := ComposeZoneLayers(origin, []CompositionLayer{
		{
			Kind: LayerZoneOwn,
			Sets: []CompositionSet{{RRset: baseTXT}},
		},
		{
			Kind:      LayerZoneGroup,
			GroupName: "g-big",
			Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "big", Type: TypeTXT, TTL: 600, Records: extraRecs, Merge: true}},
			},
		},
	})

	if len(comp.Warnings) != 1 || comp.Warnings[0].Code != WarningGroupRecordInvalid || comp.Warnings[0].SourceGroup != "g-big" {
		t.Fatalf("expected 1 group_record_invalid warning, got %+v", comp.Warnings)
	}
	if len(comp.Sets) != 1 {
		t.Fatalf("expected 1 RRset, got %d", len(comp.Sets))
	}
	merged := comp.Sets[0]
	if merged.Len() <= baseTXT.Len() || merged.Len() >= baseTXT.Len()+len(extraRecs) {
		t.Fatalf("expected partial merge under 32 KB cap: base=%d merged=%d total=%d", baseTXT.Len(), merged.Len(), baseTXT.Len()+len(extraRecs))
	}
	totalWire := 0
	for rec := range merged.Records() {
		totalWire += recordLen(merged.Name, rec.Data)
	}
	if totalWire > MaxRRsetLen {
		t.Fatalf("merged wire length %d exceeds MaxRRsetLen %d", totalWire, MaxRRsetLen)
	}
}

func TestComposeZoneLayersWeightsAndAutoHints(t *testing.T) {
	origin := mustName(t, "cliente1.com.")

	t.Run("all weighted merge aligns weights canonically and higher precedence wins duplicate weight", func(t *testing.T) {
		zoneA := mustParseRRset(t, mustName(t, "lb.cliente1.com."), TypeA, 60, []string{"192.0.2.20"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{
				Kind: LayerZoneOwn,
				Sets: []CompositionSet{{RRset: zoneA, Weights: []uint32{80}}},
			},
			{
				Kind:      LayerZoneGroup,
				GroupName: "g-lb",
				Sets: []CompositionSet{
					{Group: &GroupRRsetInput{
						Owner:   "lb",
						Type:    TypeA,
						TTL:     300,
						Records: []string{"192.0.2.20", "192.0.2.10"},
						Weights: []uint32{5, 20},
						Merge:   true,
					}},
					{Group: &GroupRRsetInput{
						Owner:   "solo",
						Type:    TypeA,
						TTL:     300,
						Records: []string{"192.0.2.30", "192.0.2.15"},
						Weights: []uint32{75, 25},
					}},
					{Group: &GroupRRsetInput{
						Owner:     "@",
						Type:      TypeHTTPS,
						TTL:       300,
						Records:   []string{`1 . alpn="h2"`},
						AutoHints: true,
					}},
				},
			},
		})
		if len(comp.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", comp.Warnings)
		}
		lbKey := ComposedSetKey{Owner: mustName(t, "lb.cliente1.com."), Type: TypeA}
		// Canonical order: 192.0.2.10 (weight 20) then 192.0.2.20 (weight 80 from zone_own).
		if got := comp.EffectiveWeights[lbKey]; !slices.Equal(got, []uint32{20, 80}) {
			t.Fatalf("lb EffectiveWeights = %v, want [20 80]", got)
		}
		soloKey := ComposedSetKey{Owner: mustName(t, "solo.cliente1.com."), Type: TypeA}
		// Canonical order: 192.0.2.15 (weight 25) then 192.0.2.30 (weight 75).
		if got := comp.EffectiveWeights[soloKey]; !slices.Equal(got, []uint32{25, 75}) {
			t.Fatalf("solo EffectiveWeights = %v, want [25 75]", got)
		}
		httpsKey := ComposedSetKey{Owner: origin, Type: TypeHTTPS}
		if !comp.EffectiveAutoHints[httpsKey] {
			t.Fatal("expected EffectiveAutoHints for apex HTTPS")
		}
	})

	t.Run("weighted zone plus unweighted group drops weights with warning", func(t *testing.T) {
		zoneA := mustParseRRset(t, mustName(t, "mix1.cliente1.com."), TypeA, 60, []string{"192.0.2.1"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: zoneA, Weights: []uint32{100}}}},
			{Kind: LayerZoneGroup, GroupName: "g-noweight", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "mix1", Type: TypeA, TTL: 60, Records: []string{"192.0.2.2"}, Merge: true}},
			}},
		})
		k := ComposedSetKey{Owner: mustName(t, "mix1.cliente1.com."), Type: TypeA}
		if _, has := comp.EffectiveWeights[k]; has {
			t.Fatalf("expected EffectiveWeights dropped on partial weights, got %v", comp.EffectiveWeights[k])
		}
		if len(comp.Warnings) != 1 || comp.Warnings[0].Code != WarningGroupWeightsConflict {
			t.Fatalf("expected WarningGroupWeightsConflict, got %+v", comp.Warnings)
		}
		if comp.Sets[0].Len() != 2 {
			t.Fatalf("expected both A records merged, got %d", comp.Sets[0].Len())
		}
	})

	t.Run("unweighted zone plus weighted group ignores group weights with warning", func(t *testing.T) {
		zoneA := mustParseRRset(t, mustName(t, "mix2.cliente1.com."), TypeA, 60, []string{"192.0.2.1"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: zoneA}}},
			{Kind: LayerZoneGroup, GroupName: "g-weighted", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "mix2", Type: TypeA, TTL: 60, Records: []string{"192.0.2.2"}, Weights: []uint32{50}, Merge: true}},
			}},
		})
		k := ComposedSetKey{Owner: mustName(t, "mix2.cliente1.com."), Type: TypeA}
		if _, has := comp.EffectiveWeights[k]; has {
			t.Fatalf("expected unweighted result, got %v", comp.EffectiveWeights[k])
		}
		if len(comp.Warnings) != 1 || comp.Warnings[0].Code != WarningGroupWeightsConflict {
			t.Fatalf("expected WarningGroupWeightsConflict, got %+v", comp.Warnings)
		}
	})

	t.Run("invalid weights in layer input emit warning without dropping RRset", func(t *testing.T) {
		zoneA := mustParseRRset(t, mustName(t, "badw.cliente1.com."), TypeA, 60, []string{"192.0.2.1"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: zoneA, Weights: []uint32{0}}}},
			{Kind: LayerZoneGroup, GroupName: "g-badw", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "badw2", Type: TypeA, TTL: 60, Records: []string{"192.0.2.2"}}, Weights: []uint32{1, 2}},
			}},
		})
		if len(comp.Sets) != 2 {
			t.Fatalf("expected both RRsets present despite invalid weights, got %d", len(comp.Sets))
		}
		if len(comp.EffectiveWeights) != 0 {
			t.Fatalf("expected no EffectiveWeights, got %+v", comp.EffectiveWeights)
		}
		if len(comp.Warnings) != 2 || comp.Warnings[0].Code != WarningGroupWeightsConflict || comp.Warnings[1].Code != WarningGroupWeightsConflict {
			t.Fatalf("expected 2 WarningGroupWeightsConflict, got %+v", comp.Warnings)
		}
	})

	t.Run("weighted zone plus duplicate-only unweighted group keeps weights without warning", func(t *testing.T) {
		zoneA := mustParseRRset(t, mustName(t, "dup.cliente1.com."), TypeA, 60, []string{"192.0.2.1"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: zoneA, Weights: []uint32{100}}}},
			{Kind: LayerZoneGroup, GroupName: "g-dup", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "dup", Type: TypeA, TTL: 60, Records: []string{"192.0.2.1"}, Merge: true}},
			}},
		})
		k := ComposedSetKey{Owner: mustName(t, "dup.cliente1.com."), Type: TypeA}
		if got := comp.EffectiveWeights[k]; !slices.Equal(got, []uint32{100}) {
			t.Fatalf("expected preserved weights [100], got %v", got)
		}
		if len(comp.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", comp.Warnings)
		}
	})

	t.Run("auto_hints propagates when merging SVCB/HTTPS", func(t *testing.T) {
		zoneHTTPS := mustParseRRset(t, origin, TypeHTTPS, 300, []string{`1 . alpn="h2"`}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: zoneHTTPS, AutoHints: false}}},
			{Kind: LayerZoneGroup, GroupName: "g-https", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "@", Type: TypeHTTPS, TTL: 300, Records: []string{`2 edge alpn="h3"`}, Merge: true, AutoHints: true}},
			}},
		})
		if !comp.EffectiveAutoHints[ComposedSetKey{Owner: origin, Type: TypeHTTPS}] {
			t.Fatal("expected AutoHints enabled on merged HTTPS set")
		}
	})
}

func TestComposeZoneLayersCNAMEExclusivityBidirectional(t *testing.T) {
	origin := mustName(t, "cliente1.com.")
	soa := mustParseRRset(t, origin, TypeSOA, 3600, []string{"ns1.cliente1.com. admin.cliente1.com. 1 3600 600 86400 300"}, origin)
	ns := mustParseRRset(t, origin, TypeNS, 3600, []string{"ns1.cliente1.com."}, origin)

	t.Run("higher CNAME suppresses lower group A and TXT with shadowed_by_cname", func(t *testing.T) {
		zoneCNAME := mustParseRRset(t, mustName(t, "WWW.cliente1.com."), TypeCNAME, 300, []string{"target.cdn.net."}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: soa}, {RRset: ns}, {RRset: zoneCNAME}}},
			{Kind: LayerZoneGroup, GroupName: "g1", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "www", Type: TypeA, TTL: 300, Records: []string{"192.0.2.1"}}},
				{Group: &GroupRRsetInput{Owner: "www", Type: TypeTXT, TTL: 300, Records: []string{`"hi"`}}},
				{Group: &GroupRRsetInput{Owner: "www", Type: TypeCNAME, TTL: 300, Records: []string{"other.cdn.net."}}},
			}},
		})
		z, problems := NewZone(origin, comp.Sets)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "www.cliente1.com."), TypeCNAME); !ok {
			t.Fatal("www CNAME missing")
		}
		if _, ok := z.FindSet(mustName(t, "www.cliente1.com."), TypeA); ok {
			t.Fatal("group www A should be shadowed by zone CNAME")
		}
		if _, ok := z.FindSet(mustName(t, "www.cliente1.com."), TypeTXT); ok {
			t.Fatal("group www TXT should be shadowed by zone CNAME")
		}
		// Exactly 2 shadowed_by_cname warnings (A and TXT); same-type CNAME is a regular override without CNAME warning.
		if len(comp.Warnings) != 2 {
			t.Fatalf("warnings = %+v, want 2 shadowed_by_cname", comp.Warnings)
		}
		for _, w := range comp.Warnings {
			if w.Code != WarningShadowedByCNAME || w.SourceGroup != "g1" {
				t.Fatalf("unexpected warning: %+v", w)
			}
		}
	})

	t.Run("higher non-CNAME suppresses lower group CNAME with cname_conflict_suppressed", func(t *testing.T) {
		zoneA := mustParseRRset(t, mustName(t, "www.cliente1.com."), TypeA, 300, []string{"192.0.2.5"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: soa}, {RRset: ns}, {RRset: zoneA}}},
			{Kind: LayerZoneGroup, GroupName: "g1", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "www", Type: TypeCNAME, TTL: 300, Records: []string{"hijack.cdn.net."}}},
				{Group: &GroupRRsetInput{Owner: "www", Type: TypeAAAA, TTL: 300, Records: []string{"2001:db8::5"}}},
			}},
		})
		z, problems := NewZone(origin, comp.Sets)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "www.cliente1.com."), TypeCNAME); ok {
			t.Fatal("group www CNAME should be suppressed")
		}
		if _, ok := z.FindSet(mustName(t, "www.cliente1.com."), TypeAAAA); !ok {
			t.Fatal("compatible group www AAAA should be inherited")
		}
		if len(comp.Warnings) != 1 || comp.Warnings[0].Code != WarningCNAMEConflictSuppressed {
			t.Fatalf("expected 1 cname_conflict_suppressed warning, got %+v", comp.Warnings)
		}
	})

	t.Run("intra-layer direct CNAME conflict preserved for NewZone while intra-group conflict suppressed", func(t *testing.T) {
		badCNAME := mustParseRRset(t, mustName(t, "bad.cliente1.com."), TypeCNAME, 300, []string{"a.example."}, origin)
		badA := mustParseRRset(t, mustName(t, "bad.cliente1.com."), TypeA, 300, []string{"192.0.2.1"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: soa}, {RRset: ns}, {RRset: badCNAME}, {RRset: badA}}},
			{Kind: LayerZoneGroup, GroupName: "g-mix", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "gmix", Type: TypeCNAME, TTL: 300, Records: []string{"dest.example."}}},
				{Group: &GroupRRsetInput{Owner: "gmix", Type: TypeA, TTL: 300, Records: []string{"192.0.2.2"}}},
			}},
		})
		z, problems := NewZone(origin, comp.Sets)
		sawBadErr := false
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) && p.Name.Equal(mustName(t, "bad.cliente1.com.")) {
				sawBadErr = true
			}
			if errors.Is(p.Err, ErrCNAMEAlone) && p.Name.Equal(mustName(t, "gmix.cliente1.com.")) {
				t.Fatalf("intra-group CNAME conflict leaked to NewZone: %v", p)
			}
		}
		if !sawBadErr {
			t.Fatal("expected NewZone to report intra-layer direct ErrCNAMEAlone for bad.cliente1.com.")
		}
		if _, ok := z.FindSet(mustName(t, "gmix.cliente1.com."), TypeCNAME); !ok {
			t.Fatal("gmix CNAME missing")
		}
		if _, ok := z.FindSet(mustName(t, "gmix.cliente1.com."), TypeA); ok {
			t.Fatal("gmix A should have been suppressed after gmix CNAME")
		}
	})

	t.Run("besideCNAME types coexist with CNAME in both directions and apex NS merges when allowed", func(t *testing.T) {
		tplOrigin := mustName(t, "tpl.example.")
		zoneCNAME := mustParseRRset(t, mustName(t, "alias.cliente1.com."), TypeCNAME, 300, []string{"target.example.net."}, origin)
		tplNSEC := mustParseRRset(t, mustName(t, "alias.tpl.example."), TypeNSEC, 300, []string{"next.tpl.example. CNAME RRSIG NSEC"}, tplOrigin)
		zoneOnlyNSEC := mustParseRRset(t, mustName(t, "onlynsec.cliente1.com."), TypeNSEC, 300, []string{"next.cliente1.com. CNAME RRSIG NSEC"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: soa}, {RRset: ns}, {RRset: zoneCNAME}, {RRset: zoneOnlyNSEC}}},
			{Kind: LayerZoneGroup, GroupName: "g-ns", Sets: []CompositionSet{
				{Group: &GroupRRsetInput{Owner: "onlynsec", Type: TypeCNAME, TTL: 300, Records: []string{"dest.example.net."}}},
				{Group: &GroupRRsetInput{Owner: "@", Type: TypeNS, TTL: 3600, Records: []string{"ns2.cliente1.com."}, AllowApexNS: true, Merge: true}},
			}},
			{Kind: LayerTemplate, TemplateOrigin: tplOrigin, Sets: []CompositionSet{{RRset: tplNSEC}}},
		})
		if len(comp.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", comp.Warnings)
		}
		z, problems := NewZone(origin, comp.Sets)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "alias.cliente1.com."), TypeNSEC); !ok {
			t.Fatal("besideCNAME NSEC should coexist with direct CNAME")
		}
		if _, ok := z.FindSet(mustName(t, "onlynsec.cliente1.com."), TypeCNAME); !ok {
			t.Fatal("group CNAME should coexist with direct NSEC")
		}
		nsSet, ok := z.FindSet(origin, TypeNS)
		if !ok || nsSet.Len() != 2 {
			t.Fatalf("expected merged apex NS (2 records), got ok=%v len=%d", ok, nsSet.Len())
		}
	})

	t.Run("view_own CNAME suppresses lower zone_own A", func(t *testing.T) {
		viewCNAME := mustParseRRset(t, mustName(t, "api.cliente1.com."), TypeCNAME, 60, []string{"internal.corp."}, origin)
		zoneA := mustParseRRset(t, mustName(t, "api.cliente1.com."), TypeA, 300, []string{"203.0.113.10"}, origin)
		comp := ComposeZoneLayers(origin, []CompositionLayer{
			{Kind: LayerViewOwn, Sets: []CompositionSet{{RRset: viewCNAME}}},
			{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: soa}, {RRset: ns}, {RRset: zoneA}}},
		})
		z, problems := NewZone(origin, comp.Sets)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) {
				t.Fatalf("unexpected ErrCNAMEAlone: %v", p)
			}
		}
		if _, ok := z.FindSet(mustName(t, "api.cliente1.com."), TypeCNAME); !ok {
			t.Fatal("view_own CNAME missing")
		}
		if _, ok := z.FindSet(mustName(t, "api.cliente1.com."), TypeA); ok {
			t.Fatal("zone_own A should be shadowed by view_own CNAME")
		}
		if len(comp.Warnings) != 1 || comp.Warnings[0].Code != WarningShadowedByCNAME {
			t.Fatalf("expected WarningShadowedByCNAME, got %+v", comp.Warnings)
		}
	})
}

func TestComposeZoneLayersDependentCompilationErrors(t *testing.T) {
	// Long dependent zone name that causes owner > 255 bytes and TXT > 255 bytes after {{zone}} expansion.
	longOrigin := mustName(t, strings.Repeat("a", 50)+"."+strings.Repeat("b", 50)+".example.com.")
	soa := mustParseRRset(t, longOrigin, TypeSOA, 3600, []string{"ns1.example.com. admin.example.com. 1 3600 600 86400 300"}, longOrigin)
	ns := mustParseRRset(t, longOrigin, TypeNS, 3600, []string{"ns1.example.com."}, longOrigin)

	// Valid against example.invalid., but overflows 255 wire bytes on longOrigin.
	longRelOwner := strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "." + strings.Repeat("e", 50)
	overOwnerIn := GroupRRsetInput{Owner: longRelOwner, Type: TypeA, TTL: 300, Records: []string{"192.0.2.1"}}
	if err := ValidateGroupRRset(overOwnerIn); err != nil {
		t.Fatalf("expected overOwnerIn valid against example.invalid., got: %v", err)
	}

	// Valid against example.invalid. (230 + 15 = 245 <= 255), but overflows 255-byte TXT string on longOrigin.
	overTXTIn := GroupRRsetInput{Owner: "@", Type: TypeTXT, TTL: 300, Records: []string{`"` + strings.Repeat("z", 230) + `{{zone}}"`}}
	if err := ValidateGroupRRset(overTXTIn); err != nil {
		t.Fatalf("expected overTXTIn valid against example.invalid., got: %v", err)
	}

	// Pre-compiled group set edge cases and template edge cases.
	otherZone := mustName(t, "other.example.")
	outOfZoneSet := mustParseRRset(t, mustName(t, "x.other.example."), TypeA, 300, []string{"192.0.2.9"}, otherZone)
	preCompiledGroupA := mustParseRRset(t, mustName(t, "pre.cliente1.com."), TypeA, 300, []string{"192.0.2.7"}, mustName(t, "cliente1.com."))
	tplOrigin := mustName(t, "t.example.")
	tplLongOwner := mustParseRRset(t, mustName(t, longRelOwner+".t.example."), TypeA, 300, []string{"192.0.2.8"}, tplOrigin)
	tplApexCNAME := mustParseRRset(t, tplOrigin, TypeCNAME, 300, []string{"x.example."}, tplOrigin)

	comp := ComposeZoneLayers(longOrigin, []CompositionLayer{
		{Kind: LayerZoneOwn, Sets: []CompositionSet{{RRset: soa}, {RRset: ns}, {}}},
		{
			Kind:      LayerZoneGroup,
			GroupName: "g-err",
			Sets: []CompositionSet{
				{Group: &overOwnerIn},
				{Group: &overTXTIn},
				{Group: &GroupRRsetInput{Owner: "@", Type: TypeNS, TTL: 300, Records: []string{"ns1.example.net."}}}, // ErrGroupApexNSForbidden
				{Group: &GroupRRsetInput{Owner: "ok", Type: TypeA, TTL: 300, Records: []string{"192.0.2.42"}}},
				{RRset: soa},               // pre-compiled SOA forbidden in group
				{RRset: outOfZoneSet},      // pre-compiled out-of-zone in group
				{RRset: preCompiledGroupA}, // out-of-zone for longOrigin
				{},                         // empty pre-compiled skipped
			},
		},
		{
			Kind:           LayerTemplate,
			TemplateOrigin: tplOrigin,
			Sets: []CompositionSet{
				{RRset: tplLongOwner}, // overflows 255 bytes on longOrigin
				{RRset: outOfZoneSet}, // not subdomain of tplOrigin
				{RRset: tplApexCNAME}, // apex CNAME invalid
			},
		},
		{
			Kind: LayerTemplate, // root TemplateOrigin branch
			Sets: []CompositionSet{
				{RRset: outOfZoneSet}, // not subdomain of longOrigin
			},
		},
	})

	z, problems := NewZone(longOrigin, comp.Sets)
	for _, p := range problems {
		if !p.Warning {
			t.Fatalf("unexpected fatal zone problem: %v", p)
		}
	}
	assertSingleRecord(t, z, "ok."+longOrigin.String(), TypeA, "192.0.2.42")
	if len(comp.Warnings) < 8 {
		t.Fatalf("expected warnings for every invalid dependent set, got %d: %+v", len(comp.Warnings), comp.Warnings)
	}
	for _, w := range comp.Warnings {
		if w.Code != WarningGroupRecordInvalid {
			t.Fatalf("expected WarningGroupRecordInvalid, got %+v", w)
		}
	}

	// Pre-compiled valid group RRset succeeds when in-zone.
	smallOrigin := mustName(t, "cliente1.com.")
	compPre := ComposeZoneLayers(smallOrigin, []CompositionLayer{
		{Kind: LayerZoneGroup, GroupName: "g-pre", Sets: []CompositionSet{{RRset: preCompiledGroupA, Weights: []uint32{10}}}},
	})
	if len(compPre.Warnings) != 0 || len(compPre.Sets) != 1 {
		t.Fatalf("pre-compiled valid group set failed: sets=%d warnings=%+v", len(compPre.Sets), compPre.Warnings)
	}
	if got := compPre.EffectiveWeights[ComposedSetKey{Owner: preCompiledGroupA.Name, Type: TypeA}]; !slices.Equal(got, []uint32{10}) {
		t.Fatalf("pre-compiled weights = %v, want [10]", got)
	}
}

func TestComposeZoneLayersTemplateRebuildOverflow(t *testing.T) {
	// Template has an RRset just under 32 KB with short owner "a.t.ex." that exceeds 32 KB
	// when rewritten to a long target zone origin.
	tplOrigin := mustName(t, "t.ex.")
	longOrigin := mustName(t, strings.Repeat("a", 50)+"."+strings.Repeat("b", 50)+".example.com.")
	tplOwner := mustName(t, "x.t.ex.")

	// Each record: nameLen(8) + 10 + 18 = 36 bytes -> 905 records = 32580 <= 32768 bytes.
	// On longOrigin: nameLen(117) + 10 + 18 = 145 bytes -> 905 * 145 > 32768!
	recs := make([]string, 0, 905)
	for i := range 905 {
		recs = append(recs, `"`+strings.Repeat("k", 14)+string(rune('A'+i/26/26))+string(rune('a'+(i/26)%26))+string(rune('a'+i%26))+`"`)
	}
	tplBig := mustParseRRset(t, tplOwner, TypeTXT, 300, recs, tplOrigin)

	comp := ComposeZoneLayers(longOrigin, []CompositionLayer{
		{
			Kind:           LayerTemplate,
			TemplateOrigin: tplOrigin,
			Sets:           []CompositionSet{{RRset: tplBig}},
		},
	})
	if len(comp.Sets) != 0 {
		t.Fatalf("expected oversized template RRset omitted, got %d sets", len(comp.Sets))
	}
	if len(comp.Warnings) != 1 || comp.Warnings[0].Code != WarningGroupRecordInvalid {
		t.Fatalf("expected WarningGroupRecordInvalid for oversized template RRset, got %+v", comp.Warnings)
	}
}

func FuzzExpandGroupPlaceholders(f *testing.F) {
	f.Add("v=DMARC1; p=none; rua=mailto:dmarc@{{zone}}", "cliente1.com.")
	f.Add(`lit=\{{zone}} real={{zone_fqdn}} bs=\\{{zone}}`, "Example.ORG.")
	f.Add(`{{{zone}}}{{{{zone_fqdn}}}}\\\{{zone}}`, "a.b.c.")
	f.Add("{{zone}}{{zone}}{{zone_fqdn}}", "{{zone}}.test.")
	f.Add("plain without placeholders", "example.com.")
	f.Add(`\\{{zone}}`, "123.example.")
	f.Add("", ".")

	f.Fuzz(func(t *testing.T, raw, zoneStr string) {
		if len(raw) > 4096 || len(zoneStr) > 512 {
			return
		}
		zone, err := ParseName(zoneStr)
		if err != nil {
			zone = groupValidationOrigin
		}
		out1 := ExpandGroupPlaceholders(raw, zone)
		out2 := ExpandGroupPlaceholders(raw, zone)
		if out1 != out2 {
			t.Fatalf("non-deterministic output: %q != %q", out1, out2)
		}
		if !strings.Contains(raw, "{{") && out1 != raw {
			t.Fatalf("fast-path mismatch: got %q, want %q", out1, raw)
		}
		fqdn := zone.Lower().String()
		maxBound := len(raw) + (len(raw)/len(placeholderZone)+1)*(len(fqdn)+1)
		if len(out1) > maxBound {
			t.Fatalf("output length %d exceeded linear bound %d", len(out1), maxBound)
		}
	})
}

func FuzzComposeZoneLayers(f *testing.F) {
	f.Add("cliente1.com.", "www", "192.0.2.1", `"v=spf1 {{zone}}"`, uint8(0x0f))
	f.Add("example.org.", "@", "203.0.113.5", `"a\{{zone}} {{zone_fqdn}}"`, uint8(0xff))
	f.Add("sub.domain.test.", "*.app", "198.51.100.7", `"check={{zone}}"`, uint8(0x55))
	f.Add("a.b.c.d.", "mail", "192.0.2.99", `"\\{{zone}}"`, uint8(0x00))

	f.Fuzz(func(t *testing.T, originStr, relOwner, ipStr, txtStr string, flags uint8) {
		if len(originStr) > 260 || len(relOwner) > 260 || len(ipStr) > 128 || len(txtStr) > 512 {
			return
		}
		origin, err := ParseName(originStr)
		if err != nil || origin.IsRoot() {
			origin = mustName(t, "fuzz.example.")
		}
		soa := mustParseRRset(t, origin, TypeSOA, 3600, []string{"ns1.fuzz.example. admin.fuzz.example. 1 3600 600 86400 300"}, origin)
		ns := mustParseRRset(t, origin, TypeNS, 3600, []string{"ns1.fuzz.example."}, origin)

		var zoneOwnSets []CompositionSet
		zoneOwnSets = append(zoneOwnSets, CompositionSet{RRset: soa}, CompositionSet{RRset: ns})
		if rr, perr := ParseRRset(origin, TypeTXT, 300, []string{`"base-txt"`}, origin); perr == nil {
			zoneOwnSets = append(zoneOwnSets, CompositionSet{
				RRset:          rr,
				OverrideGroups: flags&0x01 != 0,
				Disabled:       flags&0x02 != 0,
			})
		}
		if aName, nerr := ParseRelativeName("www", origin); nerr == nil {
			if flags&0x04 != 0 {
				if cn, perr := ParseRRset(aName, TypeCNAME, 300, []string{"target.example.net."}, origin); perr == nil {
					zoneOwnSets = append(zoneOwnSets, CompositionSet{RRset: cn})
				}
			} else if ar, perr := ParseRRset(aName, TypeA, 300, []string{"192.0.2.1"}, origin); perr == nil {
				var w []uint32
				if flags&0x08 != 0 {
					w = []uint32{50}
				}
				zoneOwnSets = append(zoneOwnSets, CompositionSet{RRset: ar, Weights: w})
			}
		}

		g1Sets := []CompositionSet{
			{Group: &GroupRRsetInput{
				Owner:   relOwner,
				Type:    TypeA,
				TTL:     300,
				Records: []string{ipStr},
				Merge:   flags&0x10 != 0,
				Weights: func() []uint32 {
					if flags&0x20 != 0 {
						return []uint32{25}
					}
					return nil
				}(),
			}},
			{Group: &GroupRRsetInput{
				Owner:   "@",
				Type:    TypeTXT,
				TTL:     600,
				Records: []string{txtStr},
				Merge:   flags&0x40 != 0,
			}},
			{Group: &GroupRRsetInput{
				Owner:   "www",
				Type:    TypeCNAME,
				TTL:     300,
				Records: []string{"alias"},
			}},
			{Group: &GroupRRsetInput{
				Owner:     "@",
				Type:      TypeHTTPS,
				TTL:       300,
				Records:   []string{`1 . alpn="h2" dohpath="/{{zone}}"`},
				AutoHints: flags&0x80 != 0,
				Merge:     flags&0x10 != 0,
			}},
		}

		layers := []CompositionLayer{
			{Kind: LayerZoneOwn, Sets: zoneOwnSets},
			{Kind: LayerZoneGroup, GroupName: "g1", Sets: g1Sets},
			{Kind: LayerZoneGroup, GroupName: "g2", Sets: g1Sets},
		}

		c1 := ComposeZoneLayers(origin, layers)
		c2 := ComposeZoneLayers(origin, layers)

		if len(c1.Sets) != len(c2.Sets) || len(c1.Entries) != len(c2.Entries) || len(c1.Warnings) != len(c2.Warnings) {
			t.Fatalf("non-deterministic composition lengths")
		}

		seen := make(map[ComposedSetKey]RRset, len(c1.Sets))
		for i, s := range c1.Sets {
			if !s.Equal(&c2.Sets[i]) {
				t.Fatalf("non-deterministic RRset at %d", i)
			}
			if s.Len() == 0 {
				t.Fatalf("empty RRset emitted at %s %s", s.Name, s.Type)
			}
			k := ComposedSetKey{Owner: s.Name.Lower(), Type: s.Type}
			if _, dup := seen[k]; dup {
				t.Fatalf("duplicate (owner, type) in Sets: %+v", k)
			}
			seen[k] = s
			wire := 0
			for rec := range s.Records() {
				wire += recordLen(s.Name, rec.Data)
			}
			if wire > MaxRRsetLen {
				t.Fatalf("RRset %+v exceeds MaxRRsetLen: %d", k, wire)
			}
		}

		for k, w := range c1.EffectiveWeights {
			s, ok := seen[k]
			if !ok {
				t.Fatalf("EffectiveWeights references missing set %+v", k)
			}
			if k.Type != TypeA && k.Type != TypeAAAA {
				t.Fatalf("EffectiveWeights on non-address type %v", k.Type)
			}
			if len(w) != s.Len() {
				t.Fatalf("EffectiveWeights len %d != set len %d", len(w), s.Len())
			}
			for _, v := range w {
				if v == 0 {
					t.Fatalf("zero weight in EffectiveWeights for %+v", k)
				}
			}
		}
		for k := range c1.EffectiveAutoHints {
			if _, ok := seen[k]; !ok {
				t.Fatalf("EffectiveAutoHints references missing set %+v", k)
			}
			if k.Type != TypeSVCB && k.Type != TypeHTTPS {
				t.Fatalf("EffectiveAutoHints on non-service type %v", k.Type)
			}
		}

		_, problems := NewZone(origin, c1.Sets)
		for _, p := range problems {
			if errors.Is(p.Err, ErrCNAMEAlone) || errors.Is(p.Err, ErrRepeatedSet) {
				t.Fatalf("composed zone violated invariant: %v", p)
			}
		}
	})
}

func assertSingleRecord(t *testing.T, z *Zone, name string, typ Type, want string) {
	t.Helper()
	set, ok := z.FindSet(mustName(t, name), typ)
	if !ok {
		t.Fatalf("%s %s missing", name, typ)
	}
	got := rrsetStrings(set)
	if len(got) != 1 || got[0] != want {
		t.Fatalf("%s %s = %q, want [%q]", name, typ, got, want)
	}
}

func rrsetStrings(s RRset) []string {
	out := make([]string, 0, s.Len())
	for rec := range s.Records() {
		out = append(out, string(AppendData(nil, rec.Type, rec.Data)))
	}
	slices.Sort(out)
	return out
}
