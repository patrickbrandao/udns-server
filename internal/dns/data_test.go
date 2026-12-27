package dns

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

// unhex reads hexadecimal with spaces.
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("unhex(%q): %v", s, err)
	}
	return b
}

// The ECHConfigList of RFC 9848, figure 1.
const (
	echExample    = "AEj+DQBEAQAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAWQVZWNoLXNpdGVzLmV4YW1wbGUubmV0AAA="
	echExampleHex = "0048 fe0d 0044 01 0020 0020 1d77eb1c522d08605b179d4214ee4a3635df7e17c336ea9006655a73fcaad63e" +
		"0004 0001 0001 64 15 6563682d73697465732e6578616d706c652e6e6574 0000"
)

// dataExamples has valid text of each type. Data is in hexadecimal, and out is the text that
// comes back, when it is not the same.
var dataExamples = []struct {
	t    Type
	in   string
	data string // not checked when empty
	out  string
}{
	// RFC 1035, section 5.3, with ISI.EDU as the origin.
	{TypeSOA, "VENERA      Action\\.domains (\n\t20\r\n 7200 600 3600000 60)",
		"0656454e455241 03495349 03454455 00  0e416374696f6e2e646f6d61696e73 03495349 03454455 00" +
			"00000014 00001c20 00000258 0036ee80 0000003c",
		`VENERA.ISI.EDU. Action\.domains.ISI.EDU. 20 7200 600 3600000 60`},
	{TypeSOA, ". . 0 4294967295 0 00000000000000 1", "00 00 00000000 ffffffff 00000000 00000000 00000001", ". . 0 4294967295 0 0 1"},
	{TypeNS, "A.ISI.EDU.", "0141 03495349 03454455 00", ""},
	{TypeNS, "VENERA", "0656454e455241 03495349 03454455 00", "VENERA.ISI.EDU."},
	{TypeCNAME, "@", "03495349 03454455 00", "ISI.EDU."},
	{TypePTR, `a\.b\032c\\.`, "06612e6220635c 00", `a\.b\032c\\.`},
	{TypePTR, `a\ b\(.`, "0461206228 00", `a\032b\(.`},
	{TypeMX, "10      VENERA", "000a 0656454e455241 03495349 03454455 00", "10 VENERA.ISI.EDU."},
	{TypeMX, "0 .", "0000 00", ""},
	{TypeA, "26.3.0.103", "1a030067", ""},
	{TypeA, "(10.0.0.2)", "0a000002", "10.0.0.2"},
	// RFC 3597, section 5.
	{TypeA, `\# 4 0A000001`, "0a000001", "10.0.0.1"},
	{731, "\\# 6 abcd (\n ef 01 23 45 )", "abcdef012345", `\# 6 abcdef012345`},
	{62347, `\# 0`, "", ""},
	{TypeHINFO, `\# 2 0000`, "0000", `"" ""`},
	{TypeRP, `\# 2 0000`, "0000", ". ."},
	// Active RFC types (D-0054).
	{TypeHINFO, `"RFC8482" ""`, "0752464338343832 00", ""},
	{TypeMINFO, "rmail.example.com. email.example.com.", "", ""},
	{TypeRP, "admin.example.com. txt.example.com.", "", ""},
	{TypeAFSDB, "1 afs.example.com.", "", ""},
	{TypeLOC, "42 21 54.000 N 71 06 18.000 W -24.00m 30.00m 10000.00m 10.00m", "", "42 21 54.000 N 71 6 18.000 W -24.00m 30.00m 10000.00m 10.00m"},
	{TypeNAPTR, `100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .`, "", ""},
	{TypeKX, "10 kx.example.com.", "", ""},
	{TypeCERT, "PKIX 12345 13 AQID", "0001 3039 0d 010203", "1 12345 13 AQID"},
	{TypeDNAME, "target.example.com.", "", ""},
	{TypeAPL, "1:192.168.32.0/21 !1:192.168.38.0/28 2:2001:db8::/32", "", ""},
	{TypeIPSECKEY, "10 1 2 192.0.2.38 AQID", "", ""},
	{TypeIPSECKEY, "10 2 2 2001:db8::1 AQID", "", ""},
	{TypeIPSECKEY, "10 0 0 .", "", ""},
	{TypeIPSECKEY, "10 1 0 192.0.2.38", "", ""},
	{TypeIPSECKEY, "10 2 0 2001:db8::1", "", ""},
	{TypeIPSECKEY, "10 3 0 gw.example.com.", "", ""},
	{TypeIPSECKEY, "10 3 2 gw.example.com. AQID", "", ""},
	{TypeDHCID, "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=", "", ""},
	{TypeSMIMEA, "3 0 1 " + strings.Repeat("ab", 32), "", ""},
	{TypeHIP, "2 200100107b1a74df365639cc39f1d578 AQID rvs.example.com.", "", ""},
	{TypeCDS, "60485 13 2 " + strings.Repeat("cd", 32), "", ""},
	{TypeCDNSKEY, "257 3 13 AQID", "", ""},
	{TypeOPENPGPKEY, "AQIDBA==", "", ""},
	{TypeCSYNC, "66 3 A NS AAAA", "", ""},
	{TypeZONEMD, "2026122301 1 1 " + strings.Repeat("ef", 48), "", ""},
	{TypeNID, "10 0014:4fff:ff20:ee64", "", ""},
	{TypeL32, "10 192.0.2.1", "", ""},
	{TypeL64, "10 2001:0db8:1140:1000", "", ""},
	{TypeLP, "10 l64-subnet1.example.com.", "", ""},
	{TypeEUI48, "00-00-5e-00-53-2a", "", ""},
	{TypeEUI64, "00-00-5e-ef-10-00-00-2a", "", ""},
	{TypeURI, `10 1 "https://example.com/path"`, "", ""},
	{TypeAVC, `"app=web"`, "", ""},
	{TypeAMTRELAY, "10 1 3 relay.example.com.", "", ""},
	{TypeAMTRELAY, "10 0 0 .", "", ""},
	{TypeRESINFO, `"qname-minimization"`, "", ""},
	{TypeWALLET, `"ETH" "0x1234"`, "", ""},
	{TypeTA, "60485 13 2 " + strings.Repeat("11", 32), "", ""},
	{TypeDLV, "60485 13 2 " + strings.Repeat("22", 32), "", ""},
	// RFC 3596, RFC 5155 (appendix A) and RFC 5952.
	{TypeAAAA, "2001:db8:0:0:0:0:f00:baa9", "20010db8000000000000 0000 0f00baa9", "2001:db8::f00:baa9"},
	{TypeAAAA, "::FFFF:192.0.2.1", "00000000000000000000ffffc0000201", "::ffff:192.0.2.1"},
	{TypeTXT, `"v=DMARC1; p=none"`, "10 763d444d415243313b20703d6e6f6e65", ""},
	{TypeTXT, `two words`, "0374776f 05776f726473", `"two" "words"`},
	{TypeTXT, `"" "a\"b\\c\100\200é" ("x")`, "00 09 6122625c6364c8c3a9 0178", `"" "a\"b\\cd\200\195\169" "x"`},
	{TypeTXT, `"\#" 1`, "0123 0131", `"#" "1"`},
	{TypeTXT, "a\\;b\\ c \"(\t)\"", "05613b622063 03280929", `"a;b c" "(\009)"`},
	// RFC 2782.
	{TypeSRV, "0 3 9 new-fast-box.example.com.", "0000 0003 0009 0c6e65772d666173742d626f78 076578616d706c65 03636f6d 00", ""},
	{TypeSRV, "0 0 0 .", "000000000000 00", ""},
	// RFC 8659, sections 4.2 to 4.5.
	{TypeCAA, `0 issue "ca1.example.net; account=230123"`, "00 05 6973737565" + hex.EncodeToString([]byte("ca1.example.net; account=230123")), ""},
	{TypeCAA, `0 issue ";"`, "00 05 6973737565 3b", ""},
	{TypeCAA, `0 issue "%%%%%"`, "00 05 6973737565 2525252525", ""},
	{TypeCAA, `0 iodef mailto:security@example.com`, "", `0 iodef "mailto:security@example.com"`},
	{TypeCAA, `128 tbs "Unknown"`, "80 03 746273 556e6b6e6f776e", ""},
	{TypeCAA, `0 Issue ""`, "00 05 4973737565", ""},
	{TypeCAA, "0 " + strings.Repeat("a", 255) + ` "x"`, "00 ff" + strings.Repeat("61", 255) + "78", ""},
	// RFC 4034, section 5.4, and a name of an algorithm.
	{TypeDS, "60485 5 1 ( 2BB183AF5F22588179A53B0A\n 98631FAD1A292118 )", "ec45 05 01 2bb183af5f22588179a53b0a98631fad1a292118",
		"60485 5 1 2bb183af5f22588179a53b0a98631fad1a292118"},
	{TypeDS, "1 ecdsap256sha256 9 0 0", "0001 0d 09 00", "1 13 9 00"},
	{TypeDS, "1 14 4 " + strings.Repeat("ab", 48), "0001 0e 04" + strings.Repeat("ab", 48), ""}, // RFC 6605, section 2
	// RFC 6698, section 2.3.
	{TypeTLSA, "(0 0 1 d2abde240d7cd3ee6b4b28c54df034b9\n7983a1d16e8a410e4561cb106618e971 )",
		"00 00 01 d2abde240d7cd3ee6b4b28c54df034b97983a1d16e8a410e4561cb106618e971",
		"0 0 1 d2abde240d7cd3ee6b4b28c54df034b97983a1d16e8a410e4561cb106618e971"},
	{TypeTLSA, "1 1 2 92003ba34942dc74152e2f2c408d29eca5a520e7f2e06bb944f4dca346baf63c1b177615d466f6c4b71c216a50292bd58c9ebdd2f74e38fe51ffd48c43326cbc", "", ""},
	{TypeTLSA, "3 0 0 30820307308201efa003020102020", "", ""},
	// RFC 4255, section 3.2, and RFC 6594, section 5.
	{TypeSSHFP, "2 1 123456789abcdef67890123456789abcdef67890", "02 01 123456789abcdef67890123456789abcdef67890", ""},
	{TypeSSHFP, "1 2 ( b049f950d1397b8fee6a61e4d14a9a\ncdc4721e084eff5460bbed80cfaa2c\ne2cb )",
		"01 02 b049f950d1397b8fee6a61e4d14a9acdc4721e084eff5460bbed80cfaa2ce2cb",
		"1 2 b049f950d1397b8fee6a61e4d14a9acdc4721e084eff5460bbed80cfaa2ce2cb"},
	// RFC 4034, section 2.3.
	{TypeDNSKEY, `256 3 5 ( AQPSKmynfzW4kyBv015MUG2DeIQ3
		Cbl+BBZH4b/0PY1kxkmvHjcZc8no
		kfzj31GajIQKY+5CptLr3buXA10h
		WqTkF7H6RfoRqXQeogmMHfpftf6z
		Mv1LyBUgia7za6ZEzOJBOztyvhjL
		742iU/TpPSEDhm2SNKLijfUppn1U
		aNvv4w==  )`, "",
		"256 3 5 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6z" +
			"Mv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w=="},
	{TypeDNSKEY, "257 3 RSASHA1-NSEC3-SHA1 AAEC", "0101 03 07 000102", "257 3 7 AAEC"},
	// RFC 4034, section 3.3.
	{TypeRRSIG, `A 5 3 86400 20030322173103 (
		20030220173103 2642 example.com.
		oJB1W6WNGv+ldvQ3WDG0MQkg5IEhjRip8WTr
		PYGv07h108dUKGMeDPKijVCHX3DDKdfb+v6o
		B9wfuh3DTJXUAfI/M0zmO/zz8bW0Rznl8O3t
		GNazPwQKkRN20XPXV6nwwfoXmJQbsLNrLfkG
		J5D6fwFm8nN+6pBzeDQfsS3Ap3o= )`, "",
		"A 5 3 86400 20030322173103 20030220173103 2642 example.com. oJB1W6WNGv+ldvQ3WDG0MQkg5IEhjRip8WTrPYGv07h108dUKGMeDPKijVCHX3DDKdfb+v6o" +
			"B9wfuh3DTJXUAfI/M0zmO/zz8bW0Rznl8O3tGNazPwQKkRN20XPXV6nwwfoXmJQbsLNrLfkGJ5D6fwFm8nN+6pBzeDQfsS3Ap3o="},
	{TypeRRSIG, "TYPE731 13 0 0 4294967295 0 65535 . AA==", "02db 0d 00 00000000 ffffffff 00000000 ffff 00 00",
		"TYPE731 13 0 0 21060207062815 19700101000000 65535 . AA=="},
	// RFC 4034, section 4.3.
	{TypeNSEC, "host.example.com. (\n A MX RRSIG NSEC TYPE1234 )",
		"04686f7374 076578616d706c65 03636f6d 00 0006 400100000003 041b" + strings.Repeat("00", 26) + "20",
		"host.example.com. A MX RRSIG NSEC TYPE1234"},
	{TypeNSEC, "A.example. CAA type65535 A a", "0141 076578616d706c65 00 0001 40 0101 40 ff20" + strings.Repeat("00", 31) + "01",
		"A.example. A CAA TYPE65535"},
	// RFC 5155, appendix A.
	{TypeNSEC3, "1 1 12 aabbccdd (\n 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS\n SOA NSEC3PARAM RRSIG )",
		"01 01 000c 04 aabbccdd 14 174eb2409fe28bcb4887a1836f957f0a8425e27b 0007 2201000000 0290",
		"1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr NS SOA MX RRSIG DNSKEY NSEC3PARAM"},
	{TypeNSEC3, "1 0 0 - K8UDEMVP1J2F7EG6JEBPS17VP3N8I58H", "", "1 0 0 - k8udemvp1j2f7eg6jebps17vp3n8i58h"},
	{TypeNSEC3PARAM, "1 0 12 aabbccdd", "01 00 000c 04 aabbccdd", ""},
	{TypeNSEC3PARAM, "1 0 0 -", "01 00 0000 00", ""},
	// RFC 9460, appendix D.
	{TypeHTTPS, "0 foo.example.com.", "0000 03666f6f 076578616d706c65 03636f6d 00", ""},
	{TypeSVCB, "1 .", "0001 00", ""},
	{TypeSVCB, "16 foo.example.com. port=53", "0010 03666f6f 076578616d706c65 03636f6d 00 0003 0002 0035", ""},
	{TypeSVCB, "1 foo.example.com. key667=hello", "0001 03666f6f 076578616d706c65 03636f6d 00 029b 0005 68656c6c6f",
		`1 foo.example.com. key667="hello"`},
	{TypeSVCB, `1 foo.example.com. key667="hello\210qoo"`, "0001 03666f6f 076578616d706c65 03636f6d 00 029b 0009 68656c6c6fd2716f6f", ""},
	{TypeSVCB, "1 foo.example.com. (\n ipv6hint=\"2001:db8::1,2001:db8::53:1\"\n )",
		"0001 03666f6f 076578616d706c65 03636f6d 00 0006 0020 20010db8000000000000000000000001 20010db8000000000000000000530001",
		"1 foo.example.com. ipv6hint=2001:db8::1,2001:db8::53:1"},
	{TypeSVCB, `1 example.com. (ipv6hint="2001:db8:122:344::192.0.2.33")`,
		"0001 076578616d706c65 03636f6d 00 0006 0010 20010db8012203440000 0000c0000221",
		"1 example.com. ipv6hint=2001:db8:122:344::c000:221"},
	{TypeSVCB, "16 foo.example.org. (\n alpn=h2,h3-19 mandatory=ipv4hint,alpn\n ipv4hint=192.0.2.1 )",
		"0010 03666f6f 076578616d706c65 036f7267 00 0000 0004 0001 0004 0001 0009 02 6832 05 68332d3139 0004 0004 c0000201",
		`16 foo.example.org. mandatory=alpn,ipv4hint alpn="h2,h3-19" ipv4hint=192.0.2.1`},
	{TypeSVCB, `16 foo.example.org. alpn="f\\\\oo\\,bar,h2"`,
		"0010 03666f6f 076578616d706c65 036f7267 00 0001 000c 08 665c6f6f2c626172 02 6832", ""},
	{TypeSVCB, `16 foo.example.org. alpn=f\\\092oo\092,bar,h2`,
		"0010 03666f6f 076578616d706c65 036f7267 00 0001 000c 08 665c6f6f2c626172 02 6832",
		`16 foo.example.org. alpn="f\\\\oo\\,bar,h2"`},
	{TypeHTTPS, `1 . no-default-alpn="" key1=\002h2 key3=\001\187 key668="" key65535`, "0001 00 0001 0003 026832 0002 0000 0003 0002 01bb 029c 0000 ffff 0000",
		`1 . alpn="h2" no-default-alpn port=443 key668 key65535`},
	// F16: IANA SvcParams (dohpath, ohttp, tls-supported-groups, docpath, pvd, oots).
	{TypeHTTPS, `1 . alpn=h2 dohpath="/dns-query{?dns}" ohttp tls-supported-groups=29,23,24 docpath="/dns" pvd oots=85`,
		"0001 00 0001 0003 026832 0007 0010 2f646e732d71756572797b3f646e737d 0008 0000 0009 0006 001d 0017 0018 000a 0004 2f646e73 000b 0000 000c 0001 55",
		`1 . alpn="h2" dohpath="/dns-query{?dns}" ohttp tls-supported-groups=29,23,24 docpath="/dns" pvd oots=85`},
	// F16: DSYNC (RFC 9859), HHIT & BRID (RFC 9886), and NXNAME in NSEC bitmap (RFC 9824).
	{TypeDSYNC, "CDS NOTIFY 5359 cds-scanner.example.net.", "003b 01 14ef 0b6364732d7363616e6e6572 076578616d706c65 036e6574 00", ""},
	{TypeDSYNC, "CSYNC 128 5360 scanner", "003e 80 14f0 077363616e6e6572 03495349 03454455 00", "CSYNC 128 5360 scanner.ISI.EDU."},
	{TypeHHIT, "AQIDBA==", "01020304", ""},
	{TypeBRID, "BAUGBw==", "04050607", ""},
	{TypeNSEC, "host.example. RRSIG NSEC NXNAME", "", "host.example. RRSIG NSEC NXNAME"},
	// RFC 9848: figure 1, and figure 5 with its list.
	{TypeHTTPS, `1 . ech="` + echExample + `"`, "0001 00 0005 004a" + echExampleHex, ""},
	{TypeSVCB, "1 backend ech=" + echExample + " mandatory=ech", "0001 076261636b656e64 03495349 03454455 00 0000 0002 0005 0005 004a" + echExampleHex,
		`1 backend.ISI.EDU. mandatory=ech ech="` + echExample + `"`},
	// Two configurations of versions that nobody knows, the first one empty; and by its number.
	{TypeHTTPS, "1 . ech=AAkAAQAAAAIAAf8=", "0001 00 0005 000b 0009 0001 0000 0002 0001 ff", `1 . ech="AAkAAQAAAAIAAf8="`},
	{TypeHTTPS, `1 . key5=\000\004\254\013\000\000`, "0001 00 0005 0006 0004 fe0d 0000", `1 . ech="AAT+DQAA"`},
}

func TestDataExamples(t *testing.T) {
	origin := mustName(t, "ISI.EDU")
	seen := map[Type]bool{}
	for _, tt := range dataExamples {
		if tt.t == TypeTLSA && strings.HasSuffix(tt.in, "02020") { // cut in the RFC, in the middle of a byte
			tt.in, tt.out = tt.in+"0", tt.in+"0"
		}
		seen[tt.t] = true
		data, err := ParseData(tt.t, tt.in, origin)
		if err != nil {
			t.Errorf("%s %q: %v", tt.t, tt.in, err)
			continue
		}
		if want := unhex(t, tt.data); len(want) > 0 && !bytes.Equal(data, want) {
			t.Errorf("%s %q\n got %x\nwant %x", tt.t, tt.in, data, want)
		}
		want := tt.out
		if want == "" {
			want = tt.in
		}
		if got := string(AppendData(nil, tt.t, data)); got != want {
			t.Errorf("%s %q\n got %s\nwant %s", tt.t, tt.in, got, want)
		}
		checkValidData(t, tt.t, data)
	}
	for typ := range dataFormats {
		if !seen[typ] {
			t.Errorf("no example of %s", typ)
		}
		if typ.Editable() == (typ == TypeDNSKEY || typ == TypeRRSIG || typ == TypeNSEC || typ == TypeNSEC3 || typ == TypeNSEC3PARAM) {
			t.Errorf("%s: Editable = %v", typ, typ.Editable())
		}
	}
	if !TypeHINFO.Editable() || !TypeDNAME.Editable() || !Type(65280).Editable() {
		t.Error("active RFC and TYPEnnn types must be editable (D-0054)")
	}
	if TypeOPT.Editable() || TypeSPF.Editable() || TypeMD.Editable() || Type(65535).Editable() {
		t.Error("meta, reserved or obsolete types must not be editable (D-0054)")
	}
}

// checkValidData checks that valid data goes to text and back, with any origin, and through the
// generic form too; and that it fits a message.
func checkValidData(t testing.TB, typ Type, data []byte) {
	t.Helper()
	if err := ValidateData(typ, data); err != nil {
		t.Fatalf("%s %x: %v", typ, data, err)
	}
	text := string(AppendData(nil, typ, data))
	for i := range len(text) {
		if text[i] < ' ' || text[i] > '~' {
			t.Fatalf("%s %x: the text has the byte %#x", typ, data, text[i])
		}
	}
	for _, s := range []string{text, string(AppendUnknownData(nil, data))} {
		for _, origin := range []Name{{}, mustName(t, "example.com")} {
			if back, err := ParseData(typ, s, origin); err != nil || !bytes.Equal(back, data) {
				t.Fatalf("%s %q\n got %x, %v\nwant %x", typ, s, back, err, data)
			}
		}
	}
	form := AppendCanonicalData(nil, typ, data)
	if len(form) != len(data) || !bytes.EqualFold(form, data) && isASCII(data) {
		t.Fatalf("%s %x: canonical form %x", typ, data, form)
	}
	if err := ValidateData(typ, form); err != nil {
		t.Fatalf("%s %x: canonical form: %v", typ, data, err)
	}
	if isMeta(typ) || len(data) > 60000 {
		return
	}
	var b Builder
	b.Reset(make([]byte, MaxMessageLen), Header{})
	must(t, b.AddRecord(SectionAnswer, Record{Type: typ, Class: ClassIN, Data: data}))
	m := unpack(t, string(finish(t, &b)))
	for r := range m.Records(SectionAnswer) {
		if !bytes.Equal(r.Data, data) {
			t.Fatalf("%s %x came out of a message as %x", typ, data, r.Data)
		}
	}
}

func isASCII(data []byte) bool {
	return !slices.ContainsFunc(data, func(c byte) bool { return c >= 0x80 })
}

func TestParseDataErrors(t *testing.T) {
	const long = "x23456789012345678901234567890123456789012345678901234567890"
	tests := []struct {
		t    Type
		in   string
		want string // the error without the type
	}{
		{TypeA, "", " address: missing"},
		{TypeA, " \t\r\n", " address: missing"},
		{TypeA, "10.0.0", " address: " + string(errIPv4)},
		{TypeA, "10.0.0.256", " address: " + string(errIPv4)},
		{TypeA, "10.0.0.01", " address: " + string(errIPv4)},
		{TypeA, "::1", " address: " + string(errIPv4)},
		{TypeA, `"10.0.0.1"`, " address: " + string(errQuoted)},
		{TypeA, "10.0.0.1 10.0.0.2", ": " + string(errExtra)},
		{TypeA, "10.0.0.1\n10.0.0.2", ": " + string(errLines)},
		{TypeA, "10.0.0.1\n(", ": " + string(errLines)},
		{TypeA, "10.0.0.1 ; web", ": " + string(errComment)},
		{TypeA, "(10.0.0.1", ": " + string(errParens)},
		{TypeA, "10.0.0.1)", ": " + string(errParens)},
		{TypeA, `\# 3 0a0000`, " address: " + string(errDataShort)},
		{TypeA, `\# 5 0a00000000`, ": " + string(errDataExtra)},
		{TypeA, `\# 5 0a0000`, ": " + ErrUnknownData.Error()},
		{TypeA, `\# 4 "0a000001"`, ": " + ErrUnknownData.Error()},
		{TypeA, `\# 4 0a000001 )`, ": " + string(errParens)},
		{TypeA, strings.Repeat(" ", maxDataText+1), ": " + string(errTextLong)},
		{TypeAAAA, "10.0.0.1", " address: " + string(errIPv6)},
		{TypeAAAA, "fe80::1%eth0", " address: " + string(errIPv6)},
		{TypeAAAA, "1::2::3", " address: " + string(errIPv6)},
		{TypeNS, "a..b", " name server: " + ErrLabelEmpty.Error()},
		{TypeNS, "é.example.", " name server: " + ErrNameChar.Error()},
		{TypeNS, `a\256.`, " name server: " + ErrNameEscape.Error()},
		{TypeNS, strings.Repeat(long+".", 4) + "abcdefghijk", " name server: " + ErrNameTooLong.Error()},
		{TypeNS, `\# 2 c00c`, " name server: " + string(errName)},
		{TypeNS, `\# 1 01`, " name server: " + string(errName)},
		{TypeNS, `\# 2 0000`, ": " + string(errDataExtra)},
		{TypeCNAME, "a b", ": " + string(errExtra)},
		{TypePTR, long + long + ".", " target: " + ErrLabelTooLong.Error()},
		{TypeMX, "mail.example.", " preference: " + string(errUint16)},
		{TypeMX, "65536 mail", " preference: " + string(errUint16)},
		{TypeMX, "+1 mail", " preference: " + string(errUint16)},
		{TypeMX, "10", " exchange: missing"},
		{TypeMX, "10 \"mail\"", " exchange: " + string(errQuoted)},
		{TypeMX, "\x7f", " preference: " + string(errControl)},
		{TypeTXT, "", " text: missing"},
		{TypeTXT, `"abc`, " text: " + string(errQuoteOpen)},
		{TypeTXT, `"abc\"`, " text: " + string(errQuoteOpen)},
		{TypeTXT, `"abc\`, " text: " + string(errQuoteOpen)},
		{TypeTXT, `abc\`, " text: " + string(errEscape)},
		{TypeTXT, `"\300"`, " text: " + string(errEscape)},
		{TypeTXT, `"a""b"`, " text: " + string(errQuotePlace)},
		{TypeTXT, `a"b"`, " text: " + string(errQuotePlace)},
		{TypeTXT, "\"a\nb\"", " text: " + string(errControl)},
		{TypeTXT, "a\x00b", " text: " + string(errControl)},
		{TypeTXT, "v=DMARC1; p=none", " text: " + string(errComment)},
		{TypeTXT, `"` + strings.Repeat("a", 256) + `"`, " text: " + string(errString)},
		{TypeTXT, strings.Repeat("a ", 33000), " text: " + string(errDataLong)},
		{TypeTXT, `\# 0`, " text: " + string(errDataShort)},
		{TypeTXT, `\# 2 0261`, " text: " + string(errDataShort)},
		{TypeSOA, "ns admin 1 2 3 4", " minimum: missing"},
		{TypeSOA, "ns admin 1 1h 3 4 5", " refresh: " + string(errUint32)},
		{TypeSOA, "ns admin 4294967296 1 3 4 5", " serial: " + string(errUint32)},
		{TypeSOA, "ns admin@example.com 1 1 3 4 5", " rname: " + ErrNameChar.Error()},
		{TypeSRV, "0 0 x .", " port: " + string(errUint16)},
		{TypeCAA, "1 issue x", " flags: " + string(errCAAFlags)},
		{TypeCAA, "256 issue x", " flags: " + string(errUint8)},
		{TypeCAA, "0 is-sue x", " tag: " + string(errTag)},
		{TypeCAA, "0 " + strings.Repeat("a", 256) + " x", " tag: " + string(errTag)},
		{TypeCAA, "0 " + strings.Repeat("a", 257) + " x", " tag: " + string(errTag)}, // 257 is 1 in a byte
		{TypeCAA, "0 iſsue x", " tag: " + string(errTag)},
		{TypeCAA, "0 issue", " value: missing"},
		{TypeCAA, `0 issue "\25"`, " value: " + string(errEscape)},
		{TypeCAA, "0 issue ca.example; x=y", ": " + string(errComment)},
		{TypeCAA, "0 issue (;", " value: " + string(errComment)},
		{TypeCAA, `\# 2 0000`, " tag: " + string(errTag)},
		{TypeCAA, `\# 3 000220`, " tag: " + string(errDataShort)},
		{TypeCAA, `\# 1 00`, " tag: " + string(errDataShort)},
		{TypeDS, "1 13 2 00", " digest: " + string(errHashLength)},
		{TypeDS, "1 13 1 " + strings.Repeat("00", 32), " digest: " + string(errHashLength)},
		{TypeDS, "1 13 4 " + strings.Repeat("00", 32), " digest: " + string(errHashLength)},
		{TypeDS, "1 13 4 " + strings.Repeat("00", 47), " digest: " + string(errHashLength)},
		{TypeDS, "1 13 4 " + strings.Repeat("00", 49), " digest: " + string(errHashLength)},
		{TypeDS, "1 13 9", " digest: missing"},
		{TypeDS, "1 13 9 0", " digest: " + string(errHex)},
		{TypeDS, "1 13 9 0g", " digest: " + string(errHex)},
		{TypeDS, `1 13 9 00 "00"`, " digest: " + string(errQuoted)},
		{TypeDS, `1 13 9 00 (`, " digest: " + string(errParens)},
		{TypeDS, "1 SHA256 2 00", " algorithm: " + string(errAlgorithm)},
		{TypeDS, "1 rsaſha256 9 00", " algorithm: " + string(errAlgorithm)}, // the long s is S in strings.ToUpper
		{TypeDS, "1 ındirect 9 00", " algorithm: " + string(errAlgorithm)},  // and the dotless i is I
		{TypeDS, "1 " + long + " 2 00", " algorithm: " + string(errAlgorithm)},
		{TypeDS, `\# 4 00010d09`, " digest: " + string(errDataShort)},
		{TypeTLSA, "3 1 1 00", " certificate association data: " + string(errHashLength)},
		{TypeTLSA, "3 1 2 00", " certificate association data: " + string(errHashLength)},
		{TypeTLSA, "3 x 2 00", " selector: " + string(errUint8)},
		{TypeSSHFP, "1 1 00", " fingerprint: " + string(errHashLength)},
		{TypeSSHFP, "1 2 " + strings.Repeat("00", 20), " fingerprint: " + string(errHashLength)},
		{TypeDNSKEY, "256 2 13 AAAA", " protocol: " + string(errProtocol)},
		{TypeDNSKEY, "256 3 13 AAA", " public key: " + string(errBase64)},
		{TypeDNSKEY, "256 3 13 AAB=", " public key: " + string(errBase64)},
		{TypeDNSKEY, "256 3 13", " public key: missing"},
		{TypeRRSIG, "FOO 5 3 1 1 1 1 . AAAA", " type covered: " + ErrType.Error()},
		{TypeRRSIG, "A 5 3 1 20030230000000 1 1 . AAAA", " signature expiration: " + string(errTime)},
		{TypeRRSIG, "A 5 3 1 21060207062816 1 1 . AAAA", " signature expiration: " + string(errTime)},
		{TypeRRSIG, "A 5 3 1 19691231235959 1 1 . AAAA", " signature expiration: " + string(errTime)},
		{TypeRRSIG, "A 5 3 1 1 4294967296 1 . AAAA", " signature inception: " + string(errTime)},
		{TypeRRSIG, "A 5 3 1 1 tomorrow 1 . AAAA", " signature inception: " + string(errTime)},
		{TypeRRSIG, "A 5 3 1 2003032217310x 1 1 . AAAA", " signature expiration: " + string(errTime)},
		{TypeNSEC, "a.", " types: missing"},
		{TypeNSEC, "a. FOO", " types: " + ErrType.Error()},
		{TypeNSEC, "a. ſOA", " types: " + ErrType.Error()},
		{TypeNSEC, `a. "A"`, " types: " + string(errQuoted)},
		{TypeNSEC, "a. A ;", " types: " + string(errComment)},
		{TypeNSEC, "a. TYPE0", " types: " + string(errMetaType)},
		{TypeNSEC, "a. ANY", " types: " + string(errMetaType)},
		{TypeNSEC, "a. OPT", " types: " + string(errMetaType)},
		{TypeNSEC, `\# 4 00000180`, " types: " + string(errMetaType)},
		{TypeNSEC, `\# 9 00 0006 000000000040`, " types: " + string(errMetaType)},
		{TypeNSEC, `\# 20 00 0011` + strings.Repeat("00", 16) + "40", " types: " + string(errMetaType)},
		{TypeNSEC, `\# 2 0000`, " types: " + string(errBitmap)},
		{TypeNSEC, `\# 3 000000`, " types: " + string(errBitmap)},
		{TypeNSEC, `\# 5 0000024000`, " types: " + string(errBitmap)},
		{TypeNSEC, `\# 4 00000240`, " types: " + string(errBitmap)},
		{TypeNSEC, `\# 36 00 0021` + strings.Repeat("01", 33), " types: " + string(errBitmap)},
		{TypeNSEC, `\# 7 00 010140 000140`, " types: " + string(errBitmap)},
		{TypeNSEC, `\# 7 00 000140 000140`, " types: " + string(errBitmap)},
		{TypeNSEC3, "1 0 0 - 00", " next hashed owner name: " + string(errHashLength)},
		{TypeNSEC3, "2 0 0 - 01", " next hashed owner name: " + string(errHash)},
		{TypeNSEC3, "2 0 0 - 0000000ſ", " next hashed owner name: " + string(errHash)},
		{TypeNSEC3, "2 0 0 - 0000000ı", " next hashed owner name: " + string(errHash)},
		{TypeNSEC3, "2 0 0 - 0", " next hashed owner name: " + string(errHash)},
		{TypeNSEC3, "2 0 0 - 00======", " next hashed owner name: " + string(errHash)},
		{TypeNSEC3, "2 0 0 - " + strings.Repeat("0", 416), " next hashed owner name: " + string(errHash)},
		{TypeNSEC3, `\# 6 020000000000`, " next hashed owner name: " + string(errHash)},
		{TypeNSEC3PARAM, "1 0 0 abc", " salt: " + string(errSalt)},
		{TypeNSEC3PARAM, "1 0 0 " + strings.Repeat("00", 256), " salt: " + string(errSalt)},
		{TypeNSEC3PARAM, "1 0 0 aa bb", ": " + string(errExtra)},
		{Type(731), `"a" "b"`, ": " + string(errNoText)},
		{TypeHINFO, "(", " cpu: " + string(errParens)},
		{TypeMINFO, "a", " emailbx: missing"},
		{TypeRP, `\# 1 00`, " txt-dname: " + string(errName)},
		{TypeAFSDB, "x host.", " subtype: " + string(errUint16)},
		{TypeLOC, "99 0 0 N 0 0 0 E 0m", " location: " + string(errLOC)},
		{TypeNAPTR, `\# 1 00`, " order: " + string(errDataShort)},
		{TypeKX, "x host.", " preference: " + string(errUint16)},
		{TypeCERT, "BADTYPE 1 13 AQID", " type: " + string(errCertType)},
		{TypeDNAME, "a b", ": " + string(errExtra)},
		{TypeAPL, "3:192.0.2.1/24", " items: " + string(errAPL)},
		{TypeIPSECKEY, "10 9 0 .", " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, "10 0 0 . AQID", " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, "10 1 0 192.0.2.38 AQID", " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, "10 2 0 2001:db8::1 AQID", " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, "10 3 0 gw.example.com. AQID", " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, `\# 8 0a0100c000022601`, " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, `\# 20 0a020020010db800000000000000000000000101`, " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, `\# 3 0a0002`, " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, `\# 7 0a0102c0000226`, " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, "10 0 2 .", " ipseckey: " + string(errIPSECKEY)},
		{TypeIPSECKEY, "10 1 2 192.0.2.38", " ipseckey: " + string(errIPSECKEY)},
		{TypeDHCID, "not-base64!", " digest: " + string(errBase64)},
		{TypeSMIMEA, "3 0 1 00", " certificate association data: " + string(errHashLength)},
		{TypeHIP, "2 zz AQID", " hip: " + string(errHIP)},
		{TypeCDS, "1 13 2 00", " digest: " + string(errHashLength)},
		{TypeCDNSKEY, "257 2 13 AQID", " protocol: " + string(errProtocol)},
		{TypeOPENPGPKEY, "!!!", " public key: " + string(errBase64)},
		{TypeCSYNC, "x 3 A", " soa serial: " + string(errUint32)},
		{TypeZONEMD, "1 2 1 " + strings.Repeat("00", 48), " scheme: " + string(errZONEMD)},
		{TypeZONEMD, "1 1 1 00", " digest: " + string(errHashLength)},
		{TypeNID, "10 bad", " nodeid: " + string(errNodeID)},
		{TypeL32, "10 ::1", " locator32: " + string(errIPv4)},
		{TypeL64, "10 bad", " locator64: " + string(errNodeID)},
		{TypeLP, "10", " fqdn: missing"},
		{TypeEUI48, "00-00-5e", " address: " + string(errEUI48)},
		{TypeEUI64, "00-00-5e", " address: " + string(errEUI64)},
		{TypeURI, `10 1 ""`, " target: missing"},
		{TypeAVC, "", " text: missing"},
		{TypeAMTRELAY, "10 2 0 .", " relay: " + string(errAMTRELAY)},
		{TypeRESINFO, "", " text: missing"},
		{TypeWALLET, "", " text: missing"},
		{TypeTA, "1 13 2 00", " digest: " + string(errHashLength)},
		{TypeDLV, "1 13 2 00", " digest: " + string(errHashLength)},

		// RFC 9460, appendix D.3.
		{TypeSVCB, "1 foo.example.com. (\n key123=abc key123=def\n )", " key123: " + string(errParamTwice)},
		{TypeSVCB, "1 foo.example.com. mandatory", " mandatory: " + string(errListEmpty)},
		{TypeSVCB, "1 foo.example.com. alpn", " alpn: " + string(errListEmpty)},
		{TypeSVCB, "1 foo.example.com. port", " port: " + string(errUint16)},
		{TypeSVCB, "1 foo.example.com. ipv4hint", " ipv4hint: " + string(errListEmpty)},
		{TypeSVCB, "1 foo.example.com. ipv6hint", " ipv6hint: " + string(errListEmpty)},
		{TypeSVCB, "1 foo.example.com. no-default-alpn=abc", " no-default-alpn: " + string(errParamEmpty)},
		{TypeSVCB, "1 foo.example.com. mandatory=key123", " mandatory: " + string(errMandatoryGone)},
		{TypeSVCB, "1 foo.example.com. mandatory=mandatory", " mandatory: " + string(errMandatorySelf)},
		{TypeSVCB, "1 foo.example.com. mandatory=key123,key123 key123=abc", " mandatory: " + string(errMandatoryTwice)},
		// Other ones of the same kinds.
		{TypeHTTPS, "1 . mandatory=alpn,port alpn=h2", " mandatory: " + string(errMandatoryGone)},
		{TypeHTTPS, "1 . mandatory=alpn,foo alpn=h2", " mandatory: " + string(errParamKey)},
		{TypeHTTPS, `1 . mandatory=al\112n alpn=h2`, " mandatory: " + string(errParamEscape)},
		{TypeHTTPS, "1 . no-default-alpn", " no-default-alpn: " + string(errNeedsALPN)},
		{TypeHTTPS, "1 . key1=\\002h2 alpn=h3", " alpn: " + string(errParamTwice)},
		{TypeHTTPS, "1 . ALPN=h2", " parameter 1: " + string(errParamKey)},
		{TypeHTTPS, "1 . port=1 unknownparam=1", " parameter 2: " + string(errParamKey)},
		// F16: IANA SvcParams validation errors.
		{TypeHTTPS, `1 . dohpath=""`, " dohpath: " + string(errParamNonEmpty)},
		{TypeHTTPS, `1 . ohttp=1`, " ohttp: " + string(errParamEmpty)},
		{TypeHTTPS, `1 . tls-supported-groups=""`, " tls-supported-groups: " + string(errListEmpty)},
		{TypeHTTPS, `1 . tls-supported-groups=29,29`, " tls-supported-groups: " + string(errTLSGroups)},
		{TypeHTTPS, `1 . docpath=""`, " docpath: " + string(errParamNonEmpty)},
		{TypeHTTPS, `1 . pvd=1`, " pvd: " + string(errParamEmpty)},
		{TypeHTTPS, `1 . oots=101`, " oots: " + string(errOOTS)},
		// F16: DSYNC, HHIT, BRID invalid inputs.
		{TypeDSYNC, "CDS NOTIFY 70000 target.", " port: " + string(errUint16)},
		{TypeDSYNC, "CDS BADSCHEME 53 target.", " scheme: " + string(errDSYNCScheme)},
		{TypeHHIT, "not-valid-base64!", " data: " + string(errBase64)},
		{TypeBRID, "not-valid-base64!", " data: " + string(errBase64)},
		// RFC 9848, section 3, and RFC 9849, section 4.
		{TypeHTTPS, "1 . ech", " ech: " + string(errECH)},
		{TypeHTTPS, `1 . ech=""`, " ech: " + string(errECH)},
		{TypeHTTPS, "1 . key5", " ech: " + string(errECH)},
		{TypeHTTPS, `1 . key5=\000`, " ech: " + string(errECH)},
		{TypeHTTPS, "1 . ech=ABC...", " ech: " + string(errBase64)},
		{TypeHTTPS, "1 . ech=AAT+DQA", " ech: " + string(errBase64)},          // without padding
		{TypeHTTPS, "1 . ech=AAkAAQAAAAIAAf9=", " ech: " + string(errBase64)}, // bits left over
		{TypeHTTPS, "1 . ech=AAT-DQAA", " ech: " + string(errBase64)},         // the alphabet of URLs
		{TypeHTTPS, `1 . ech="AAT+ DQAA"`, " ech: " + string(errBase64)},
		{TypeHTTPS, `1 . ech="AAT\+DQAA"`, " ech: " + string(errParamEscape)},
		{TypeHTTPS, "1 . ech=AAA=", " ech: " + string(errECH)}, // an empty list
		{TypeHTTPS, "1 . ech=" + echExample[4:], " ech: " + string(errECH)},
		{TypeHTTPS, "1 . ech=" + echExample[:96], " ech: " + string(errECH)}, // cut
		{TypeHTTPS, "1 . ech=/g0AAA==", " ech: " + string(errECH)},           // a configuration without its list
		{TypeHTTPS, "1 . ech=AAP+DQA=", " ech: " + string(errECH)},           // it ends in the length
		{TypeHTTPS, "1 . ech=AAT+DQAB", " ech: " + string(errECH)},           // and in the contents
		{TypeHTTPS, "1 . ech=AAX+DQAA", " ech: " + string(errECH)},           // a longer list than the value
		{TypeHTTPS, "1 . ech=AAT+DQAAAA==", " ech: " + string(errECH)},       // and a shorter one
		// The list says 4 bytes, and there is a whole configuration after it.
		{TypeHTTPS, `\# 17 0001 00 0005 000a 0004 fe0d0000 fe0d0000`, " ech: " + string(errECH)},
		{TypeHTTPS, "1 . ech=" + strings.Repeat("AAAA", 21846), " ech: " + string(errParamLong)},
		{TypeHTTPS, "1 . ech=AAT+DQAA key5=a", " ech: " + string(errParamTwice)},
		{TypeHTTPS, "1 . mandatory=ech", " mandatory: " + string(errMandatoryGone)},
		// An alias, in text and in binary.
		{TypeHTTPS, "0 svc alpn=h2", " parameters: " + string(errAliasParams)},
		{TypeSVCB, "0 svc port=53", " parameters: " + string(errAliasParams)},
		{TypeSVCB, "0 svc key669", " parameters: " + string(errAliasParams)},
		{TypeSVCB, `\# 7 0000 00 029d0000`, " parameters: " + string(errAliasParams)},
		{TypeHTTPS, "1 . key", " parameter 1: " + string(errParamKey)},
		{TypeHTTPS, "1 . key01", " parameter 1: " + string(errParamKey)},
		{TypeHTTPS, "1 . key65536", " parameter 1: " + string(errParamKey)},
		{TypeHTTPS, "1 . =x", " parameter 1: " + string(errParamKey)},
		{TypeHTTPS, `1 . "port=1"`, " parameters: " + string(errQuotePlace)},
		{TypeHTTPS, `1 . key669="a"b`, " parameters: " + string(errQuotePlace)},
		{TypeHTTPS, `1 . key669=a"b"`, " parameters: " + string(errQuotePlace)},
		{TypeHTTPS, `1 . ;`, " parameters: " + string(errComment)},
		{TypeHTTPS, `1 . key669=\999`, " key669: " + string(errEscape)},
		{TypeHTTPS, `1 . alpn=\999`, " alpn: " + string(errEscape)},
		{TypeHTTPS, `1 . alpn=h2,`, " alpn: " + string(errListEmpty)},
		{TypeHTTPS, `1 . alpn="h2\\"`, " alpn: " + string(errListEscape)},
		{TypeHTTPS, `1 . alpn="h\\2"`, " alpn: " + string(errListEscape)},
		{TypeHTTPS, `1 . alpn=` + strings.Repeat("a", 256), " alpn: " + string(errALPN)},
		{TypeHTTPS, `1 . key1`, " alpn: " + string(errALPN)},
		{TypeHTTPS, `1 . key1=\000`, " alpn: " + string(errALPN)},
		{TypeHTTPS, `1 . key1=\002a`, " alpn: " + string(errALPN)},
		{TypeHTTPS, `1 . port=65536`, " port: " + string(errUint16)},
		{TypeHTTPS, `1 . port=\049`, " port: " + string(errParamEscape)},
		{TypeHTTPS, `1 . key3=a`, " port: " + string(errUint16)},
		{TypeHTTPS, `1 . ipv4hint=1.2.3.4,::1`, " ipv4hint: " + string(errIPv4)},
		{TypeHTTPS, `1 . ipv6hint=::1,1.2.3.4`, " ipv6hint: " + string(errIPv6)},
		{TypeHTTPS, `\# 7 0001 00 00040000`, " ipv4hint: " + string(errIPv4)},
		{TypeHTTPS, `\# 7 0001 00 00060000`, " ipv6hint: " + string(errIPv6)},
		{TypeHTTPS, `1 . key4=abc`, " ipv4hint: " + string(errIPv4)},
		{TypeHTTPS, `1 . key6=abcd`, " ipv6hint: " + string(errIPv6)},
		{TypeHTTPS, `1 . key0`, " mandatory: " + string(errMandatory)},
		{TypeHTTPS, `1 . key0=\000`, " mandatory: " + string(errMandatory)},
		{TypeHTTPS, `1 . key0=\000\004\000\003 port=1 ipv4hint=1.2.3.4`, " mandatory: " + string(errParamOrder)},
		{TypeHTTPS, `1 . key669=` + strings.Repeat("a", 65536), " key669: " + string(errParamLong)},
		{TypeHTTPS, `1 . key669=` + strings.Repeat("a", 40000) + ` key668=` + strings.Repeat("a", 40000) + ` key667=` + strings.Repeat("a", 40000),
			" parameters: " + string(errDataLong)},
		{TypeHTTPS, `\# 11 0001 00 0004 0004 010203`, ": " + ErrUnknownData.Error()},
		{TypeHTTPS, `\# 10 0001 00 0004 0004 010203`, " parameters: " + string(errDataShort)},
		{TypeHTTPS, `\# 6 0001 00 000400`, " parameters: " + string(errDataShort)},
		{TypeHTTPS, `\# 11 0001 00 029d0000 029c0000`, " key668: " + string(errParamOrder)},
		{TypeHTTPS, `\# 11 0001 00 029d0000 029d0000`, " key669: " + string(errParamTwice)},
	}
	origin := mustName(t, "example.com")
	refused := map[Type]int{}
	for _, tt := range tests {
		refused[tt.t]++
		data, err := ParseData(tt.t, tt.in, origin)
		var e *DataError
		if !errors.As(err, &e) || e.Type != tt.t || errors.Unwrap(err) == nil || data != nil {
			t.Errorf("%s %.80q = %x, %v", tt.t, tt.in, data, err)
			continue
		}
		if got, want := err.Error(), tt.t.String()+tt.want; got != want {
			t.Errorf("%s %.80q\n got %s\nwant %s", tt.t, tt.in, got, want)
		}
		checkInputNotInError(t, tt.in, err)
	}
	for typ := range dataFormats {
		if refused[typ] == 0 {
			t.Errorf("no invalid text of %s", typ)
		}
	}
}

// checkInputNotInError checks that a long word of the input is not in the error.
func checkInputNotInError(t testing.TB, in string, err error) {
	t.Helper()
	if len(err.Error()) > 200 {
		t.Errorf("long error, of %d bytes", len(err.Error()))
	}
	for _, w := range strings.Fields(in) {
		if len(w) > 20 && strings.Contains(err.Error(), w) {
			t.Errorf("the error repeats the input: %v", err)
		}
	}
}

// TestValidateDataCut cuts the data of each example, and adds to it, in every place: it is
// another valid record or an error, and nothing else.
func TestValidateDataCut(t *testing.T) {
	origin := mustName(t, "ISI.EDU")
	for _, tt := range dataExamples {
		data, err := ParseData(tt.t, tt.in, origin)
		if err != nil {
			continue // in TestDataExamples
		}
		for i := range data {
			tryData(t, tt.t, data[:i:i])
			tryData(t, tt.t, slices.Insert(slices.Clone(data), i, 0xff))
		}
		tryData(t, tt.t, append(slices.Clone(data), 0))
	}
	err := ValidateData(731, make([]byte, MaxMessageLen+1))
	if !errors.Is(err, errDataLong) {
		t.Errorf("long data: %v", err)
	}
}

// TestLongestText has the longest texts that data has: they are within maxDataText.
func TestLongestText(t *testing.T) {
	// The longest name, with each byte escaped, and every type.
	var data []byte
	for _, size := range []uint8{63, 63, 63, 61} {
		data = append(append(data, size), bytes.Repeat([]byte{0xff}, int(size))...)
	}
	data = append(data, 0)
	for window := range 256 {
		bitmap := bytes.Repeat([]byte{0xff}, bitmapLen)
		if window == 0 { // without the ones that isMeta tells
			bitmap = bitmap[:16]
			bitmap[0], bitmap[TypeOPT/8] = 0x7f, 0xff&^(0x80>>(TypeOPT%8))
		}
		data = append(append(data, uint8(window), uint8(len(bitmap)&0xff)), bitmap...)
	}
	must(t, ValidateData(TypeNSEC, data))
	text := string(AppendData(nil, TypeNSEC, data))
	if len(text) <= 8*MaxMessageLen {
		t.Errorf("the text of NSEC has only %d bytes: %.20s", len(text), text)
	}
	if back, err := ParseData(TypeNSEC, text, Name{}); err != nil || !bytes.Equal(back, data) {
		t.Errorf("%d bytes of text became %d of data, not %d: %v", len(text), len(back), len(data), err)
	}
	// As much as fits after "1 ." in lists of protocols, of commas escaped twice.
	protocols := strings.Repeat(","+strings.Repeat(`\092\044`, 255), (MaxMessageLen-3-4)/256)[1:]
	if data, err := ParseData(TypeSVCB, `1 . alpn="`+protocols+`"`, Name{}); err != nil || len(data) < MaxMessageLen-256 {
		t.Errorf("list of protocols: %d bytes, %v", len(data), err)
	}
}

// tryData checks what has to be true of any data.
func tryData(t testing.TB, typ Type, data []byte) {
	t.Helper()
	err := ValidateData(typ, data)
	if err == nil {
		checkValidData(t, typ, data)
		return
	}
	var e *DataError
	if !errors.As(err, &e) || e.Type != typ || e.Err == nil {
		t.Fatalf("%s %x: unexpected error %v", typ, data, err)
	}
	if got, want := AppendData(nil, typ, data), AppendUnknownData(nil, data); !bytes.Equal(got, want) {
		t.Fatalf("%s %x: text %s", typ, data, got)
	}
	if len(data) <= MaxMessageLen {
		if _, err := ParseData(typ, string(AppendUnknownData(nil, data)), Name{}); err == nil {
			t.Fatalf("%s %x: refused as data and accepted as text", typ, data)
		}
	}
}

func addDataTypes(f *testing.F, add func(t Type)) {
	for typ := range dataFormats {
		add(typ)
	}
	for _, typ := range []Type{0, 731, TypeHINFO, TypeRP, TypeNAPTR, TypeNXT} {
		add(typ)
	}
}

// FuzzParseData reads any text as the data of each type.
func FuzzParseData(f *testing.F) {
	for _, tt := range dataExamples {
		f.Add(uint16(tt.t), tt.in)
	}
	addDataTypes(f, func(t Type) { f.Add(uint16(t), `\# 1 00`) })
	origin := mustName(f, "example.com")
	f.Fuzz(func(t *testing.T, typ uint16, s string) {
		data, err := ParseData(Type(typ), s, origin)
		if err != nil {
			var e *DataError
			if !errors.As(err, &e) || e.Type != Type(typ) || e.Err == nil {
				t.Fatalf("unexpected error %v", err)
			}
			checkInputNotInError(t, s, err)
			return
		}
		checkValidData(t, Type(typ), data)
	})
}

// FuzzValidateData reads any bytes as the data of each type.
func FuzzValidateData(f *testing.F) {
	origin := mustName(f, "ISI.EDU")
	for _, tt := range dataExamples {
		if data, err := ParseData(tt.t, tt.in, origin); err == nil {
			f.Add(uint16(tt.t), data)
		}
	}
	addDataTypes(f, func(t Type) { f.Add(uint16(t), []byte{0}) })
	f.Fuzz(func(t *testing.T, typ uint16, data []byte) {
		given := bytes.Clone(data)
		tryData(t, Type(typ), data)
		DataTarget(Type(typ), data)
		_ = checkParamsTogether(data) // not checked before: no bytes may make it panic
		if !bytes.Equal(data, given) {
			t.Fatal("the data was changed")
		}
	})
}

func BenchmarkValidateData(b *testing.B) {
	data, err := ParseData(TypeHTTPS, `1 . alpn="h2,h3" ipv4hint=192.0.2.1 ipv6hint=2001:db8::1`, Name{})
	must(b, err)
	b.ReportAllocs()
	for b.Loop() {
		must(b, ValidateData(TypeHTTPS, data))
	}
}
