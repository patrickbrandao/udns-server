import { describe, expect, it } from "vitest";
import { canonicalCidr, isClassless, parseBlock, parseIPv4, parseIPv6, reverseZones } from "./ip";
import { absolute, compareNames, displayName, nameError, relative } from "./names";
import {
  checkValues,
  describeTtl,
  emptyValues,
  formatRecord,
  parseRecord,
  recordTypes,
  ttlError,
} from "./records";

const zone = "example.net";

describe("names", () => {
  it.each(["www", "_dmarc", "a.b.example.net.", "0/25.2.0.192.in-addr.arpa", "xn--caf-dma"])(
    "accepts %s",
    (name) => {
      expect(nameError(name)).toBeUndefined();
    },
  );

  it.each(["", ".", "a..b", ".a", "-a", "a-", "a b", "café", "*", "a".repeat(64)])(
    "refuses %j",
    (name) => {
      expect(nameError(name)).toBeDefined();
    },
  );

  it("shows the whole name that is not valid, and not only the part between two dots", () => {
    expect(nameError("www.exa mple.net")).toContain('"www.exa mple.net" is not a valid name.');
  });

  it("limits the whole name and accepts a wildcard only as the first label", () => {
    expect(nameError(Array(64).fill("abc").join("."))).toBe("A name has at most 253 characters.");
    expect(nameError("*.apps", { wildcard: true })).toBeUndefined();
    expect(nameError("a.*", { wildcard: true })).toBeDefined();
  });

  it("completes names without the final dot with the zone", () => {
    expect(absolute("WWW", zone)).toBe("www.example.net.");
    expect(absolute("mail.example.org.", zone)).toBe("mail.example.org.");
    expect(absolute("@", zone)).toBe("example.net.");
  });

  it("finds the name relative to the zone", () => {
    expect(relative("www", zone)).toBe("www");
    expect(relative("www.example.net", zone)).toBe("www");
    expect(relative("example.net.", zone)).toBe("@");
    expect(relative("", zone)).toBe("@");
    expect(relative("www.example.org.", zone)).toBeUndefined();
    expect(relative("notexample.net.", zone)).toBeUndefined();
    expect(displayName("@", zone)).toBe("example.net");
    expect(displayName("www", zone)).toBe("www.example.net");
  });

  it("sorts the zone first and then by labels from the right", () => {
    const names = ["www", "host-10", "a.www", "@", "host-9"];
    expect(names.sort(compareNames)).toEqual(["@", "host-9", "host-10", "www", "a.www"]);
    expect(compareNames("a", "a")).toBe(0);
  });
});

describe("addresses", () => {
  it("reads IPv4 and IPv6 addresses", () => {
    expect(parseIPv4("192.0.2.1")).toEqual([192, 0, 2, 1]);
    expect(parseIPv6("2001:db8::1")?.slice(0, 4)).toEqual([0x20, 0x01, 0x0d, 0xb8]);
    expect(parseIPv6("::")).toEqual(Array(16).fill(0));
    expect(parseIPv6("::ffff:192.0.2.1")?.slice(10)).toEqual([255, 255, 192, 0, 2, 1]);
    expect(parseIPv6("2001:db8:3:4:5:6:192.0.2.1")).toHaveLength(16);
    expect(parseIPv6("2001:db8:3:4:5:6:7:8")).toHaveLength(16);
  });

  it.each(["192.0.2.256", "192.0.2", "192.0.02.1", "192.0.2.1.5", "a.b.c.d", ""])(
    "refuses %j",
    (text) => {
      expect(parseIPv4(text)).toBeUndefined();
    },
  );

  it.each([
    "2001:db8::2::3",
    "2001:db8:3:4:5:6:7",
    "2001:db8:3:4:5:6:7:8:9",
    "2001:db8:12345::",
    "2001:db8:g::",
    "2001:db8:3:4:5:6:7::8:9",
  ])("refuses %j", (text) => {
    expect(parseIPv6(text)).toBeUndefined();
  });

  it.each([
    ["192.0.2.0/24", ["2.0.192.in-addr.arpa"]],
    ["10.1.0.0/16", ["1.10.in-addr.arpa"]],
    ["198.18.2.0/23", ["2.18.198.in-addr.arpa", "3.18.198.in-addr.arpa"]],
    ["192.0.2.64/26", ["64/26.2.0.192.in-addr.arpa"]],
    ["192.0.2.9/32", ["9.2.0.192.in-addr.arpa"]],
    ["2001:db8::/32", ["8.b.d.0.1.0.0.2.ip6.arpa"]],
    ["2001:db8::/35", ["0.8.b.d.0.1.0.0.2.ip6.arpa", "1.8.b.d.0.1.0.0.2.ip6.arpa"]],
  ])("turns %s into its reverse zones", (text, zones) => {
    const block = parseBlock(text);
    if (typeof block === "string") throw new Error(block);
    expect(reverseZones(block)).toEqual(zones);
    expect(isClassless(block)).toBe(zones.length === 1 && /^192\.0\.2\.(64|9)\//.test(text));
  });

  it.each(["192.0.2.0", "192.0.2.1/24", "x/24", "192.0.2.0/33", "2001:db8::/0", "192.0.2.0/24/9"])(
    "refuses the block %s",
    (text) => {
      expect(typeof parseBlock(text)).toBe("string");
    },
  );

  it.each([
    ["192.0.2.5/24", "192.0.2.0/24"],
    ["0.0.0.0/0", "0.0.0.0/0"],
    ["2001:0db8::1/32", "2001:db8::/32"],
    ["2001:db8:1:2:3:4:5:6/128", "2001:db8:1:2:3:4:5:6/128"],
    ["::/0", "::/0"],
  ])("canonicalizes CIDR %s to %s", (input, expected) => {
    expect(canonicalCidr(input)).toBe(expected);
  });

  it.each([
    "192.0.2.1",
    "192.0.2.0/33",
    "192.0.2.0/01",
    "2001:db8::/129",
    "bad/24",
    "192.0.2.0/24/8",
  ])("refuses invalid CIDR %s", (input) => {
    expect(canonicalCidr(input)).toBeUndefined();
  });
});

describe("records", () => {
  it.each([
    ["A", "192.0.2.1"],
    ["AAAA", "2001:db8::1"],
    ["CNAME", "www.example.org."],
    ["MX", "10 mx1.example.net."],
    ["TXT", '"v=spf1 -all"'],
    ["SRV", "10 60 5060 sip.example.net."],
    ["CAA", '0 issue "ca.example.org; account=1"'],
    ["DS", "40211 13 2 0aff"],
    ["TLSA", "3 1 1 0aff"],
    ["SSHFP", "4 2 0aff"],
    ["HTTPS", "1 . alpn=h2,h3 port=443"],
    ["SVCB", "0 www.example.net."],
    ["SOA", "ns1.example.net. hostmaster.example.net. 5 7200 3600 1209600 300"],
  ])("reads and writes %s", (type, text) => {
    const values = parseRecord(type, text);
    if (values === undefined) throw new Error("not read");
    expect(checkValues(type, values, "example.net")).toEqual({});
    expect(formatRecord(type, values, zone)).toBe(text);
  });

  it("joins and splits long texts, and escapes what is not printable", () => {
    expect(parseRecord("TXT", '"a" "b"')).toEqual({ text: "ab" });
    const long = formatRecord("TXT", { text: "x".repeat(300) }, zone);
    expect(long).toBe(`"${"x".repeat(255)}" "${"x".repeat(45)}"`);
    const odd = formatRecord("TXT", { text: 'é "\\' }, zone);
    expect(odd).toBe('"\\195\\169 \\"\\\\"');
    expect(parseRecord("TXT", odd)).toEqual({ text: 'é "\\' });
  });

  it("counts the zone in the size of a name that is relative to it", () => {
    const part = "x".repeat(60);
    const fits = `${part}.${part}.${part}.${"x".repeat(253 - 183 - 1 - "example.net".length)}`;
    const check = (exchange: string) =>
      checkValues("MX", { preference: "10", exchange }, "example.net");
    expect(check(fits)).toEqual({});
    expect(check(`${fits}x`).exchange).toMatch(/With the zone at its end/);
    expect(check(`${fits}x.`)).toEqual({});
  });

  it("joins data written with spaces", () => {
    expect(parseRecord("DS", "1 13 2 0A FF")).toMatchObject({ digest: "0AFF" });
  });

  it("reports incomplete and invalid records", () => {
    expect(parseRecord("MX", "10")).toBeUndefined();
    expect(parseRecord("A", " ")).toBeUndefined();
    expect(checkValues("A", { address: "x" }, "example.net")).toHaveProperty("address");
    expect(checkValues("MX", { preference: "70000", exchange: "" }, "example.net")).toEqual({
      preference: "Preference must be a number from 0 to 65535.",
      exchange: "Mail server is required.",
    });
    expect(
      checkValues("TLSA", { usage: "3", selector: "1", matching: "1", data: "abc" }, "example.net"),
    ).toEqual({
      data: "Enter an even number of hexadecimal digits.",
    });
  });

  it("has a form for every editable type of D-0045", () => {
    expect(recordTypes.map((t) => t.type).sort()).toEqual(
      "A AAAA CAA CNAME DS HTTPS MX NS PTR SOA SRV SSHFP SVCB TLSA TXT".split(" "),
    );
    expect(emptyValues("MX")).toEqual({ preference: "10", exchange: "" });
  });

  it("checks and describes the TTL", () => {
    expect(ttlError("2147483647")).toBeUndefined();
    expect(ttlError("2147483648")).toBeDefined();
    expect(ttlError("1h")).toBeDefined();
    expect(describeTtl(0)).toBe("0 s");
    expect(describeTtl(5400)).toBe("1 h 30 min");
  });
});
