import { describe, expect, it } from "vitest";
import contacts from "../../testdata/contacts.json";
import { contactAddress, contactError, contactName } from "./mailbox";
import { checkValues, formatRecord, parseRecord } from "./records";

const zone = "example.org";
const sixtyThree = "x".repeat(63);

describe("contact of a zone", () => {
  // contact_test.go proves, with the same file, that the server reads each name as that contact.
  it.each(contacts)("turns $address into $name and back", ({ address, name }) => {
    expect(contactError(address)).toBeUndefined();
    expect(contactError(name)).toBeUndefined();
    expect(contactName(address)).toBe(name);
    expect(contactName(name)).toBe(name);
    expect(contactAddress(name)).toBe(address);
  });

  it.each(contacts)("keeps $address in a SOA record", ({ address, name }) => {
    const text = `ns1.example.net. ${name} 5 7200 3600 1209600 300`;
    const values = parseRecord("SOA", text);
    if (values === undefined) throw new Error("not read");
    expect(values).toMatchObject({ rname: address, serial: "5", minimum: "300" });
    expect(checkValues("SOA", values)).toEqual({});
    expect(formatRecord("SOA", values, zone)).toBe(text);
  });

  it("keeps the case of the part before the @, and not the one of the domain", () => {
    expect(contactName(" First.Last@Example.NET ")).toBe("First\\.Last.example.net.");
    expect(contactName("me@example.net.")).toBe("me.example.net.");
  });

  it("reads a name without the final dot as relative to the zone, when there is one", () => {
    expect(contactName("hostmaster", zone)).toBe("hostmaster.example.org.");
    expect(contactName("first\\.last.mail", zone)).toBe("first\\.last.mail.example.org.");
    expect(contactName("@", zone)).toBe("example.org.");
    expect(contactName("me@example.net", zone)).toBe("me.example.net.");
    expect(contactName("hostmaster.example.net")).toBe("hostmaster.example.net.");
    expect(contactName("hostmaster")).toBe("hostmaster.");
  });

  it("writes the escapes of a name as the server does", () => {
    expect(contactName("a\\046b\\c\\255.example.net.")).toBe("a\\.bc\\255.example.net.");
  });

  it.each([
    "hostmaster",
    "hostmaster.",
    "first\\.last",
    "a\\.",
    "a\\255.example.net.",
    "a\\000b.example.net.",
    "john\\032doe.example.net.",
    "a\\@b.example.net.",
    "\\239\\187\\191a.example.net.",
    "a.b\\.c.example.net.",
    "a\\300.example.net.",
    ".",
    "@",
  ])("leaves as a name what is not an address: %s", (name) => {
    expect(contactAddress(name)).toBe(name);
  });

  it("accepts up to 63 bytes before the @, whatever the number of characters", () => {
    expect(contactError(`${sixtyThree}@example.net`)).toBeUndefined();
    const tooLong = 'The part before the "@" has at most 63 bytes in a DNS name.';
    expect(contactError(`${sixtyThree}x@example.net`)).toBe(tooLong);
    expect(contactError(`${"é".repeat(31)}@example.net`)).toBeUndefined();
    expect(contactError(`${"é".repeat(32)}@example.net`)).toBe(tooLong);
    // The escapes take no room in the name.
    expect(contactError(`${".".repeat(63)}@example.net`)).toBeUndefined();
    expect(contactError(`${"\\.".repeat(63)}.example.net.`)).toBeUndefined();
    expect(contactError(`${"\\.".repeat(64)}.example.net.`)).toMatch(/^The first part has at most/);
  });

  it("accepts up to 253 bytes in all", () => {
    const domain = `${sixtyThree}.${sixtyThree}.${"x".repeat(61)}`; // 189 bytes
    expect(contactError(`${sixtyThree}@${domain}`)).toBeUndefined();
    expect(contactError(`${sixtyThree}@${domain}.`)).toBeUndefined();
    expect(contactError(`${sixtyThree}@${domain}x`)).toMatch(/at most 253 bytes/);
    expect(contactError(`${sixtyThree}.${domain}x`)).toMatch(/at most 253 bytes/);
  });

  it.each([
    ["@", 'Enter the part before the "@".'],
    ["@example.net", 'Enter the part before the "@".'],
    ["me@", 'Enter the domain after the "@".'],
    ["me@a..b", "A name cannot have two dots in a row or start with a dot."],
    ["me@exa mple.net", '"exa mple.net" is not a valid name.'],
    ["john doe@example.net", "can only have spaces"],
    ["me@home@example.net", "can only have spaces"],
    ["a\tb@example.net", "An address cannot have control characters."],
    ["", "Enter a name."],
    [".", "Enter a name."],
    ["..", "A name cannot have two dots in a row or start with a dot."],
    ["john doe.example.net.", "is not a valid name."],
    ["a\\300b.example.net.", "is not a valid name."],
    ["a.b\\.c.example.net.", '"b\\.c.example.net" is not a valid name.'],
  ])("refuses %j", (text, reason) => {
    expect(contactError(text)).toContain(reason);
  });

  it("leaves what is not a contact as it was typed", () => {
    expect(contactName("john (doe).example.net")).toBe("john (doe).example.net");
    expect(contactName(".", zone)).toBe(".");
    expect(contactName("")).toBe("");
  });
});
