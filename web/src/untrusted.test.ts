import { describe, expect, it } from "vitest";
import { addressPart, hasHidden, isSimple, joined, keyOf, pieces, plain } from "./untrusted";

const marks = (text: string) => pieces(text).flatMap(({ mark }) => mark ?? []);

/** Texts that look alike, or that rearrange what is around them, with what gives them away. */
const disguises: [string, string, string[]][] = [
  ["direction turned around", "safe\u202egnp.exe", ["U+202E"]],
  ["end of an isolation", "safe\u2069\u2066x", ["U+2069 U+2066"]],
  ["direction mark", "admin\u200f", ["U+200F"]],
  ["space without width", "ad\u200bmin", ["U+200B"]],
  ["joiner between letters that do not join", "ad\u200dmin", ["U+200D"]],
  ["word joiner", "ad\u2060min", ["U+2060"]],
  ["soft hyphen", "ad\u00admin", ["U+00AD"]],
  ["byte order mark", "\ufeffadmin", ["U+FEFF"]],
  ["letter that is drawn empty", "admin\u3164", ["U+3164"]],
  ["empty Braille pattern", "admin\u2800", ["U+2800"]],
  ["variation selector after a letter", "admin\ufe0f", ["U+FE0F"]],
  ["letters of the plane of tags", "admin\u{e0061}", ["U+E0061"]],
  ["private use", "admin\ue000", ["U+E000"]],
  ["half of a pair", "admin\ud800", ["U+D800"]],
  ["space that is not the usual one", "web\u00a0server", ["U+00A0"]],
  ["space at the end", "admin ", ["U+0020"]],
  ["two spaces", "web  server", ["U+0020"]],
  ["control character", "admin\u0000\u0007", ["U+0000 U+0007"]],
  ["new line", "admin\nroot", ["U+000A"]],
  ["line separator", "admin\u2028root", ["U+2028"]],
  ["joiner between emoji that do not join", "😀\u200d😀", ["U+200D"]],
  ["variation selector that changes nothing", "😀\ufe0f", ["U+FE0F"]],
  ["musical sign without a drawing", "admin\u{1d159}", ["U+1D159"]],
  ["filler of the Khitan script", "admin\u{16fe4}", ["U+16FE4"]],
  ["place of an object", "admin\ufffc", ["U+FFFC"]],
  ["combining sign at the start", "\u0301admin", ["U+0301"]],
  ["combining signs at the start", "\u0301\u0302\u093eadmin", ["U+0301 U+0302 U+093E"]],
  ["combining sign alone", "\u20e3", ["U+20E3"]],
  ["joiner between scripts of India", "क्\u200dক", ["U+200D"]],
  ["joiner between a script of India and Latin", "क्\u200da", ["U+200D"]],
  ["joiner after a sign of India, at the end", "क्\u200d", ["U+200D"]],
  ["joiner that changes nothing, after a sign of India", "क्\u200c1", ["U+200C"]],
  ["joiner after an Arabic letter that never joins the next", "دا\u200cر", ["U+200C"]],
];

describe("text that comes from other people", () => {
  it.each(disguises)("shows a disguise: %s", (_, text, expected) => {
    expect(marks(text)).toEqual(expected);
    expect(
      pieces(text)
        .map((piece) => piece.text)
        .join(""),
    ).toBe(text);
    expect(isSimple(text)).toBe(false);
    for (const mark of expected) expect(plain(text)).toContain(`[${mark}]`);
    // What is written out leaves nothing that cannot be seen, but the isolation of the whole.
    expect(marks(plain(text).replace(/^\u2068(.*)\u2069$/u, "$1"))).toEqual([]);
  });

  it.each([
    ["ASCII", "www.example.net"],
    ["accents", "São João, Łódź"],
    ["accents apart from the letter", "Sa\u0303o"],
    ["Hebrew with vowels", "שָׁלוֹם"],
    ["Arabic", "مفتاح الخادم"],
    ["Persian with a joiner that its spelling needs", "می\u200cخواهم"],
    ["Hindi with a joiner", "क्\u200dष"],
    ["Japanese", "サーバー 一号"],
    ["emoji", "🚀 deploy"],
    ["emoji of several characters", "👩🏽\u200d💻 👨\u200d👩\u200d👧 ❤\ufe0f 🏳\ufe0f\u200d🌈"],
    ["flags and a keycap", "🇧🇷 🏴\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f} 1\ufe0f⃣"],
  ])("leaves as it is a text with nothing hidden: %s", (_, text) => {
    expect(marks(text)).toEqual([]);
    expect(plain(text).replace(/[\u2068\u2069]/g, "")).toBe(text);
  });

  it.each([
    ["Devanagari", "क", "\u094d"],
    ["Bengali", "ক", "\u09cd"],
    ["Gurmukhi", "ਕ", "\u0a4d"],
    ["Gujarati", "ક", "\u0acd"],
    ["Oriya", "କ", "\u0b4d"],
    ["Tamil", "க", "\u0bcd"],
    ["Telugu", "క", "\u0c4d"],
    ["Kannada", "ಕ", "\u0ccd"],
    ["Malayalam", "ക", "\u0d4d"],
    ["Sinhala", "ක", "\u0dca"],
  ])("leaves the joiners that the spelling of a script needs: %s", (_, letter, sign) => {
    for (const joiner of ["\u200c", "\u200d"]) {
      expect(marks(`${letter}${sign}${joiner}${letter}`)).toEqual([]);
      // Without the sign before it, or before a letter of another script, it changes nothing.
      expect(marks(`${letter}${joiner}${letter}`)).toHaveLength(1);
      expect(marks(`${letter}${sign}${joiner}x`)).toHaveLength(1);
    }
  });

  const around = "0600 0601 0602 0603 0604 0605 06dd 070f 0890 0891 08e2 110bd 110cd".split(" ");
  it.each(around)("leaves a sign that goes around digits, which is drawn: U+%s", (code) => {
    expect(marks(`${String.fromCodePoint(parseInt(code, 16))}1`)).toEqual([]);
  });

  it("does not take long with a very long run of signs", () => {
    const text = "\u0301".repeat(200_000);
    expect(marks(text)).toEqual(["U+0301 U+0301 U+0301 and 199997 more"]);
  });

  it.each([
    ["ad[U+200B]min", "ad[U+005B]U+200B]min"],
    ["[U+200B U+200C and 2 more]", "[U+005B]U+200B U+200C and 2 more]"],
    ["[u+200b]", "[U+005B]u+200b]"],
    ["[[U+200B]]", "[[U+005B]U+200B]]"],
    ["[U+200B]\u200b", "\u2068[U+005B]U+200B][U+200B]\u2069"],
    ["a[0] [U] U+200B", "a[0] [U] U+200B"],
  ])("tells a name that writes a mark from one that gets it: %j", (text, want) => {
    expect(plain(text).replace(/^\u2068|\u2069$/gu, "")).toBe(want.replace(/[\u2068\u2069]/gu, ""));
  });

  it("writes keys and addresses with plain characters, different for different texts", () => {
    const texts = [
      "a b",
      "a\\0020b",
      "a\u200bb",
      // The code of a space and these letters are the code of the character above.
      "a 0bb",
      "ab",
      "a\ud800b",
      "a\ud801b",
      "ã",
      "a\u0303",
      "\\",
      "",
    ];
    const keys = texts.map((text) => keyOf(text));
    expect(new Set(keys).size).toBe(texts.length);
    for (const key of keys) expect(key).toMatch(/^[!-~]*$/);
    expect(keyOf("www", "A")).toBe("www A");
    expect(keyOf("a b", "c")).not.toBe(keyOf("a", "b c"));
    expect(addressPart("0/25.ã\u202e")).toBe("0%2F25.%C3%A3%E2%80%AE");
    expect(addressPart("a\ud800")).toBe("a%EF%BF%BD");
  });

  it("puts texts together as they are", () => {
    expect(joined`${"a\u200b"}. IN DS ${7} ${"x"}`).toBe("a\u200b. IN DS 7 x");
  });

  it("isolates in a string only what needs it", () => {
    expect(plain("www.example.net")).toBe("www.example.net");
    expect(plain("שלום")).toBe("\u2068שלום\u2069");
    expect(plain("ad\u200bmin")).toBe("ad[U+200B]min");
  });

  it("joins the marks of a long run", () => {
    expect(marks(`a${"\u200b".repeat(500)}`)).toEqual(["U+200B U+200B U+200B and 497 more"]);
  });

  it("warns about what is being typed, but not about spaces and lines", () => {
    expect(hasHidden("ad\u200bmin")).toBe(true);
    expect(hasHidden("two lines \n and  spaces ")).toBe(false);
    expect(hasHidden("São João")).toBe(false);
  });
});
