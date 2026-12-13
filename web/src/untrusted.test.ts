import { describe, expect, it } from "vitest";
import { hasHidden, isSimple, pieces, plain } from "./untrusted";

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
