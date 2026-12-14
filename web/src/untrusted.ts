/**
 * Text that comes from other people: names, records, messages of the API. Somebody who picks
 * the name of a token or of a record must not be able to make it look like another one, or to
 * rearrange the sentence where it appears. Two kinds of character do that: the ones that change
 * the direction of the text, and the ones that cannot be seen.
 *
 * For the compiler such a text is not a string. It cannot go into the page, an attribute or a
 * sentence by mistake: that is an error of types, or of lint in a template. What to use instead:
 *
 *  - `<Data value={name} />` in the page (ui/Data.tsx);
 *  - `plain(name)` where only a string fits: `aria-label`, the title of the window, an option;
 *  - `raw(name)` to compare it and to send it back: its type is not a string either;
 *  - `keyOf(name)` for the key of an element or of a request, and `addressPart(name)` for an
 *    address: their strings have only plain ASCII;
 *  - `joined` to put it together with other texts, which gives another text of this kind.
 */
declare const untrustedText: unique symbol;
export interface Untrusted {
  readonly [untrustedText]: true;
}

export type AnyText = string | Untrusted;

declare const rawText: unique symbol;
/** A text exactly as somebody else wrote it, for what never shows it. */
export interface Raw {
  readonly [rawText]: true;
}

/** A text of a request: typed by the person, or one of an answer that goes back as it came. */
export type Sent = string | Raw;

/** The type of an answer of the API with plain strings, for who makes it up: the simulated one. */
export type Trusted<T> = T extends Untrusted | Raw
  ? string
  : T extends readonly unknown[] | object
    ? { [K in keyof T]: Trusted<T[K]> }
    : T;

/** Whether there is a text of somebody else anywhere in a value. */
type HasUntrusted<T> = T extends Untrusted | Raw
  ? true
  : T extends readonly (infer Item)[]
    ? HasUntrusted<Item>
    : T extends object
      ? { [K in keyof T]-?: HasUntrusted<T[K]> }[keyof T]
      : false;

/** What is made of these values as a string, and does not write out what cannot be seen. */
type Made<T> = true extends HasUntrusted<T> ? Raw : string;

/** The type of the values of an object, which the one of TypeScript gives up as `any`. */
type ValueOf<T> = T extends readonly (infer Item)[] ? Item : T[keyof T];

declare global {
  interface JSON {
    stringify<T>(
      value: T,
      replacer?: ((key: string, value: unknown) => unknown) | (string | number)[] | null,
      space?: string | number,
    ): Made<T>;
  }
  interface StringConstructor {
    raw<T extends unknown[]>(template: { raw: readonly string[] }, ...parts: T): Made<T>;
  }
  interface ObjectConstructor {
    values<T extends object>(object: T): ValueOf<T>[];
    entries<T extends object>(object: T): [string, ValueOf<T>][];
  }
}

/** Marks a text that did not come typed from the API, as a name read from the address. */
export function untrusted(text: string): Untrusted {
  return text as unknown as Untrusted;
}

/** The exact text, to compare with another one or to send back. */
export function raw(text: AnyText): Raw {
  return text as unknown as Raw;
}

/**
 * The exact text as a string, for what takes nothing else: the clipboard, a field, the rules of
 * DNS. ESLint says which files may import it, because nothing keeps this string off the page.
 */
export function exact(text: AnyText | Raw): string {
  return text as string;
}

/** A string that is different for different texts, in which nothing can be hidden. */
export function keyOf(...parts: (AnyText | Raw)[]): string {
  return parts
    .map((part) =>
      exact(part).replace(
        /[^!-[\]-~]/g,
        (c) => `\\${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
      ),
    )
    .join(" ");
}

/** The text as one part of an address. Half of a pair, which no address can have, is replaced. */
export function addressPart(text: AnyText | Raw): string {
  return encodeURIComponent(exact(text).replace(/\p{Cs}/gu, "\ufffd"));
}

/** Tag of a template with texts of other people. The whole is one of them too. */
export function joined(strings: TemplateStringsArray, ...parts: (AnyText | number)[]): Untrusted {
  return untrusted(exact(String.raw({ raw: strings }, ...parts)));
}

/** A part of a text. `mark` names the characters of a part that cannot be seen. */
export interface Piece {
  text: string;
  mark?: string;
}

/*
 * What is taken out first has a use and can be noticed: an emoji of more than one character, and
 * the joiners that change the drawing of the letters around them, in the scripts that need them
 * (RFC 5892, appendix A). The same characters anywhere else change nothing that can be seen.
 *
 * What is left and cannot be seen, or looks like a space, gets a mark. Also a space at an end or
 * after another one, which browsers do not draw, and a combining sign at the start, which would
 * go over what is before the text. The exceptions are signs that go around the Arabic and Syriac
 * digits: they are of the same category but are drawn.
 */

/** The signs that remove the vowel in the scripts of India, after which a joiner has a use. */
const viramas = {
  Devanagari: "094d",
  Bengali: "09cd",
  Gurmukhi: "0a4d",
  Gujarati: "0acd",
  Oriya: "0b4d",
  Tamil: "0bcd",
  Telugu: "0c4d",
  Kannada: "0ccd",
  Malayalam: "0d4d",
  Sinhala: "0dca",
};
const joiners = [
  // Only before a letter of the same script: there is nothing to join with another one.
  ...Object.entries(viramas).map(
    ([script, sign]) => String.raw`(?<=\u${sign})[\u200c\u200d](?=[\p{L}&&\p{Script=${script}}])`,
  ),
  // Between two Arabic letters that would be joined: not after one that never joins the next.
  String.raw`(?<=[[\p{L}&&[\u0620-\u06ff]]--[\u0621-\u0625\u0627\u0629\u062f-\u0632\u0648\u0671-\u0677\u0688-\u0699\u06c0\u06c3-\u06cb\u06cd\u06cf\u06d2-\u06d5\u06ee\u06ef]]\p{Mn}*)\u200c(?=[[\p{L}&&[\u0620-\u06ff]]--[\u0621\u0674]])`,
];
const visible = String.raw`\p{RGI_Emoji}|${joiners.join("|")}`;
/** Drawn as nothing, or as a space, although the category is of a letter, a mark or a symbol. */
const empty = String.raw`\p{Default_Ignorable_Code_Point}\u2800\ufffc\u{16fe4}\u{1d159}`;
const hidden = String.raw`[[\p{C}\p{Z}${empty}]--[ \u0600-\u0605\u06dd\u070f\u0890\u0891\u08e2\u{110bd}\u{110cd}]]|^\p{M}+|^ | $|(?<= ) `;
const pattern = new RegExp(`${visible}|(?<hidden>${hidden})`, "gv");

/** Text where nothing is hidden or turned around, as almost all of it is. */
const simple = /^(?:[!-~]|(?<=[!-~]) (?=[!-~]))*$/;

/** Whether the text needs neither marks nor isolation. */
export function isSimple(text: AnyText): boolean {
  return simple.test(exact(text));
}

const named = 3;

function nameMarks(characters: string[]): string {
  const names = characters
    .slice(0, named)
    .map((c) => `U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}`);
  const rest = characters.length - named;
  return names.join(" ") + (rest > 0 ? ` and ${String(rest)} more` : "");
}

/** Splits a text at what cannot be seen. The pieces together are the text, unchanged. */
export function pieces(value: AnyText): Piece[] {
  const text = exact(value);
  if (isSimple(text)) return [{ text }];
  const found: Piece[] = [];
  let start = 0;
  let run: string[] = [];
  const endRun = () => {
    if (run.length > 0) found.push({ text: run.join(""), mark: nameMarks(run) });
    run = [];
  };
  for (const match of text.matchAll(pattern)) {
    const character = match.groups?.hidden;
    if (character === undefined) continue;
    if (match.index > start) {
      endRun();
      found.push({ text: text.slice(start, match.index) });
    }
    // One at a time: only the signs at the start are found together, and they may be many.
    for (const c of character) run.push(c);
    start = match.index + character.length;
  }
  endRun();
  if (start < text.length) found.push({ text: text.slice(start) });
  return found;
}

/** What a text has to write to look like one of the marks of `plain`, also when it is read aloud. */
const falseMark = /\[(?=U\+)/gi;

/**
 * The text for where only a string fits. What cannot be seen is written out, and the characters
 * that isolate it keep it from changing the order of the words around it. A name that writes
 * "[U+200B]" with letters gets a mark in the place of its bracket: it is not the same name as the
 * one with that character.
 */
export function plain(value: AnyText): string {
  const text = pieces(value)
    .map((piece) =>
      piece.mark === undefined ? piece.text.replace(falseMark, "[U+005B]") : `[${piece.mark}]`,
    )
    .join("");
  return isSimple(text) ? text : `\u2068${text}\u2069`;
}

/** Whether a text being typed has something that cannot be seen, besides spaces and new lines. */
export function hasHidden(text: string): boolean {
  if (isSimple(text)) return false;
  return pieces(text.replace(/[ \n\t]+/g, " ").trim()).some((piece) => piece.mark !== undefined);
}
