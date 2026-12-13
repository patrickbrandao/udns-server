/**
 * Text that comes from other people: names, records, messages of the API. Somebody who picks
 * the name of a token or of a record must not be able to make it look like another one, or to
 * rearrange the sentence where it appears. Two kinds of character do that: the ones that change
 * the direction of the text, and the ones that cannot be seen.
 *
 * For the compiler such a text is not a string. It cannot go into the page, an attribute or a
 * sentence by mistake: that is an error of types, or of lint in a template. There are three ways
 * out, and only the last one gives the text as it is:
 *
 *  - `<Data value={name} />` in the page (ui/Data.tsx);
 *  - `plain(name)` where only a string fits: `aria-label`, the title of the window, an option;
 *  - `raw(name)` to compare it, send it back, copy it or put it in an address.
 */
declare const untrustedText: unique symbol;
export interface Untrusted {
  readonly [untrustedText]: true;
}

export type AnyText = string | Untrusted;

/** The type of an answer of the API with plain strings, for who makes it up: the simulated one. */
export type Trusted<T> = T extends Untrusted
  ? string
  : T extends readonly unknown[] | object
    ? { [K in keyof T]: Trusted<T[K]> }
    : T;

/** Marks a text that did not come typed from the API, as a name read from the address. */
export function untrusted(text: string): Untrusted {
  return text as unknown as Untrusted;
}

/** The exact text. Never for showing it. */
export function raw(text: AnyText): string {
  return text as string;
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
 * after another one, which browsers do not draw. The exceptions are signs that go around the
 * Arabic and Syriac digits: they are of the same category but are drawn.
 */
const joiners = [
  // After the sign that removes the vowel in the scripts of India.
  String.raw`(?<=[\u094d\u09cd\u0a4d\u0acd\u0b4d\u0bcd\u0c4d\u0ccd\u0d4d\u0dca])[\u200c\u200d](?=\p{L})`,
  // Between two Arabic letters that would be joined: not after one that never joins the next.
  String.raw`(?<=[[\p{L}&&[\u0620-\u06ff]]--[\u0621-\u0625\u0627\u0629\u062f-\u0632\u0648\u0671-\u0677\u0688-\u0699\u06c0\u06c3-\u06cb\u06cd\u06cf\u06d2-\u06d5\u06ee\u06ef]]\p{Mn}*)\u200c(?=[[\p{L}&&[\u0620-\u06ff]]--[\u0621\u0674]])`,
];
const visible = String.raw`\p{RGI_Emoji}|${joiners.join("|")}`;
const hidden = String.raw`[[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800]--[ \u0600-\u0605\u06dd\u070f\u0890\u0891\u08e2\u{110bd}\u{110cd}]]|^ | $|(?<= ) `;
const pattern = new RegExp(`${visible}|(?<hidden>${hidden})`, "gv");

/** Text where nothing is hidden or turned around, as almost all of it is. */
const simple = /^(?:[!-~]|(?<=[!-~]) (?=[!-~]))*$/;

/** Whether the text needs neither marks nor isolation. */
export function isSimple(text: AnyText): boolean {
  return simple.test(raw(text));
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
  const text = raw(value);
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
    run.push(character);
    start = match.index + character.length;
  }
  endRun();
  if (start < text.length) found.push({ text: text.slice(start) });
  return found;
}

/**
 * The text for where only a string fits. What cannot be seen is written out, and the characters
 * that isolate it keep it from changing the order of the words around it.
 */
export function plain(value: AnyText): string {
  if (isSimple(value)) return raw(value);
  const text = pieces(value)
    .map((piece) => (piece.mark === undefined ? piece.text : `[${piece.mark}]`))
    .join("");
  return isSimple(text) ? text : `\u2068${text}\u2069`;
}

/** Whether a text being typed has something that cannot be seen, besides spaces and new lines. */
export function hasHidden(text: string): boolean {
  if (isSimple(text)) return false;
  return pieces(text.replace(/[ \n\t]+/g, " ").trim()).some((piece) => piece.mark !== undefined);
}
