import { Fragment, type ReactNode } from "react";
import { isSimple, pieces, raw, type AnyText, type Untrusted } from "../untrusted";

interface DataProps {
  value: AnyText;
  /** A whole sentence of the API, in English: a name at its start does not turn it around. */
  sentence?: boolean;
}

/**
 * The only way to show a text that comes from other people (see untrusted.ts). It is isolated
 * from the sentence around it, and what cannot be seen gets a mark. The mark is drawn by the
 * style sheet: who selects and copies the text gets it exactly as it is.
 */
export function Data({ value, sentence = false }: DataProps) {
  if (isSimple(value)) return raw(value);
  return (
    <bdi dir={sentence ? "ltr" : undefined}>
      {pieces(value).map(({ text, mark }, i) =>
        mark === undefined ? (
          <Fragment key={i}>{text}</Fragment>
        ) : (
          <span key={i} className="mark" data-mark={mark}>
            {text}
          </span>
        ),
      )}
    </bdi>
  );
}

/** Several of them in one line, separated by commas. */
export function DataList({ values }: { values: readonly AnyText[] }) {
  return (
    <span>
      {values.map((value, i) => (
        <Fragment key={i}>
          {i > 0 && ", "}
          <Data value={value} />
        </Fragment>
      ))}
    </span>
  );
}

/** What the shared components take as a text: already drawn, or a string that may have data. */
export type Phrase = ReactNode | Untrusted;

/** Draws a phrase. Every string goes through `Data`, so that one made with `raw` is also safe. */
export function phrase(content: Phrase): ReactNode {
  return typeof content === "string" ? <Data sentence value={content} /> : (content as ReactNode);
}
