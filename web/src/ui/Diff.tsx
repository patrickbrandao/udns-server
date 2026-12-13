import type { RRsetValue } from "../api/types";
import { describeTtl } from "../dns/records";
import { keyOf, type AnyText } from "../untrusted";
import { Data } from "./Data";

interface Line {
  sign: "+" | "−" | " ";
  text: AnyText;
}

function compare(before: RRsetValue | null, after: RRsetValue | null): Line[] {
  const lines: Line[] = [];
  const ttl = (value: RRsetValue) => `TTL ${String(value.ttl)}`;
  if (before !== null && after !== null && before.ttl === after.ttl) {
    lines.push({ sign: " ", text: ttl(after) });
  } else {
    if (before !== null) lines.push({ sign: "−", text: ttl(before) });
    if (after !== null) lines.push({ sign: "+", text: ttl(after) });
  }
  const old = before?.records ?? [];
  const now = after?.records ?? [];
  for (const record of old) lines.push({ sign: now.includes(record) ? " " : "−", text: record });
  for (const record of now) if (!old.includes(record)) lines.push({ sign: "+", text: record });
  return lines;
}

const spoken = { "+": "Added: ", "−": "Removed: ", " ": "" };
const tags = { "+": "ins", "−": "del", " ": "span" } as const;

/** What changes between two values of a record set, line by line. */
export function Diff({ before, after }: { before: RRsetValue | null; after: RRsetValue | null }) {
  return (
    <ul className="diff">
      {compare(before, after).map(({ sign, text }, i) => {
        const Tag = tags[sign];
        return (
          <li key={i} data-sign={sign}>
            <span className="sr-only">{spoken[sign]}</span>
            <Tag>
              <Data value={text} />
            </Tag>
          </li>
        );
      })}
    </ul>
  );
}

/** A value on its own, for comparisons side by side. Null means that the set does not exist. */
export function Value({ value }: { value: RRsetValue | null }) {
  if (value === null) return <p className="muted">No record set</p>;
  return (
    <div className="value">
      <p>
        TTL {value.ttl} <span className="muted">({describeTtl(value.ttl)})</span>
      </p>
      <ul className="code-list">
        {value.records.map((record) => (
          <li key={keyOf(record)}>
            <Data value={record} />
          </li>
        ))}
      </ul>
    </div>
  );
}
