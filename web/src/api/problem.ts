import { untrusted } from "../untrusted";
import type { Conflict, Problem, ProblemItem, RRset } from "./types";

/*
 * Reads the body of an error. The pages trust the types of a Problem, also when it comes from
 * another version of the server or from something on the way: what does not have the right form
 * is left out.
 */

type Fields = Record<string, unknown>;

const isObject = (value: unknown): value is Fields =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === "string";
const isTexts = (value: unknown): value is string[] => Array.isArray(value) && value.every(isText);

function isRRset(value: unknown): value is RRset {
  return (
    isObject(value) &&
    [value.name, value.type, value.version, value.updated_at, value.updated_by].every(isText) &&
    [value.records, value.superseded_by, value.supersedes].every(isTexts) &&
    typeof value.ttl === "number" &&
    typeof value.active === "boolean"
  );
}

function readItem(value: unknown): ProblemItem[] {
  if (!isObject(value) || !isText(value.detail)) return [];
  const { index, field, detail } = value;
  return [
    {
      index: typeof index === "number" ? index : null,
      field: isText(field) ? field : null,
      detail: untrusted(detail),
    },
  ];
}

function readConflict(value: unknown): Conflict[] {
  if (!isObject(value)) return [];
  const { index, name, type, current } = value;
  if (typeof index !== "number" || !isText(name) || !isText(type)) return [];
  if (current !== null && !isRRset(current)) return [];
  return [{ index, name: untrusted(name), type, current }];
}

/**
 * The problem in the body of an answer with this HTTP status, or undefined when the body is not
 * one. The status is always the one of the answer: the copy in the body may be wrong.
 */
export function readProblem(body: unknown, status: number): Problem | undefined {
  if (!isObject(body) || !(isText(body.detail) || isText(body.title))) return undefined;
  const { type, title, detail, code, errors, conflicts } = body;
  return {
    type: isText(type) ? type : "about:blank",
    title: untrusted(isText(title) ? title : `HTTP status ${String(status)}`),
    ...(isText(detail) ? { detail: untrusted(detail) } : {}),
    status,
    code: isText(code) ? code : "unknown",
    ...(Array.isArray(errors) ? { errors: errors.flatMap(readItem) } : {}),
    ...(Array.isArray(conflicts) ? { conflicts: conflicts.flatMap(readConflict) } : {}),
  };
}
