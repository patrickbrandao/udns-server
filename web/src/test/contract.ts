import { readFileSync } from "node:fs";
import type { Transport } from "../api/transport";

/**
 * Checks a request and its answer against the contract, as internal/api/contract does with the
 * ones of the real server: what the simulated API answers in the tests is what a server may
 * answer. It knows only the part of JSON Schema that the contract uses, which is checked there.
 */

interface Schema {
  $ref?: string;
  type?: string | string[];
  enum?: unknown[];
  const?: string;
  oneOf?: Schema[];
  allOf?: Schema[];
  properties?: Record<string, Schema>;
  required?: string[];
  additionalProperties?: boolean;
  items?: Schema;
  pattern?: string;
  format?: string;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  minProperties?: number;
  minimum?: number;
  maximum?: number;
}

interface Ref {
  $ref?: string;
}
interface Content {
  content?: Record<string, { schema: Schema }>;
}
interface Parameter extends Ref {
  name: string;
  in: string;
  required?: boolean;
  schema: Schema;
}
interface Answer extends Ref, Content {
  headers?: Record<string, Ref & { required?: boolean; schema: Schema }>;
  "x-codes"?: string[];
}
interface Operation {
  parameters?: Parameter[];
  requestBody?: Content;
  responses: Record<string, Answer>;
}

export interface Contract {
  paths: Record<string, Record<string, Operation> & { parameters?: Parameter[] }>;
  components: Record<string, Record<string, unknown>>;
  "x-problem-codes": { code: string; status: number; fields?: string[] }[];
}

/** The fields that only the errors with some codes have. */
const extraFields = ["errors", "current", "conflicts", "available_at"];
const instant = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

const titles: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  409: "Conflict",
  412: "Precondition Failed",
  422: "Unprocessable Entity",
  428: "Precondition Required",
  429: "Too Many Requests",
  503: "Service Unavailable",
};

function kindOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isSafeInteger(value) ? "integer" : "number";
  return typeof value;
}

export interface Exchange {
  method: string;
  /** With its query. */
  path: string;
  headers: Headers;
  requestBody: string | undefined;
  status: number;
  answerHeaders: Headers;
  body: string;
}

export class ContractCheck {
  constructor(private readonly contract: Contract) {}

  private follow<T extends object>(value: T): T {
    if (!("$ref" in value) || typeof value.$ref !== "string") return value;
    const found = value.$ref
      .slice(2)
      .split("/")
      .reduce<unknown>(
        (at, part) => (at as Record<string, unknown> | undefined)?.[part],
        this.contract,
      );
    if (found === undefined) throw new Error(`the contract has no ${value.$ref}`);
    return this.follow(found as T);
  }

  /** What is wrong in a value, or nothing. A field that the contract does not have is wrong too. */
  schema(given: Schema, value: unknown, at: string): string[] {
    const schema = this.follow(given);
    if (schema.oneOf !== undefined) {
      const found = schema.oneOf.map((choice) => this.schema(choice, value, at));
      const right = found.filter((problems) => problems.length === 0).length;
      if (right === 1) return [];
      return [
        `${at}: follows ${String(right)} of the choices`,
        ...(right === 0 ? found.flat() : []),
      ];
    }
    if (schema.allOf !== undefined) return this.object(this.merge(schema), value, at);
    if (schema.const !== undefined) {
      return value === schema.const ? [] : [`${at}: is not ${schema.const}`];
    }
    const kinds = [schema.type ?? []].flat();
    const kind = kindOf(value);
    if (!kinds.includes(kind)) return [`${at}: is ${kind}, and not ${kinds.join(" or ")}`];
    if (schema.enum !== undefined && !schema.enum.includes(value)) {
      return [`${at}: is not one of the values of the list`];
    }
    if (typeof value === "string") return this.text(schema, value, at);
    if (typeof value === "number") return limits(at, value, schema.minimum, schema.maximum);
    if (Array.isArray(value)) {
      const { items, minItems, maxItems } = schema;
      return [
        ...limits(at, value.length, minItems, maxItems),
        ...value.flatMap((item, i) => this.schema(items ?? {}, item, `${at}[${String(i)}]`)),
      ];
    }
    return kind === "object" ? this.object(schema, value, at) : [];
  }

  private text(schema: Schema, value: string, at: string): string[] {
    const problems = limits(
      at,
      value.replace(/\p{Co}|[^]/gu, ".").length,
      schema.minLength,
      schema.maxLength,
    );
    if (schema.pattern !== undefined && !new RegExp(schema.pattern, "u").test(value)) {
      problems.push(`${at}: does not match ${schema.pattern}`);
    }
    if (schema.format === "date-time" && !(instant.test(value) && Date.parse(value) > 0)) {
      problems.push(`${at}: is not an instant in UTC`);
    }
    return problems;
  }

  private merge(schema: Schema): Schema {
    const parts = (schema.allOf ?? [schema]).map((part) => {
      const found = this.follow(part);
      return found.allOf === undefined ? found : this.merge(found);
    });
    return {
      type: "object",
      properties: Object.assign(
        {},
        ...parts.map((p) => p.properties ?? {}),
      ) as Schema["properties"] & object,
      required: parts.flatMap((p) => p.required ?? []),
    };
  }

  private object(schema: Schema, value: unknown, at: string): string[] {
    if (kindOf(value) !== "object") return [`${at}: is not an object`];
    const fields = value as Record<string, unknown>;
    const properties = schema.properties ?? {};
    const names = Object.keys(fields);
    return [
      ...(schema.required ?? [])
        .filter((name) => !names.includes(name))
        .map((name) => `${at}: the field ${name} is missing`),
      ...limits(at, names.length, schema.minProperties, undefined),
      ...names.flatMap((name) => {
        const property = properties[name];
        return property === undefined
          ? [`${at}: the field ${name} is not in the contract`]
          : this.schema(property, fields[name], `${at}.${name}`);
      }),
    ];
  }

  private find(method: string, path: string): [Operation, Parameter[]] | undefined {
    const parts = path.split("/");
    for (const [pattern, item] of Object.entries(this.contract.paths)) {
      const names = pattern.split("/");
      const operation = item[method.toLowerCase()];
      if (operation === undefined || names.length !== parts.length) continue;
      if (
        names.every((name, i) => name === parts[i] || (name.startsWith("{") && parts[i] !== ""))
      ) {
        const own = [...(item.parameters ?? []), ...(operation.parameters ?? [])];
        return [operation, own.map((parameter) => this.follow(parameter))];
      }
    }
    return undefined;
  }

  /** Everything in an exchange that does not follow the contract. */
  check(x: Exchange): string[] {
    const url = new URL(x.path, "http://contract.invalid");
    const found = this.find(x.method, url.pathname.replace(/^\/api\/v1/, ""));
    const where = `${x.method} ${url.pathname}: answer ${String(x.status)}`;
    // Nothing of the interface asks for a path that is not there, but a test may.
    if (found === undefined) return x.status === 404 ? [] : [`${where}: not in the contract`];
    const [operation, parameters] = found;
    const listed = operation.responses[String(x.status)];
    if (listed === undefined) return [`${where}: the operation does not have it`];
    const answer = this.follow(listed);
    const problems = [
      ...this.answer(answer, x),
      ...(x.status < 400 ? this.request(operation, parameters, url.searchParams, x) : []),
    ];
    return problems.map((problem) => `${where}: ${problem}`);
  }

  private answer(answer: Answer, x: Exchange): string[] {
    const problems: string[] = [];
    let body: unknown;
    const contents = answer.content ?? {};
    const entries = Object.entries(contents);
    if (entries.length === 0) {
      if (x.body !== "") problems.push("it has a body");
    } else {
      const got = x.answerHeaders.get("Content-Type");
      const media = got?.split(";")[0]?.trim();
      const matched = media !== undefined ? contents[media] : undefined;
      const [type, content] =
        matched !== undefined && media !== undefined ? [media, matched] : (entries[0] ?? []);
      if (media !== type) problems.push(`Content-Type is ${got ?? "missing"}`);
      if (content !== undefined) {
        const isJson = type === "application/json" || (type?.endsWith("+json") ?? false);
        body = isJson ? JSON.parse(x.body) : x.body;
        problems.push(...this.schema(content.schema, body, "body"));
      }
    }
    const fields = (body ?? {}) as Record<string, unknown>;
    for (const [name, given] of Object.entries(answer.headers ?? {})) {
      const value = x.answerHeaders.get(name);
      const { schema } = this.follow(given);
      if (value === null) problems.push(`the header ${name} is missing`);
      else problems.push(...this.written(schema, value, name));
      const version = fields.version ?? fields.content_version;
      if (name === "ETag" && version !== undefined && value !== `"${version as string}"`) {
        problems.push("ETag is not the version of the body");
      }
    }
    if (x.status >= 400) problems.push(...this.problem(answer, x.status, fields));
    return problems;
  }

  private problem(answer: Answer, status: number, body: Record<string, unknown>): string[] {
    const code = this.contract["x-problem-codes"].find((c) => c.code === body.code);
    const problems: string[] = [];
    if (code === undefined || !answer["x-codes"]?.includes(code.code)) {
      problems.push(`the code ${String(body.code)} is not of this answer`);
    }
    if (body.status !== status || code?.status !== status) problems.push("another status");
    if (body.title !== titles[status]) problems.push("the title is not the name of the status");
    // A batch has its conflicts in place of the current value.
    const wanted = (code?.fields ?? []).filter(
      (field) => !["current", "conflicts"].includes(field) || this.has(answer, field),
    );
    for (const field of extraFields) {
      if (field in body !== wanted.includes(field)) problems.push(`the field ${field}`);
    }
    return problems;
  }

  private has(answer: Answer, field: string): boolean {
    const [content] = Object.values(answer.content ?? {});
    if (content === undefined) return false;
    return field in (this.merge(this.follow(content.schema)).properties ?? {});
  }

  /** A value that came as text, in a header or in the query. */
  private written(schema: Schema, text: string, at: string): string[] {
    const kinds = [this.follow(schema).type ?? []].flat();
    const typed = kinds.includes("integer") || kinds.includes("boolean");
    return this.schema(schema, typed ? (JSON.parse(text) as unknown) : text, at);
  }

  /** What was accepted has to be right too: a real server would refuse it. */
  private request(
    operation: Operation,
    parameters: Parameter[],
    query: URLSearchParams,
    x: Exchange,
  ): string[] {
    const problems: string[] = [];
    for (const [name, value] of query) {
      const parameter = parameters.find((p) => p.in === "query" && p.name === name);
      if (parameter === undefined) problems.push(`the parameter ${name} is not in the contract`);
      else problems.push(...this.written(parameter.schema, value, name));
    }
    for (const { name, schema, required } of parameters.filter((p) => p.in === "header")) {
      const value = x.headers.get(name);
      if (value !== null) problems.push(...this.schema(schema, value, name));
      else if (required) problems.push(`the header ${name} was not sent`);
    }
    const content = operation.requestBody?.content?.["application/json"];
    if (content === undefined) {
      if (x.requestBody !== undefined) problems.push("the request has a body");
    } else {
      const body: unknown = JSON.parse(x.requestBody ?? "null");
      problems.push(...this.schema(content.schema, body, "request"));
    }
    return problems;
  }
}

function limits(at: string, size: number, low = -Infinity, high = Infinity): string[] {
  return size < low || size > high ? [`${at}: ${String(size)} is out of its limits`] : [];
}

export const contract = JSON.parse(
  readFileSync("../internal/api/openapi.json", "utf8"),
) as Contract;

/** What was found since the last call of `takeViolations`. */
let violations: string[] = [];
export function takeViolations(): string[] {
  const found = violations;
  violations = [];
  return found;
}

/** The same transport, with everything that goes through it checked. */
export function checked(transport: Transport): Transport {
  const check = new ContractCheck(contract);
  return async (path, init) => {
    const answer = await transport(path, init);
    const body = await answer.clone().text();
    violations.push(
      ...check.check({
        method: init.method ?? "GET",
        path,
        headers: new Headers(init.headers),
        requestBody: typeof init.body === "string" ? init.body : undefined,
        status: answer.status,
        answerHeaders: answer.headers,
        body,
      }),
    );
    return answer;
  };
}
