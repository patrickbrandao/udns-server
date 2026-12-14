import { describe, expect, it } from "vitest";
import { api } from "../api/client";
import { setTransport } from "../api/transport";
import { simulatedTransport } from "../mock/server";
import { simulatedPassword } from "../mock/state";
import { checked, contract, ContractCheck, takeViolations, type Exchange } from "./contract";

const check = new ContractCheck(contract);

interface Example {
  schema: object;
  example?: unknown;
  examples?: Record<string, { value: unknown }>;
}

/** Every body that the contract has as an example, with its schema. */
function examples(): [string, object, unknown][] {
  const found: [string, object, unknown][] = [];
  const look = (value: unknown, at: string) => {
    if (typeof value !== "object" || value === null) return;
    if ("schema" in value && ("example" in value || "examples" in value)) {
      const { schema, example, examples: several } = value as Example;
      if (example !== undefined) found.push([at, schema, example]);
      for (const [name, one] of Object.entries(several ?? {})) {
        found.push([`${at}/${name}`, schema, one.value]);
      }
      return;
    }
    for (const [name, inside] of Object.entries(value)) look(inside, `${at}/${name}`);
  };
  // The contract is an answer too, of any form.
  for (const [path, item] of Object.entries(contract.paths)) {
    if (path !== "/openapi.json") look(item, path);
  }
  look(contract.components.responses, "responses");
  return found;
}

const user = {
  username: "alice",
  email: null,
  administrator: false,
  must_change_password: true,
  active: true,
  created_at: "2026-01-31T12:00:00Z",
  last_sign_in_at: null,
  version: "v1",
};
const problem = {
  type: "about:blank",
  title: "Conflict",
  status: 409,
  code: "user_exists",
  detail: "The account alice already exists.",
  errors: [{ index: null, field: "username", name: null, type: null, detail: "It exists." }],
};

/** The creation of an account, as it has to be. */
const creation: Exchange = {
  method: "POST",
  path: "/api/v1/users",
  headers: new Headers({ "X-UDNS-Request": "web" }),
  requestBody: JSON.stringify({
    username: "alice",
    email: null,
    administrator: false,
    password: "not a real password",
  }),
  status: 201,
  answerHeaders: new Headers({ "Content-Type": "application/json", ETag: '"v1"' }),
  body: JSON.stringify(user),
};
const refusal: Exchange = {
  ...creation,
  status: 409,
  answerHeaders: new Headers({ "Content-Type": "application/problem+json" }),
  body: JSON.stringify(problem),
};

describe("the check of the contract", () => {
  it("accepts every example of the contract", () => {
    const all = examples();
    expect(all.length).toBeGreaterThan(50);
    expect(all.flatMap(([at, schema, value]) => check.schema(schema, value, at))).toEqual([]);
  });

  it("accepts what is right", () => {
    expect(check.check(creation)).toEqual([]);
    expect(check.check(refusal)).toEqual([]);
  });

  it.each<[string, Exchange]>([
    ["a status that the operation does not have", { ...creation, status: 200 }],
    ["a path that is not there", { ...creation, path: "/api/v1/accounts" }],
    ["a missing header", { ...creation, answerHeaders: new Headers() }],
    [
      "the version of something else in ETag",
      {
        ...creation,
        answerHeaders: new Headers({ "Content-Type": "application/json", ETag: '"v2"' }),
      },
    ],
    ["a field more", { ...creation, body: JSON.stringify({ ...user, id: 1 }) }],
    ["a field less", { ...creation, body: JSON.stringify({ ...user, version: undefined }) }],
    ["another type", { ...creation, body: JSON.stringify({ ...user, active: "yes" }) }],
    [
      "a text too long",
      { ...creation, body: JSON.stringify({ ...user, version: "v".repeat(65) }) },
    ],
    ["a pattern", { ...creation, body: JSON.stringify({ ...user, username: "-" }) }],
    ["an instant", { ...creation, body: JSON.stringify({ ...user, created_at: "2026-01-31" }) }],
    ["a request without a body", { ...creation, requestBody: undefined }],
    ["a request with a field more", { ...creation, requestBody: '{"username":"a","x":1}' }],
    ["a parameter that does not exist", { ...creation, path: "/api/v1/users?dry_run=true" }],
    ["a code of another answer", withProblem({ code: "name_in_use" })],
    ["a title", withProblem({ title: "It exists" })],
    ["an error without its fields", withProblem({ errors: undefined })],
    ["an error with the field of another one", withProblem({ available_at: user.created_at })],
  ])("refuses %s", (_, exchange) => {
    expect(check.check(exchange)).not.toEqual([]);
  });

  it("sees what goes through the simulated API", async () => {
    await api.login("admin", simulatedPassword);
    expect(takeViolations()).toEqual([]);
    setTransport(
      checked(async (path, init) => {
        const answer = await simulatedTransport(path, init);
        const body = (await answer.json()) as object;
        return Response.json({ ...body, extra: true }, answer);
      }),
    );
    await api.me();
    setTransport(checked(simulatedTransport));
    expect(takeViolations()).toEqual([
      "GET /api/v1/me: answer 200: body: the field extra is not in the contract",
    ]);
  });
});

function withProblem(change: object): Exchange {
  return { ...refusal, body: JSON.stringify({ ...problem, ...change }) };
}
