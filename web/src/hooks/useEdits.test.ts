import { act, cleanup, renderHook } from "@testing-library/react";
import { expect, it } from "vitest";
import { randomOf } from "../test/random";
import { useEdits } from "./useEdits";

interface Form {
  email: string;
  note: string;
}
const fields = ["email", "note"] as const;

function render(email = "a", note = "n") {
  const { result, rerender } = renderHook((server: Form) => useEdits({ ...server }, server), {
    initialProps: { email, note },
  });
  return {
    now: () => result.current,
    read: (server: Form) => {
      rerender({ ...server });
    },
  };
}

it("follows the server in what nobody touched, and keeps what was typed", () => {
  const { now, read } = render();
  act(() => {
    now().set("email", "mine");
  });
  expect(now().changes).toEqual({ email: "mine" });
  expect(now().isDisputed("email")).toBe(false);
  read({ email: "theirs", note: "m" });
  expect(now().values).toEqual({ email: "mine", note: "m" });
  expect(now().changes).toEqual({ email: "mine" });
  expect([now().isDisputed("email"), now().isDisputed("note")]).toEqual([true, false]);
  // Typed as it is there: nothing is left to change, and the field follows the server again.
  act(() => {
    now().set("email", "theirs");
  });
  expect([now().changes, now().isDisputed("email")]).toEqual([{}, false]);
  read({ email: "other", note: "m" });
  expect(now().values.email).toBe("other");
});

it("does not count the spaces around a text, and lets them be typed", () => {
  const { now } = render();
  act(() => {
    now().set("email", " a ");
  });
  expect([now().values.email, now().changes]).toEqual([" a ", {}]);
  act(() => {
    now().set("email", " b ");
  });
  expect(now().changes).toEqual({ email: "b" });
});

it("does not end a save because something was read meanwhile", () => {
  const { now, read } = render("a");
  act(() => {
    now().set("email", "b");
  });
  act(() => {
    now().start();
  });
  // The reading may be from before the save or from after it: going back is a change all the same.
  read({ email: "a", note: "n" });
  act(() => {
    now().set("email", "a");
  });
  expect(now().changes).toEqual({ email: "a" });
  act(() => {
    now().settle({ email: "b" }, { email: "b", note: "n" });
  });
  read({ email: "b", note: "n" });
  expect(now().changes).toEqual({ email: "a" });
  expect(now().values.email).toBe("a");
});

it("does not take what was saved for what somebody else did", () => {
  const { now, read } = render("a");
  act(() => {
    now().set("email", "b");
  });
  act(() => {
    now().start();
  });
  act(() => {
    now().set("email", "c");
  });
  act(() => {
    now().settle({ email: "b" }, { email: "b", note: "n" });
  });
  read({ email: "b", note: "n" });
  expect(now().changes).toEqual({ email: "c" });
  expect(now().isDisputed("email")).toBe(false);
  read({ email: "theirs", note: "n" });
  expect(now().isDisputed("email")).toBe(true);
});

it("keeps what goes back to an older value when the save is refused", () => {
  const { now, read } = render("a");
  act(() => {
    now().set("email", "b");
  });
  // The page that saves has the form as it was when the button was pressed.
  const pressed = now();
  act(() => {
    pressed.start();
  });
  act(() => {
    now().set("email", "a");
  });
  read({ email: "theirs", note: "n" });
  act(() => {
    pressed.fail(false);
  });
  expect(now().changes).toEqual({ email: "a" });
});

/**
 * One person in the form, the answers of the server at any moment, also the ones to older
 * readings, and somebody else. A save may be refused because the session ended.
 */
function person(seed: number) {
  const random = randomOf(seed);
  const steps: string[] = [];
  let count = 1;
  let server = { email: "start", note: "start" };
  let version = "1";
  const { now, read } = render(server.email, server.note);
  let known = { server, version };
  const typed = new Set<string>();
  /** What was typed last in each field, while nobody else wrote over it. */
  const wanted = new Map<keyof Form, string>();
  let pending: { sent: Partial<Form>; end: () => void } | undefined;
  /** The answer of the last save never came, and nothing was read since then. */
  let lost = false;

  const write = (change: Partial<Form>) => {
    server = { ...server, ...change };
    version = String(++count);
  };
  const reread = (what = { server, version }) => {
    steps.push("read");
    known = what;
    read(what.server);
    if (pending !== undefined) return;
    lost = false;
    for (const [f, value] of wanted) if (value === what.server[f]) wanted.delete(f);
  };
  /** A reading on its way, with what the server had when it looked. The next save gives it up. */
  let reading: typeof known | undefined;
  const type = (field: keyof Form, value: string) => {
    steps.push(`${field}=${value}`);
    typed.add(`${field}=${value}`);
    // Back to what is there, when it is known, is not to want anything.
    const back = value === known.server[field] && pending === undefined && !lost;
    if (back) wanted.delete(field);
    else wanted.set(field, value);
    act(() => {
      now().set(field, value);
    });
  };
  const other = () => {
    const field = random.pick(fields);
    steps.push(`other ${field}`);
    // What was saved, and then written over by somebody else, stays like that.
    if (wanted.get(field) === server[field]) wanted.delete(field);
    write({ [field]: `other-${String(++count)}` });
  };
  const save = (kind: "answered" | "lost" | "refused") => {
    const sent = now().changes;
    if (Object.keys(sent).length === 0) return;
    steps.push(`save ${JSON.stringify(sent)} ${kind}`);
    // Nothing that the person did not touch is ever sent.
    for (const field of fields) {
      if (field in sent) expect([...typed]).toContain(`${field}=${sent[field] ?? ""}`);
    }
    const pressed = now();
    act(() => {
      pressed.start();
    });
    const conflict = known.version !== version;
    if (!conflict && kind !== "refused" && !(kind === "lost" && random.oneIn(2))) write(sent);
    const answer = { server, version };
    pending = {
      sent,
      end: () => {
        if (kind === "lost" || (kind === "refused" && !conflict)) {
          act(() => {
            pressed.fail(kind === "lost");
          });
          lost = kind === "lost";
          if (lost) {
            reading = undefined;
            return;
          }
          for (const [field, value] of wanted) {
            if (value === known.server[field]) wanted.delete(field);
          }
          return;
        }
        known = answer;
        reading = undefined;
        act(() => {
          now().settle(conflict ? {} : sent, answer.server);
        });
        read(answer.server);
        for (const [field, value] of wanted) {
          if (value === answer.server[field]) wanted.delete(field);
        }
        lost = false;
      },
    };
  };
  const end = () => {
    steps.push("answer");
    pending?.end();
    pending = undefined;
  };
  return {
    steps,
    step: () => {
      const field = random.pick(fields);
      switch (random.next(8)) {
        case 0:
        case 1:
          type(field, `me-${String(++count)}`);
          break;
        case 2:
          type(field, known.server[field]);
          break;
        case 3:
          other();
          break;
        case 4:
          if (reading === undefined) reading = { server, version };
          else {
            reread(reading);
            reading = undefined;
          }
          break;
        default:
          if (pending === undefined) save(random.pick(["answered", "answered", "lost", "refused"]));
          else end();
      }
    },
    finish: () => {
      if (pending !== undefined) end();
      reading = undefined;
      for (let i = 0; Object.keys(now().changes).length > 0; i++) {
        if (i > 5) throw new Error("it never ends");
        save("answered");
        end();
      }
      for (const [field, value] of wanted)
        expect({ field, value: server[field] }).toEqual({ field, value });
      reread();
      expect(now().values).toEqual(server);
    },
  };
}

it("ends with what the person typed last, and never undoes what somebody else did", () => {
  for (let seed = 1; seed <= 1500; seed++) {
    const someone = person(seed);
    try {
      for (let i = 0; i < 25; i++) someone.step();
      someone.finish();
    } catch (error) {
      throw new Error(`seed ${String(seed)}: ${someone.steps.join("; ")}`, { cause: error });
    }
    cleanup();
  }
});
