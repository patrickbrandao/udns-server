import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import { randomOf } from "../test/random";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
import type { Layer } from "./dialogs";
import { placeToReturn, returnFocus, useFocusKeeper } from "./focus";

/** Holds every frame until `run`, as a machine too busy to draw. */
function holdFrames() {
  const held = new Map<number, FrameRequestCallback>();
  let last = 0;
  vi.spyOn(window, "requestAnimationFrame").mockImplementation((callback) => {
    last += 1;
    held.set(last, callback);
    return last;
  });
  vi.spyOn(window, "cancelAnimationFrame").mockImplementation((id) => {
    held.delete(id);
  });
  return {
    run: () => {
      act(() => {
        for (const [id, callback] of [...held]) {
          held.delete(id);
          callback(performance.now());
        }
      });
    },
  };
}

function Example({ leaves }: { leaves: boolean }) {
  const [open, setOpen] = useState(false);
  const [gone, setGone] = useState(false);
  useFocusKeeper();
  return (
    <main id="main">
      <h1 tabIndex={-1}>Page</h1>
      {!gone && (
        <Button
          onPress={() => {
            setOpen(true);
          }}
        >
          Open
        </Button>
      )}
      {open && (
        <Dialog
          title="Example"
          onClose={() => {
            setOpen(false);
            setGone(leaves);
          }}
        >
          <Button>Inside</Button>
        </Dialog>
      )}
    </main>
  );
}

/** A dialog that takes the place of another, as the one of a new token. */
function Chain() {
  const [step, setStep] = useState(0);
  return (
    <main id="main">
      <h1 tabIndex={-1}>Page</h1>
      <Button
        onPress={() => {
          setStep(1);
        }}
      >
        Open
      </Button>
      {step === 1 && (
        <Dialog key="first" title="First" onClose={() => undefined}>
          <Button
            onPress={() => {
              setStep(2);
            }}
          >
            Next
          </Button>
        </Dialog>
      )}
      {step === 2 && (
        <Dialog
          key="second"
          title="Second"
          onClose={() => {
            setStep(0);
          }}
        >
          <Button>Inside</Button>
        </Dialog>
      )}
    </main>
  );
}

describe("focus after a dialog", () => {
  it("goes back to what opened the first one when another took its place", async () => {
    const user = userEvent.setup();
    render(<Chain />);
    await user.click(screen.getByRole("button", { name: "Open" }));
    await user.click(await screen.findByRole("button", { name: "Next" }));
    const second = await screen.findByRole("dialog", { name: "Second" });
    await waitFor(() => {
      expect(second.contains(document.activeElement)).toBe(true);
    });
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(document.activeElement).not.toBe(document.body);
    });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Open" }));
  });

  it("goes to the first place that is still there, and never to the body", () => {
    render(<button type="button">Open</button>);
    const button = screen.getByRole("button", { name: "Open" });
    const gone = document.createElement("button");
    expect(placeToReturn([null, document.body, gone, button])).toBe(button);
    expect(placeToReturn([document.body, gone, undefined])).toBeNull();
  });

  it("goes to the heading when nothing had it before", async () => {
    const user = userEvent.setup();
    const page = (open: boolean, close: () => void) => (
      <main id="main">
        <h1 tabIndex={-1}>Page</h1>
        {open && (
          <Dialog title="Example" onClose={close}>
            <Button>Inside</Button>
          </Dialog>
        )}
      </main>
    );
    const { rerender } = render(page(false, () => undefined));
    expect(document.activeElement).toBe(document.body);
    rerender(
      page(true, () => {
        rerender(page(false, () => undefined));
      }),
    );
    await waitFor(() => {
      expect(screen.getByRole("dialog").contains(document.activeElement)).toBe(true);
    });
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Page" }));
    });
  });

  /** A page still inert, as react-aria leaves it when the frame comes before its effect. */
  function inertPage() {
    render(
      <main id="main" tabIndex={-1}>
        <h1 tabIndex={-1}>Page</h1>
        <button type="button">Open</button>
      </main>,
    );
    const main = screen.getByRole("main");
    main.setAttribute("inert", "");
    return { main, opener: screen.getByRole("button", { name: "Open" }) };
  }

  it("waits while the page is inert", async () => {
    const { main, opener } = inertPage();
    returnFocus(opener);
    expect(document.activeElement).toBe(document.body);
    main.removeAttribute("inert");
    await waitFor(() => {
      expect(document.activeElement).toBe(opener);
    });
  });

  it("is no longer given once something else took it", async () => {
    const { main, opener } = inertPage();
    const other = document.body.appendChild(document.createElement("button"));
    returnFocus(opener);
    other.focus();
    other.remove();
    expect(document.activeElement).toBe(document.body);
    // Observers are told in the order in which they started: who waits for the page knows by now.
    const told = new Promise<void>((resolve) => {
      new MutationObserver((_, observer) => {
        observer.disconnect();
        resolve();
      }).observe(main, { attributes: true });
    });
    main.removeAttribute("inert");
    await told;
    expect(document.activeElement).toBe(document.body);
  });

  it("goes to the heading when what opened it leaves meanwhile", async () => {
    const { main, opener } = inertPage();
    returnFocus(opener);
    const heading = screen.getByRole("heading", { name: "Page", hidden: true });
    main.replaceChildren(heading);
    main.removeAttribute("inert");
    await waitFor(() => {
      expect(document.activeElement).toBe(heading);
    });
  });

  it.each([
    { name: "goes back to what opened it", leaves: false, target: "Open" },
    { name: "goes to the heading when what opened it is gone", leaves: true, target: "Page" },
  ])("$name, however long the frame takes", async ({ leaves, target }) => {
    const user = userEvent.setup();
    render(<Example leaves={leaves} />);
    await user.click(screen.getByRole("button", { name: "Open" }));
    await waitFor(() => {
      expect(screen.getByRole("dialog").contains(document.activeElement)).toBe(true);
    });

    const frames = holdFrames();
    const focused: string[] = [];
    document.addEventListener("focusin", ({ target: element }) => {
      focused.push((element as Element).textContent);
    });
    const inside = document.activeElement;
    if (inside === null) throw new Error("nothing has the focus");
    // Not the frames, which are the ones held above.
    vi.useFakeTimers({ toFake: ["setTimeout", "setInterval"] });
    onTestFinished(() => {
      vi.useRealTimers();
    });
    fireEvent.keyDown(inside, { key: "Escape" });
    fireEvent.keyUp(inside, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    // Nothing else may take the focus while the frame does not come, whatever else runs.
    await act(async () => {
      // Observers of the page run between one task and the next.
      await Promise.resolve();
      await vi.runAllTimersAsync();
    });
    vi.useRealTimers();
    expect(document.activeElement).toBe(document.body);
    frames.run();
    expect(focused).toEqual([target]);
  });
});

describe("several windows", () => {
  interface Shown {
    id: string;
    layer: Layer;
  }
  const page = (windows: Shown[]) => (
    <main id="main">
      <h1 tabIndex={-1}>Page</h1>
      <button type="button">Open</button>
      {windows.map(({ id, layer }) => (
        <Dialog key={id} title={id} layer={layer} onClose={() => undefined} blocking>
          <Typed />
        </Dialog>
      ))}
    </main>
  );
  /** A field that forgets what it has when it leaves the page. */
  function Typed() {
    const [text, setText] = useState("");
    return (
      <input
        aria-label="Text"
        value={text}
        onChange={(e) => {
          setText(e.target.value);
        }}
      />
    );
  }
  /** The only window that somebody reaches, with any way of reaching it. */
  const reached = () => {
    const all = [...document.querySelectorAll<HTMLElement>('[role="dialog"]')].filter(
      (dialog) => dialog.closest<HTMLElement>(".overlay")?.style.display !== "none",
    );
    expect(all.length).toBeLessThanOrEqual(1);
    const [dialog] = all;
    // Nothing that react-aria hides from everybody when a window opens is around it.
    expect(dialog?.closest("[aria-hidden], [inert]") ?? null).toBeNull();
    return dialog;
  };
  const front = () => reached()?.querySelector("h2")?.textContent;

  it("are never on the page at the same time, whatever the order in which they come", () => {
    const order: Layer[] = ["page", "session", "session question"];
    const frames = holdFrames();
    for (let seed = 1; seed <= 25; seed++) {
      const random = randomOf(seed);
      const { rerender, unmount } = render(page([]));
      let windows: Shown[] = [];
      let typed = new Map<string, string>();
      for (let i = 0; i < 12; i++) {
        // Also several at once, as when a request ends both the session and a save.
        for (let change = 0; change <= random.next(3); change++) {
          if (windows.length > 0 && random.oneIn(2)) {
            const gone = random.pick(windows);
            windows = windows.filter((each) => each !== gone);
          } else
            windows = [
              ...windows,
              { id: `w${String(seed)}-${String(i)}-${String(change)}`, layer: random.pick(order) },
            ];
        }
        rerender(page(windows));
        const top = Math.max(...windows.map(({ layer }) => order.indexOf(layer)));
        const want = windows.filter(({ layer }) => order.indexOf(layer) === top).at(-1)?.id;
        expect(front()).toBe(want);
        const input = reached()?.querySelector("input");
        if (want === undefined || !input) continue;
        // Right away, and also after the frames in which react-aria moves it.
        expect(reached()?.contains(document.activeElement)).toBe(true);
        frames.run();
        expect(reached()?.contains(document.activeElement)).toBe(true);
        // What was typed in it before others took its place.
        expect(input.value).toBe(typed.get(want) ?? "");
        fireEvent.change(input, { target: { value: want } });
        typed = new Map(typed).set(want, want);
      }
      unmount();
    }
  });

  it("give the focus back to where it was in the one that returns", async () => {
    const { rerender } = render(page([]));
    screen.getByRole("button", { name: "Open" }).focus();
    const form: Shown = { id: "Form", layer: "page" };
    const session: Shown = { id: "Session", layer: "session" };
    rerender(page([form]));
    const input = reached()?.querySelector("input");
    act(() => {
      input?.focus();
    });
    rerender(page([form, session]));
    expect(front()).toBe("Session");
    expect(reached()?.contains(document.activeElement)).toBe(true);
    rerender(page([form]));
    expect(front()).toBe("Form");
    await waitFor(() => {
      expect(document.activeElement).toBe(input);
    });
    rerender(page([]));
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "Open" }));
    });
  });

  it("give the focus to the one that waited, and then to what had it before all of them", async () => {
    const { rerender } = render(page([]));
    screen.getByRole("button", { name: "Open" }).focus();
    const session: Shown = { id: "Session", layer: "session" };
    const review: Shown = { id: "Review", layer: "page" };
    rerender(page([session]));
    rerender(page([session, review]));
    expect(front()).toBe("Session");
    expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1);
    rerender(page([review]));
    expect(front()).toBe("Review");
    await waitFor(() => {
      expect(reached()?.contains(document.activeElement)).toBe(true);
    });
    rerender(page([]));
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "Open" }));
    });
  });
});
