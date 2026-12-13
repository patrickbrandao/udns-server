import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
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
