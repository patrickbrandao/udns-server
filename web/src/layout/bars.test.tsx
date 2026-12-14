import { act, render } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

/** The browser test proves what is on the screen. Here, only the arithmetic, with made up sizes. */
const sizes = { limit: 340, notices: 190, pending: 124, message: 0, details: 0 };
let resized: () => void;

beforeEach(() => {
  vi.resetModules();
  Object.assign(sizes, { limit: 340, notices: 190, pending: 124, message: 0, details: 0 });
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(callback: () => void) {
        resized = callback;
      }
      observe = () => undefined;
      unobserve = () => undefined;
    },
  );
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (
    this: HTMLElement,
  ) {
    return { height: sizes[this.id as keyof typeof sizes] } as DOMRect;
  });
});

async function draw({ pending = true, opened = false } = {}) {
  const bars = await import("./bars");
  const page = (withPending: boolean, open: boolean) => (
    <>
      <div id="limit" ref={bars.followLimit} />
      <div className="notices">
        <div id="notices" ref={bars.followNotices}>
          <details open={open}>
            <summary>Notice</summary>
            <p id="details">What it means</p>
          </details>
        </div>
      </div>
      {withPending && <div id="pending" ref={bars.followPending} />}
      <div id="message" ref={bars.followMessage} />
    </>
  );
  const { rerender } = render(page(pending, opened));
  return (withPending: boolean, open = false) => {
    rerender(page(withPending, open));
  };
}

/** Gives the parts other sizes, and tells who observes them. */
function resize(change: Partial<typeof sizes>) {
  Object.assign(sizes, change);
  act(() => {
    resized();
  });
}

const root = document.documentElement;
const stay = () => root.hasAttribute("data-fixed-bars");
const height = (name: string) => root.style.getPropertyValue(`--${name}`);

describe("the notices and the pending changes", () => {
  it("stay only when the two together leave room to the page", async () => {
    const redraw = await draw();
    expect(stay()).toBe(true);
    expect([height("notices-height"), height("pending-height")]).toEqual(["190px", "124px"]);
    resize({ limit: 314 });
    expect(stay()).toBe(true);
    resize({ limit: 313 });
    expect(stay()).toBe(false);
    expect([height("notices-height"), height("pending-height")]).toEqual(["0px", "0px"]);
    redraw(false);
    expect(stay()).toBe(true);
    expect([height("notices-height"), height("pending-height")]).toEqual(["190px", "0px"]);
    redraw(true);
    expect(stay()).toBe(false);
  });

  it("stay when somebody opens a notice, which scrolls inside the room that there is", async () => {
    const redraw = await draw();
    Object.assign(sizes, { notices: 390, details: 200 });
    redraw(true, true);
    resize({});
    expect(stay()).toBe(true);
    expect(height("notices-most")).toBe("216px");
    expect(height("notices-height")).toBe("216px");
  });

  it("do not count the lines made longer by the scroll bar of what was opened", async () => {
    const redraw = await draw();
    const notices = document.querySelector(".notices");
    vi.spyOn(notices as HTMLElement, "offsetWidth", "get").mockReturnValue(360);
    const inside = vi.spyOn(notices as HTMLElement, "clientWidth", "get").mockReturnValue(345);
    Object.assign(sizes, { notices: 460, details: 220 });
    redraw(true, true);
    resize({});
    expect(stay()).toBe(true);
    inside.mockReturnValue(360);
    resize({});
    expect(stay()).toBe(false);
  });

  it("scroll to a notice that comes while what was opened hides it", async () => {
    const { revealNotice } = await import("./bars");
    const { container } = render(
      <div className="notices">
        <p id="line" />
      </div>,
    );
    const [frame, line] = [".notices", "#line"].map((s) => container.querySelector(s)) as [
      HTMLElement,
      HTMLElement,
    ];
    const place = (element: HTMLElement, top: number, height: number) => {
      element.getBoundingClientRect = () => ({ top, bottom: top + height }) as DOMRect;
    };
    const size = { clientHeight: 200, scrollHeight: 500, clientTop: 1 };
    for (const name of Object.keys(size) as (keyof typeof size)[]) {
      vi.spyOn(frame, name, "get").mockImplementation(() => size[name]);
    }
    place(frame, 10, 202);
    const after = (top: number, height: number) => {
      frame.scrollTop = 100;
      place(line, top, height);
      revealNotice(line);
      return frame.scrollTop;
    };
    // The frame shows from 11 to 211.
    expect(after(171, 40)).toBe(100);
    expect(after(231, 40)).toBe(160);
    expect(after(11, 40)).toBe(100);
    expect(after(-9, 40)).toBe(80);
    // Longer than the frame: its start.
    expect(after(61, 400)).toBe(150);
    size.scrollHeight = 200;
    expect(after(231, 40)).toBe(100);
  });

  it("follow the height of a message, which takes nothing from them", async () => {
    await draw();
    resize({ message: 60 });
    expect(stay()).toBe(true);
    expect(height("message-height")).toBe("60px");
  });
});
