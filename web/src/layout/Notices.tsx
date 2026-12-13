import type { ReactNode } from "react";
import { followLimit, followNotices } from "./bars";

/** The top of every page, which stays on the screen when it has room for it (see bars.ts). */
export function Notices({ children }: { children: ReactNode }) {
  return (
    <>
      <div className="bars-limit" ref={followLimit} />
      <div className="notices">
        <div ref={followNotices}>{children}</div>
      </div>
    </>
  );
}
