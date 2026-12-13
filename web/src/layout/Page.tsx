import type { ReactNode } from "react";

interface PageProps {
  /** Text of the heading, also used in the window title. A name in it goes through `plain`. */
  title: string;
  /** Heading with more than plain text. It must read the same as `title`. */
  heading?: ReactNode;
  /** Main actions of the page, beside the heading. */
  actions?: ReactNode;
  children?: ReactNode;
}

/** Title and heading of a page. The heading receives focus after a navigation. */
export function Page({ title, heading, actions, children }: PageProps) {
  return (
    <>
      <title>{`${title} · udns-server`}</title>
      <div className="page-head">
        <h1 tabIndex={-1}>{heading ?? title}</h1>
        {actions !== undefined && <div className="page-actions">{actions}</div>}
      </div>
      {children}
    </>
  );
}
