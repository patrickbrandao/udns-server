import type { ReactNode } from "react";

interface PageProps {
  /** Heading of the page, also used in the window title. */
  title: string;
  children?: ReactNode;
}

/** Title and heading of a page. The heading receives focus after a navigation. */
export function Page({ title, children }: PageProps) {
  return (
    <>
      <title>{`${title} · udns-server`}</title>
      <h1 tabIndex={-1}>{title}</h1>
      {children}
    </>
  );
}
