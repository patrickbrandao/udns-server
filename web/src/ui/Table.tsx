import type { ReactNode, Ref } from "react";

/*
 * Tables become one card per row on narrow screens. The change of `display` would make some
 * browsers forget that they are tables, so the roles are written out.
 */

interface TableProps {
  label: string;
  columns: readonly (string | { label: string; hidden: true })[];
  children: ReactNode;
}

export function Table({ label, columns, children }: TableProps) {
  return (
    <table className="table" role="table" aria-label={label}>
      <thead role="rowgroup">
        <tr role="row">
          {columns.map((column) => {
            const text = typeof column === "string" ? column : column.label;
            return (
              <th key={text} role="columnheader" scope="col">
                {typeof column === "string" ? text : <span className="sr-only">{text}</span>}
              </th>
            );
          })}
        </tr>
      </thead>
      <tbody role="rowgroup">{children}</tbody>
    </table>
  );
}

export function Row({
  children,
  mark,
  highlighted,
  rowRef,
}: {
  children: ReactNode;
  mark?: string | undefined;
  highlighted?: boolean | undefined;
  rowRef?: Ref<HTMLTableRowElement> | undefined;
}) {
  return (
    <tr
      ref={rowRef}
      role="row"
      data-mark={mark}
      data-highlighted={highlighted ? "true" : undefined}
    >
      {children}
    </tr>
  );
}

interface CellProps {
  /** Title of the column, shown beside the value on narrow screens. */
  label?: string;
  className?: string;
  children?: ReactNode;
}

export function Cell({ label, className, children }: CellProps) {
  return (
    <td role="cell" data-label={label} className={className}>
      {children}
    </td>
  );
}

/** The cell that names the row. */
export function HeaderCell({ className, children }: Omit<CellProps, "label">) {
  return (
    <th role="rowheader" scope="row" className={className}>
      {children}
    </th>
  );
}
