import type { ReactNode } from "react";
import { Icon } from "./Icon";

interface NoticeProps {
  tone: "info" | "warning" | "danger" | "ok";
  title?: string;
  /** Read at once by screen readers. For errors that answer an action. */
  alert?: boolean;
  children?: ReactNode;
}

export function Notice({ tone, title, alert = false, children }: NoticeProps) {
  return (
    <div className={`notice notice-${tone}`} role={alert ? "alert" : undefined}>
      <Icon name={tone} />
      <div className="notice-body">
        {title !== undefined && <p className="notice-title">{title}</p>}
        {children}
      </div>
    </div>
  );
}
