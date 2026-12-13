import type { ReactNode } from "react";
import { Icon, type IconName } from "./Icon";

export type Tone = "ok" | "warning" | "danger" | "neutral" | "info";

const icons: Record<Tone, IconName> = {
  ok: "ok",
  warning: "warning",
  danger: "danger",
  neutral: "off",
  info: "wait",
};

/** A state in a few words. The drawing repeats the tone, so color is never the only sign. */
export function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className={`badge badge-${tone}`}>
      <Icon name={icons[tone]} />
      {children}
    </span>
  );
}
