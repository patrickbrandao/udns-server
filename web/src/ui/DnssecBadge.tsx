import type { DnssecState } from "../api/types";
import { Badge, type Tone } from "./Badge";

const states: Record<DnssecState, { tone: Tone; label: string }> = {
  unsigned: { tone: "neutral", label: "Unsigned" },
  awaiting_ds: { tone: "warning", label: "Waiting for the DS" },
  active: { tone: "ok", label: "Signed" },
  rolling: { tone: "info", label: "Changing the key" },
  disabling: { tone: "warning", label: "Turning off" },
};

export function DnssecBadge({ state }: { state: DnssecState }) {
  const { tone, label } = states[state];
  return <Badge tone={tone}>{label}</Badge>;
}
