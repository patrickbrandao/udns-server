import type { ZoneCertStatus } from "../api/types";
import { Badge, type Tone } from "./Badge";

const meta: Record<ZoneCertStatus, { label: string; tone: Tone }> = {
  active: { label: "Active", tone: "ok" },
  waiting_delegation: { label: "Waiting delegation", tone: "info" },
  issuing: { label: "Issuing", tone: "info" },
  renewing: { label: "Renewing", tone: "info" },
  caa_blocked: { label: "CAA blocked", tone: "warning" },
  error: { label: "Error", tone: "danger" },
  disabled: { label: "Disabled", tone: "neutral" },
  paused_record_deleted: { label: "Paused (record deleted)", tone: "warning" },
};

export function certStatusLabel(status: ZoneCertStatus): string {
  return meta[status].label;
}

/** Accessible badge representing a zone or per-record certificate status (specs/025). */
export function CertStatusBadge({
  status,
  prefix,
}: {
  status: ZoneCertStatus;
  prefix?: string | undefined;
}) {
  const { label, tone } = meta[status];
  return <Badge tone={tone}>{prefix ? `${prefix}: ${label}` : label}</Badge>;
}
