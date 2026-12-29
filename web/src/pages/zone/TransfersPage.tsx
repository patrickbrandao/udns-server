import { useState } from "react";
import { api, currentZone, fieldError, mayBeDone } from "../../api/client";
import type {
  CatalogGroupProfileInput,
  CatalogMember,
  CatalogMembers,
  NotifyACLRuleInput,
  NotifyTargetInput,
  PrimaryEndpointInput,
  TransferACLRuleInput,
  TransferStatus,
  UpdateForwardingPolicyInput,
  Zone,
  ZoneKind,
  ZoneTransferConfig,
  ZoneTransferConfigInput,
} from "../../api/types";
import { canonicalCidr } from "../../dns/ip";
import { nameError } from "../../dns/names";
import { useAction } from "../../hooks/useAction";
import { useEdits } from "../../hooks/useEdits";
import { useResource } from "../../hooks/useResource";
import { ChangeError, ResourceView } from "../../ui/Async";
import { Badge, type Tone } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Data } from "../../ui/Data";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { useUnsaved } from "../../ui/unsaved";
import { exact, keyOf, plain, raw, type Raw, type Untrusted } from "../../untrusted";
import { useZone } from "./context";

const kindLabels: Record<ZoneKind, string> = {
  primary: "Primary",
  secondary: "Secondary",
  catalog: "Catalog producer",
  secondary_catalog: "Secondary catalog",
};

const primaryTransportOptions = [
  { value: "tcp", label: "TCP" },
  { value: "dot", label: "DoT (XoT)" },
  { value: "doq", label: "DoQ (XoQ)" },
] as const;

const notifyTransportOptions = [
  { value: "udp", label: "UDP" },
  { value: "tcp", label: "TCP" },
  { value: "dot", label: "DoT" },
  { value: "doq", label: "DoQ" },
] as const;

const zonemdOptions = [
  { value: "disabled", label: "Disabled" },
  { value: "warn", label: "Warn (log mismatch, serve zone)" },
  { value: "enforce", label: "Enforce (reject invalid digest)" },
] as const;

const groupZonemdOptions = [
  { value: "", label: "Inherit zone default" },
  ...zonemdOptions,
] as const;

type XfrTransport = "tcp" | "xot" | "xoq";
type PrimaryTransport = "tcp" | "dot" | "doq";
type NotifyTransport = "udp" | "tcp" | "dot" | "doq";
type ZoneMDMode = "disabled" | "warn" | "enforce";

interface TransferRuleDraft {
  id: number;
  cidrs: string;
  tsigKeys: string;
  tcp: boolean;
  xot: boolean;
  xoq: boolean;
  view: string;
}

interface NotifyTargetDraft {
  id: number;
  address: string;
  port: string;
  transport: NotifyTransport;
  tsigKeyName: string;
}

interface PrimaryDraft {
  id: number;
  address: string;
  port: string;
  transport: PrimaryTransport;
  tsigKeyName: string;
  sni: string;
  certSha256: string;
}

interface NotifyRuleDraft {
  id: number;
  cidrs: string;
  tsigKeys: string;
}

interface TimerDraft {
  minRefresh: string;
  minRefreshLegacy?: boolean;
  maxRefresh: string;
  minRetry: string;
  maxRetry: string;
  minExpire: string;
  maxExpire: string;
}

type PreservedPrimaryEndpoint = Omit<PrimaryEndpointInput, "address"> & { address: string };

interface GroupProfileDraft {
  id: number;
  group: string;
  zonemdValidation: "" | ZoneMDMode;
  primaries: string;
  timers: TimerDraft;
  preservedPrimaries?: PreservedPrimaryEndpoint[];
  preservedAllowNotify?: NotifyACLRuleInput[];
  preservedAllowTransfer?: TransferACLRuleInput[];
  preservedUpdateForwarding?: UpdateForwardingPolicyInput;
}

interface TransferFormDraft {
  allowTransfer: TransferRuleDraft[];
  alsoNotify: NotifyTargetDraft[];
  notifyZoneNs: boolean;
  primaries: PrimaryDraft[];
  allowNotify: NotifyRuleDraft[];
  zonemdValidation: ZoneMDMode;
  fwdEnabled: boolean;
  fwdAllowCidrs: string;
  fwdRequireTsig: boolean;
  fwdTargetPrimary: string;
  fwdTransport: PrimaryTransport;
  fwdTimeoutSeconds: string;
  timers: TimerDraft;
  groupProfiles: GroupProfileDraft[];
}

let draftSeq = 1;
const nextId = (): number => {
  draftSeq += 1;
  return draftSeq;
};

function splitList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter((item) => item !== "");
}

function numStr(n: number | undefined): string {
  return n === undefined || n === 0 ? "" : String(n);
}

function emptyTimers(): TimerDraft {
  return {
    minRefresh: "",
    maxRefresh: "",
    minRetry: "",
    maxRetry: "",
    minExpire: "",
    maxExpire: "",
  };
}

function effectiveMinRefresh(
  cfg: { min_refresh?: number; minimum_refresh?: number } | null | undefined,
): number | undefined {
  const value = Math.max(cfg?.min_refresh ?? 0, cfg?.minimum_refresh ?? 0);
  return value > 0 ? value : undefined;
}

function timersFrom(cfg: {
  minimum_refresh?: number;
  min_refresh?: number;
  max_refresh?: number;
  min_retry?: number;
  max_retry?: number;
  min_expire?: number;
  max_expire?: number;
}): TimerDraft {
  const effMin = effectiveMinRefresh(cfg);
  const fromLegacyOnly =
    (cfg.min_refresh === undefined || cfg.min_refresh === 0) &&
    cfg.minimum_refresh !== undefined &&
    cfg.minimum_refresh > 0;
  return {
    minRefresh: numStr(effMin),
    ...(fromLegacyOnly ? { minRefreshLegacy: true } : {}),
    maxRefresh: numStr(cfg.max_refresh),
    minRetry: numStr(cfg.min_retry),
    maxRetry: numStr(cfg.max_retry),
    minExpire: numStr(cfg.min_expire),
    maxExpire: numStr(cfg.max_expire),
  };
}

function primaryEndpointKey(address: string, port: number | undefined): string {
  return `${address.trim().toLowerCase()}|${String(port ?? 0)}`;
}

function preservePrimaryEndpoints(
  list: ZoneTransferConfig["primaries"],
): PreservedPrimaryEndpoint[] | undefined {
  if (!list || list.length === 0) return undefined;
  return list.map((p) => ({
    address: exact(p.address),
    ...(p.port !== undefined && p.port !== 0 ? { port: p.port } : {}),
    ...(p.transport !== undefined ? { transport: p.transport } : {}),
    ...(p.tsig_key_name !== undefined ? { tsig_key_name: exact(p.tsig_key_name) } : {}),
    ...(p.sni !== undefined ? { sni: exact(p.sni) } : {}),
    ...(p.cert_sha256 !== undefined ? { cert_sha256: exact(p.cert_sha256) } : {}),
  }));
}

function preserveNotifyRules(
  rules: ZoneTransferConfig["allow_notify"],
): NotifyACLRuleInput[] | undefined {
  if (!rules || rules.length === 0) return undefined;
  return rules.map((r) => ({
    ...(r.cidrs !== undefined ? { cidrs: [...r.cidrs] } : {}),
    ...(r.tsig_key_names !== undefined ? { tsig_key_names: r.tsig_key_names.map(exact) } : {}),
  }));
}

function preserveTransferRules(
  rules: ZoneTransferConfig["allow_transfer"],
): TransferACLRuleInput[] | undefined {
  if (!rules || rules.length === 0) return undefined;
  return rules.map((r) => ({
    ...(r.cidrs !== undefined ? { cidrs: [...r.cidrs] } : {}),
    ...(r.tsig_key_names !== undefined ? { tsig_key_names: r.tsig_key_names.map(exact) } : {}),
    ...(r.transports !== undefined ? { transports: [...r.transports] } : {}),
    ...(r.view !== undefined ? { view: exact(r.view) } : {}),
  }));
}

function preserveUpdateForwarding(
  fwd: ZoneTransferConfig["update_forwarding"],
): UpdateForwardingPolicyInput | undefined {
  if (fwd === undefined) return undefined;
  return {
    ...(fwd.enabled !== undefined ? { enabled: fwd.enabled } : {}),
    ...(fwd.allow_cidrs !== undefined ? { allow_cidrs: [...fwd.allow_cidrs] } : {}),
    ...(fwd.require_tsig !== undefined ? { require_tsig: fwd.require_tsig } : {}),
    ...(fwd.target_primary !== undefined ? { target_primary: exact(fwd.target_primary) } : {}),
    ...(fwd.transport !== undefined ? { transport: fwd.transport } : {}),
    ...(fwd.timeout_seconds !== undefined ? { timeout_seconds: fwd.timeout_seconds } : {}),
  };
}

function draftFromConfig(cfg: ZoneTransferConfig | null | undefined): TransferFormDraft {
  return {
    allowTransfer: (cfg?.allow_transfer ?? []).map((rule) => {
      const t = rule.transports ?? [];
      return {
        id: nextId(),
        cidrs: (rule.cidrs ?? []).join("\n"),
        tsigKeys: (rule.tsig_key_names ?? []).map(exact).join("\n"),
        tcp: t.includes("tcp"),
        xot: t.includes("xot"),
        xoq: t.includes("xoq"),
        view: rule.view === undefined ? "" : exact(rule.view),
      };
    }),
    alsoNotify: (cfg?.also_notify ?? []).map((target) => ({
      id: nextId(),
      address: exact(target.address),
      port: numStr(target.port),
      transport: target.transport ?? "udp",
      tsigKeyName: target.tsig_key_name === undefined ? "" : exact(target.tsig_key_name),
    })),
    notifyZoneNs: Boolean(cfg?.notify_zone_ns),
    primaries: (cfg?.primaries ?? []).map((p) => ({
      id: nextId(),
      address: exact(p.address),
      port: numStr(p.port),
      transport: p.transport ?? "tcp",
      tsigKeyName: p.tsig_key_name === undefined ? "" : exact(p.tsig_key_name),
      sni: p.sni === undefined ? "" : exact(p.sni),
      certSha256: p.cert_sha256 === undefined ? "" : exact(p.cert_sha256),
    })),
    allowNotify: (cfg?.allow_notify ?? []).map((rule) => ({
      id: nextId(),
      cidrs: (rule.cidrs ?? []).join("\n"),
      tsigKeys: (rule.tsig_key_names ?? []).map(exact).join("\n"),
    })),
    zonemdValidation: cfg?.zonemd_validation ?? "disabled",
    fwdEnabled: Boolean(cfg?.update_forwarding?.enabled),
    fwdAllowCidrs: (cfg?.update_forwarding?.allow_cidrs ?? []).join("\n"),
    fwdRequireTsig: Boolean(cfg?.update_forwarding?.require_tsig),
    fwdTargetPrimary:
      cfg?.update_forwarding?.target_primary === undefined
        ? ""
        : exact(cfg.update_forwarding.target_primary),
    fwdTransport: cfg?.update_forwarding?.transport ?? "tcp",
    fwdTimeoutSeconds: numStr(cfg?.update_forwarding?.timeout_seconds),
    timers: cfg ? timersFrom(cfg) : emptyTimers(),
    groupProfiles: (cfg?.group_profiles ?? []).map((gp) => {
      const preservedPrimaries = preservePrimaryEndpoints(gp.primaries);
      const preservedAllowNotify = preserveNotifyRules(gp.allow_notify);
      const preservedAllowTransfer = preserveTransferRules(gp.allow_transfer);
      const preservedUpdateForwarding = preserveUpdateForwarding(gp.update_forwarding);
      return {
        id: nextId(),
        group: exact(gp.group),
        zonemdValidation: gp.zonemd_validation ?? "",
        primaries: (gp.primaries ?? [])
          .map((p) => {
            const addr = exact(p.address);
            if (p.port === undefined || p.port === 0) return addr;
            return addr.includes(":") ? `[${addr}]:${String(p.port)}` : `${addr}:${String(p.port)}`;
          })
          .join("\n"),
        timers: timersFrom(gp),
        ...(preservedPrimaries !== undefined ? { preservedPrimaries } : {}),
        ...(preservedAllowNotify !== undefined ? { preservedAllowNotify } : {}),
        ...(preservedAllowTransfer !== undefined ? { preservedAllowTransfer } : {}),
        ...(preservedUpdateForwarding !== undefined ? { preservedUpdateForwarding } : {}),
      };
    }),
  };
}

function parseOptionalInt(
  rawText: string,
  min: number,
  max: number,
  label: string,
): { value: number | undefined; error?: string } {
  const trimmed = rawText.trim();
  if (trimmed === "") return { value: undefined };
  if (!/^\d+$/.test(trimmed)) {
    return {
      value: undefined,
      error: `${label} must be a whole number from ${String(min)} to ${String(max)}.`,
    };
  }
  const n = Number(trimmed);
  if (!Number.isInteger(n) || n < min || n > max) {
    return {
      value: undefined,
      error: `${label} must be a whole number from ${String(min)} to ${String(max)}.`,
    };
  }
  return { value: n };
}

function parseTimerBounds(
  timers: TimerDraft,
  prefix: string,
  errors: Record<string, string>,
): {
  minimum_refresh?: number;
  min_refresh?: number;
  max_refresh?: number;
  min_retry?: number;
  max_retry?: number;
  min_expire?: number;
  max_expire?: number;
} {
  type TimerField = Exclude<keyof TimerDraft, "minRefreshLegacy">;
  const specs: [TimerField, string, string][] = [
    ["minRefresh", "min_refresh", "Minimum refresh"],
    ["maxRefresh", "max_refresh", "Maximum refresh"],
    ["minRetry", "min_retry", "Minimum retry"],
    ["maxRetry", "max_retry", "Maximum retry"],
    ["minExpire", "min_expire", "Minimum expire"],
    ["maxExpire", "max_expire", "Maximum expire"],
  ];
  const out: Record<string, number> = {};
  for (const [draftKey, apiKey, label] of specs) {
    const parsed = parseOptionalInt(timers[draftKey], 0, 31536000, label);
    if (parsed.error !== undefined) errors[`${prefix}${draftKey}`] = parsed.error;
    else if (parsed.value !== undefined) out[apiKey] = parsed.value;
  }
  const pairs: [TimerField, string, string][] = [
    ["minRefresh", "min_refresh", "max_refresh"],
    ["minRetry", "min_retry", "max_retry"],
    ["minExpire", "min_expire", "max_expire"],
  ];
  for (const [minField, minKey, maxKey] of pairs) {
    const minVal = out[minKey];
    const maxVal = out[maxKey];
    if (
      minVal !== undefined &&
      maxVal !== undefined &&
      minVal > 0 &&
      maxVal > 0 &&
      minVal > maxVal
    ) {
      errors[`${prefix}${minField}`] = `Cannot exceed ${maxKey.replace("_", " ")}.`;
    }
  }
  if (timers.minRefreshLegacy === true && out.min_refresh !== undefined) {
    out.minimum_refresh = out.min_refresh;
    Reflect.deleteProperty(out, "min_refresh");
  }
  return out;
}

function parseHostPortLine(line: string): { address: string; port?: number } | undefined {
  const trimmed = line.trim();
  if (trimmed === "") return undefined;
  const bracketed = /^\[([^\]]+)\]:(\d+)$/.exec(trimmed);
  if (bracketed !== null) {
    const port = Number(bracketed[2]);
    if (port > 65535) return undefined;
    return { address: bracketed[1] ?? "", port };
  }
  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx > 0 && trimmed.indexOf(":") === colonIdx) {
    const maybePort = trimmed.slice(colonIdx + 1);
    if (/^\d+$/.test(maybePort)) {
      const port = Number(maybePort);
      if (port > 65535) return undefined;
      return { address: trimmed.slice(0, colonIdx), port };
    }
  }
  return { address: trimmed };
}

function buildTransferInput(
  kind: ZoneKind,
  draft: TransferFormDraft,
): { config: ZoneTransferConfigInput | null; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  const config: ZoneTransferConfigInput = {};

  if (draft.allowTransfer.length > 0) {
    const rules: TransferACLRuleInput[] = [];
    for (const rule of draft.allowTransfer) {
      const cidrs = splitList(rule.cidrs);
      for (const cidr of cidrs) {
        if (canonicalCidr(cidr) === undefined) {
          errors[`xfr.${String(rule.id)}.cidrs`] = `"${cidr}" is not a valid CIDR prefix.`;
          break;
        }
      }
      const tsigKeys = splitList(rule.tsigKeys);
      if (
        errors[`xfr.${String(rule.id)}.cidrs`] === undefined &&
        cidrs.length === 0 &&
        tsigKeys.length === 0
      ) {
        errors[`xfr.${String(rule.id)}.cidrs`] = "Enter at least one CIDR or TSIG key.";
      }
      const transports: XfrTransport[] = [
        ...(rule.tcp ? (["tcp"] as const) : []),
        ...(rule.xot ? (["xot"] as const) : []),
        ...(rule.xoq ? (["xoq"] as const) : []),
      ];
      const view = rule.view.trim();
      const item: TransferACLRuleInput = {};
      if (cidrs.length > 0) item.cidrs = cidrs;
      if (tsigKeys.length > 0) item.tsig_key_names = tsigKeys;
      if (transports.length > 0) item.transports = transports;
      if (view !== "") item.view = view;
      rules.push(item);
    }
    config.allow_transfer = rules;
  }

  if (!isSecondary) {
    if (draft.alsoNotify.length > 0) {
      const targets: NotifyTargetInput[] = [];
      for (const target of draft.alsoNotify) {
        const address = target.address.trim();
        if (address === "") {
          errors[`notify.${String(target.id)}.address`] = "Enter a target IP address or host.";
          continue;
        }
        const portParsed = parseOptionalInt(target.port, 0, 65535, "Port");
        if (portParsed.error !== undefined) {
          errors[`notify.${String(target.id)}.port`] = portParsed.error;
          continue;
        }
        const entry: NotifyTargetInput = { address, transport: target.transport };
        if (portParsed.value !== undefined) entry.port = portParsed.value;
        const tsig = target.tsigKeyName.trim();
        if (tsig !== "") entry.tsig_key_name = tsig;
        targets.push(entry);
      }
      config.also_notify = targets;
    }
    if (draft.notifyZoneNs) config.notify_zone_ns = true;
  } else {
    if (draft.primaries.length > 0) {
      const primaries: PrimaryEndpointInput[] = [];
      for (const p of draft.primaries) {
        const address = p.address.trim();
        if (address === "") {
          errors[`primary.${String(p.id)}.address`] = "Enter a primary IP address or host.";
          continue;
        }
        const portParsed = parseOptionalInt(p.port, 0, 65535, "Port");
        if (portParsed.error !== undefined) {
          errors[`primary.${String(p.id)}.port`] = portParsed.error;
          continue;
        }
        const endpoint: PrimaryEndpointInput = { address, transport: p.transport };
        if (portParsed.value !== undefined) endpoint.port = portParsed.value;
        if (p.tsigKeyName.trim() !== "") endpoint.tsig_key_name = p.tsigKeyName.trim();
        if (p.sni.trim() !== "") endpoint.sni = p.sni.trim();
        if (p.certSha256.trim() !== "") endpoint.cert_sha256 = p.certSha256.trim();
        primaries.push(endpoint);
      }
      config.primaries = primaries;
    }
    if (draft.allowNotify.length > 0) {
      const rules: NotifyACLRuleInput[] = [];
      for (const rule of draft.allowNotify) {
        const cidrs = splitList(rule.cidrs);
        for (const cidr of cidrs) {
          if (canonicalCidr(cidr) === undefined) {
            errors[`allowNotify.${String(rule.id)}.cidrs`] =
              `"${cidr}" is not a valid CIDR prefix.`;
            break;
          }
        }
        const tsigKeys = splitList(rule.tsigKeys);
        if (
          errors[`allowNotify.${String(rule.id)}.cidrs`] === undefined &&
          cidrs.length === 0 &&
          tsigKeys.length === 0
        ) {
          errors[`allowNotify.${String(rule.id)}.cidrs`] = "Enter at least one CIDR or TSIG key.";
        }
        const item: NotifyACLRuleInput = {};
        if (cidrs.length > 0) item.cidrs = cidrs;
        if (tsigKeys.length > 0) item.tsig_key_names = tsigKeys;
        rules.push(item);
      }
      config.allow_notify = rules;
    }
    config.zonemd_validation = draft.zonemdValidation;

    if (draft.fwdEnabled) {
      const allowCidrs = splitList(draft.fwdAllowCidrs);
      for (const cidr of allowCidrs) {
        if (canonicalCidr(cidr) === undefined) {
          errors.fwdAllowCidrs = `"${cidr}" is not a valid CIDR prefix.`;
          break;
        }
      }
      if (errors.fwdAllowCidrs === undefined && allowCidrs.length === 0 && !draft.fwdRequireTsig) {
        errors.fwdAllowCidrs = "Enter at least one allowed CIDR or require TSIG.";
      }
      const timeoutParsed = parseOptionalInt(draft.fwdTimeoutSeconds, 0, 300, "Timeout");
      if (timeoutParsed.error !== undefined) errors.fwdTimeoutSeconds = timeoutParsed.error;
      const fwd: UpdateForwardingPolicyInput = {
        enabled: true,
        require_tsig: draft.fwdRequireTsig,
        transport: draft.fwdTransport,
        ...(allowCidrs.length > 0 ? { allow_cidrs: allowCidrs } : {}),
        ...(draft.fwdTargetPrimary.trim() !== ""
          ? { target_primary: draft.fwdTargetPrimary.trim() }
          : {}),
        ...(timeoutParsed.value !== undefined ? { timeout_seconds: timeoutParsed.value } : {}),
      };
      config.update_forwarding = fwd;
    }

    Object.assign(config, parseTimerBounds(draft.timers, "timer.", errors));

    if (kind === "secondary_catalog" && draft.groupProfiles.length > 0) {
      const profiles: CatalogGroupProfileInput[] = [];
      for (const gp of draft.groupProfiles) {
        const groupName = gp.group.trim();
        if (groupName === "") {
          errors[`group.${String(gp.id)}.group`] = "Enter a group name.";
          continue;
        }
        const primaryLines = gp.primaries
          .split("\n")
          .map((l) => l.trim())
          .filter((l) => l !== "");
        const preservedByAddr = new Map<string, PrimaryEndpointInput[]>();
        for (const preserved of gp.preservedPrimaries ?? []) {
          const k = primaryEndpointKey(preserved.address, preserved.port);
          const queue = preservedByAddr.get(k);
          if (queue !== undefined) queue.push(preserved);
          else preservedByAddr.set(k, [preserved]);
        }
        const parsedPrimaries: PrimaryEndpointInput[] = [];
        for (const line of primaryLines) {
          const ep = parseHostPortLine(line);
          if (ep === undefined) {
            errors[`group.${String(gp.id)}.primaries`] = `"${line}" is not a valid host[:port].`;
            break;
          }
          const matched = preservedByAddr.get(primaryEndpointKey(ep.address, ep.port))?.shift();
          parsedPrimaries.push(matched !== undefined ? { ...matched, ...ep } : ep);
        }
        const groupTimers = parseTimerBounds(gp.timers, `group.${String(gp.id)}.`, errors);
        profiles.push({
          group: groupName,
          ...(parsedPrimaries.length > 0 ? { primaries: parsedPrimaries } : {}),
          ...(gp.zonemdValidation !== "" ? { zonemd_validation: gp.zonemdValidation } : {}),
          ...(gp.preservedAllowNotify !== undefined
            ? { allow_notify: gp.preservedAllowNotify }
            : {}),
          ...(gp.preservedAllowTransfer !== undefined
            ? { allow_transfer: gp.preservedAllowTransfer }
            : {}),
          ...(gp.preservedUpdateForwarding !== undefined
            ? { update_forwarding: gp.preservedUpdateForwarding }
            : {}),
          ...groupTimers,
        });
      }
      config.group_profiles = profiles;
    }
  }

  return { config: Object.keys(config).length === 0 ? null : config, errors };
}

function stripTimers(timers: TimerDraft) {
  return {
    minRefresh: timers.minRefresh,
    maxRefresh: timers.maxRefresh,
    minRetry: timers.minRetry,
    maxRetry: timers.maxRetry,
    minExpire: timers.minExpire,
    maxExpire: timers.maxExpire,
  };
}

function comparableDraft(draft: TransferFormDraft): Raw {
  return JSON.stringify({
    allowTransfer: draft.allowTransfer.map((r) => ({
      cidrs: r.cidrs,
      tsigKeys: r.tsigKeys,
      tcp: r.tcp,
      xot: r.xot,
      xoq: r.xoq,
      view: r.view,
    })),
    alsoNotify: draft.alsoNotify.map((t) => ({
      address: t.address,
      port: t.port,
      transport: t.transport,
      tsigKeyName: t.tsigKeyName,
    })),
    notifyZoneNs: draft.notifyZoneNs,
    primaries: draft.primaries.map((p) => ({
      address: p.address,
      port: p.port,
      transport: p.transport,
      tsigKeyName: p.tsigKeyName,
      sni: p.sni,
      certSha256: p.certSha256,
    })),
    allowNotify: draft.allowNotify.map((r) => ({
      cidrs: r.cidrs,
      tsigKeys: r.tsigKeys,
    })),
    zonemdValidation: draft.zonemdValidation,
    fwdEnabled: draft.fwdEnabled,
    fwdAllowCidrs: draft.fwdAllowCidrs,
    fwdRequireTsig: draft.fwdRequireTsig,
    fwdTargetPrimary: draft.fwdTargetPrimary,
    fwdTransport: draft.fwdTransport,
    fwdTimeoutSeconds: draft.fwdTimeoutSeconds,
    timers: stripTimers(draft.timers),
    groupProfiles: draft.groupProfiles.map((gp) => ({
      group: gp.group,
      zonemdValidation: gp.zonemdValidation,
      primaries: gp.primaries,
      timers: stripTimers(gp.timers),
      preservedPrimaries: gp.preservedPrimaries ?? null,
      preservedAllowNotify: gp.preservedAllowNotify ?? null,
      preservedAllowTransfer: gp.preservedAllowTransfer ?? null,
      preservedUpdateForwarding: gp.preservedUpdateForwarding ?? null,
    })),
  });
}

function summarizeConfig(
  cfg: ZoneTransferConfig | ZoneTransferConfigInput | null | undefined,
): string {
  if (cfg === null || cfg === undefined) return "Default (none configured)";
  const parts: string[] = [];
  if (cfg.allow_transfer?.length)
    parts.push(`${String(cfg.allow_transfer.length)} transfer rule(s)`);
  if (cfg.also_notify?.length) parts.push(`${String(cfg.also_notify.length)} NOTIFY target(s)`);
  if (cfg.notify_zone_ns) parts.push("notify NS");
  if (cfg.primaries?.length) parts.push(`${String(cfg.primaries.length)} primary(ies)`);
  if (cfg.allow_notify?.length)
    parts.push(`${String(cfg.allow_notify.length)} allow_notify rule(s)`);
  if (cfg.zonemd_validation) parts.push(`ZONEMD: ${cfg.zonemd_validation}`);
  if (cfg.update_forwarding?.enabled) parts.push("UPDATE forwarding on");
  if (cfg.group_profiles?.length)
    parts.push(`${String(cfg.group_profiles.length)} group profile(s)`);
  const minRefresh = effectiveMinRefresh(cfg);
  const timers = [
    minRefresh ? `min_refresh=${String(minRefresh)}` : "",
    cfg.max_refresh ? `max_refresh=${String(cfg.max_refresh)}` : "",
    cfg.min_retry ? `min_retry=${String(cfg.min_retry)}` : "",
    cfg.max_retry ? `max_retry=${String(cfg.max_retry)}` : "",
    cfg.min_expire ? `min_expire=${String(cfg.min_expire)}` : "",
    cfg.max_expire ? `max_expire=${String(cfg.max_expire)}` : "",
  ].filter(Boolean);
  if (timers.length > 0) parts.push(timers.join(", "));
  return parts.length === 0 ? "Default (none configured)" : parts.join(" · ");
}

function stateTone(state: TransferStatus["state"]): Tone {
  if (state === "active") return "ok";
  if (state === "pending") return "info";
  if (state === "expired") return "warning";
  return "danger";
}

/** Zone transfers, SOA timer bounds (F16), and RFC 9432 catalog members (F15). */
export function TransfersPage() {
  const { zone, reload, replace, drop, hasDefaultView, canManageTransfers } = useZone();
  const notify = useNotify();
  const statusResource = useResource(`transfer-status/${keyOf(zone.name)}`, (signal) =>
    api.transferStatus(zone.name, signal),
  );

  const isSecondary = zone.kind === "secondary" || zone.kind === "secondary_catalog";
  const isCatalog = zone.kind === "catalog";
  const zoneDisabled = Boolean(zone.disabled);
  const canNotify = !isSecondary && canManageTransfers;
  const canResync = isSecondary && canManageTransfers;
  const canManageCatalog =
    isCatalog && (canManageTransfers || zone.role === "zone_admin" || zone.role === "editor");

  const [syncedVersion, setSyncedVersion] = useState(zone.version);
  const [draft, setDraft] = useState<TransferFormDraft>(() => draftFromConfig(zone.transfer));
  const [baselineSig, setBaselineSig] = useState<Raw>(() =>
    comparableDraft(draftFromConfig(zone.transfer)),
  );
  const [serverTransferChanged, setServerTransferChanged] = useState(false);
  const [localErrors, setLocalErrors] = useState<Record<string, string>>({});
  const [submittedSummary, setSubmittedSummary] = useState<string>();

  const syncFromZone = (next: Zone) => {
    const nextDraft = draftFromConfig(next.transfer);
    setSyncedVersion(next.version);
    setDraft(nextDraft);
    setBaselineSig(comparableDraft(nextDraft));
    setServerTransferChanged(false);
    setLocalErrors({});
  };

  const currentSig = comparableDraft(draft);
  const dirty = canManageTransfers && currentSig !== baselineSig;

  if (syncedVersion !== zone.version) {
    const serverDraft = draftFromConfig(zone.transfer);
    const nextBaselineSig = comparableDraft(serverDraft);
    if (!dirty) {
      setSyncedVersion(zone.version);
      setDraft(serverDraft);
      setBaselineSig(nextBaselineSig);
      setServerTransferChanged(false);
      setLocalErrors({});
    } else {
      setSyncedVersion(zone.version);
      if (nextBaselineSig !== baselineSig) {
        setBaselineSig(nextBaselineSig);
        setServerTransferChanged(currentSig !== nextBaselineSig);
      }
    }
  }

  useUnsaved(dirty ? `Transfer configuration for ${plain(zone.name)}` : undefined);

  const [notifyError, setNotifyError] = useState<Untrusted>();
  const sendNotify = useAction(async () => {
    setNotifyError(undefined);
    const res = await api.notifyZone(zone.name);
    statusResource.reload();
    if (res.error !== undefined && exact(res.error) !== "") {
      setNotifyError(res.error);
      return;
    }
    notify(
      res.notify_failed > 0
        ? `NOTIFY sent to ${String(res.sent)} target(s) (${String(res.notify_failed)} failed).`
        : `NOTIFY sent to ${String(res.sent)} target(s).`,
    );
  });

  const triggerResync = useAction(async () => {
    const updated = await api.resyncZone(zone.name);
    statusResource.replace(updated);
    reload();
    notify("Zone resynchronization triggered.");
  });

  const saveTransfer = useAction(async () => {
    const { config } = buildTransferInput(zone.kind, draft);
    setSubmittedSummary(summarizeConfig(config));
    try {
      const updated = await api.setZoneTransfer(zone, { transfer: config });
      replace(updated);
      syncFromZone(updated);
      statusResource.reload();
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify("Transfer configuration saved.");
  });

  const transferConflict = currentZone(saveTransfer.error);
  const transferConfig = statusResource.data?.transfer ?? zone.transfer ?? null;

  return (
    <div className="stack-wide">
      <section aria-labelledby="transfer-status">
        <h2 id="transfer-status">Transfer status</h2>
        <ResourceView what="transfer status" resource={statusResource}>
          {(st) => (
            <div className="stack">
              <dl className="facts">
                <div>
                  <dt>Zone kind</dt>
                  <dd>{kindLabels[st.kind]}</dd>
                </div>
                <div>
                  <dt>State</dt>
                  <dd>
                    <Badge tone={stateTone(st.state)}>{st.state}</Badge>
                  </dd>
                </div>
                <div>
                  <dt>Serial</dt>
                  <dd className="code">{st.serial}</dd>
                </div>
                <div>
                  <dt>Last refresh</dt>
                  <dd>{st.last_refresh === null ? "Never" : <Time value={st.last_refresh} />}</dd>
                </div>
                <div>
                  <dt>Last attempt</dt>
                  <dd>{st.last_attempt === null ? "Never" : <Time value={st.last_attempt} />}</dd>
                </div>
                <div>
                  <dt>Next refresh</dt>
                  <dd>
                    {st.next_refresh === null ? "Not scheduled" : <Time value={st.next_refresh} />}
                  </dd>
                </div>
                <div>
                  <dt>Expires at</dt>
                  <dd>{st.expire_at === null ? "None" : <Time value={st.expire_at} />}</dd>
                </div>
                <div>
                  <dt>ZONEMD status</dt>
                  <dd>
                    {exact(st.zonemd_status) === "" ? "None" : <Data value={st.zonemd_status} />}
                  </dd>
                </div>
                <div>
                  <dt>Failed NOTIFYs</dt>
                  <dd className="code">{st.notify_failed}</dd>
                </div>
                <div>
                  <dt>IXFR diffs</dt>
                  <dd className="code">{st.ixfr_diffs}</dd>
                </div>
                <div>
                  <dt>IXFR serial range</dt>
                  <dd className="code">
                    {st.ixfr_diffs > 0
                      ? `${String(st.ixfr_oldest_serial)} – ${String(st.ixfr_newest_serial)}`
                      : "None"}
                  </dd>
                </div>
                {st.transfer?.owner_catalog !== undefined &&
                  exact(st.transfer.owner_catalog) !== "" && (
                    <div>
                      <dt>Owner catalog</dt>
                      <dd className="code">
                        <Data value={st.transfer.owner_catalog} />
                      </dd>
                    </div>
                  )}
                {st.transfer?.catalog_uid !== undefined &&
                  exact(st.transfer.catalog_uid) !== "" && (
                    <div>
                      <dt>Catalog UID</dt>
                      <dd className="code">
                        <Data value={st.transfer.catalog_uid} />
                      </dd>
                    </div>
                  )}
              </dl>
              {exact(st.last_error) !== "" && (
                <Notice tone="danger" title="Last transfer error">
                  <p>
                    <Data sentence value={st.last_error} />
                  </p>
                </Notice>
              )}
              {canResync && (
                <>
                  <ChangeError
                    title="Could not resynchronize zone"
                    change={triggerResync}
                    advice="Check the primary servers and try again."
                  />
                  {zoneDisabled && (
                    <p className="muted">
                      This zone is disabled. Enable it before resynchronizing.
                    </p>
                  )}
                  <div>
                    <Button
                      isDisabled={zoneDisabled}
                      isPending={triggerResync.pending}
                      onPress={triggerResync.run}
                    >
                      Resync now
                    </Button>
                  </div>
                </>
              )}
              {canNotify && (
                <>
                  <ChangeError
                    title="Could not send NOTIFY"
                    change={sendNotify}
                    advice="Check the NOTIFY targets and try again."
                  />
                  {notifyError !== undefined && (
                    <Notice tone="danger" alert title="Could not send NOTIFY">
                      <p>
                        <Data sentence value={notifyError} />
                      </p>
                    </Notice>
                  )}
                  {zoneDisabled && (
                    <p className="muted">This zone is disabled. Enable it before sending NOTIFY.</p>
                  )}
                  <div>
                    <Button
                      isDisabled={zoneDisabled}
                      isPending={sendNotify.pending}
                      onPress={sendNotify.run}
                    >
                      Send NOTIFY
                    </Button>
                  </div>
                </>
              )}
            </div>
          )}
        </ResourceView>
      </section>

      <section aria-labelledby="transfer-config">
        <h2 id="transfer-config">Transfer configuration</h2>
        {!canManageTransfers ? (
          <TransferReadOnlySummary kind={zone.kind} config={transferConfig} />
        ) : (
          <form
            noValidate
            className="stack form-narrow"
            onSubmit={(e) => {
              e.preventDefault();
              const { errors } = buildTransferInput(zone.kind, draft);
              setLocalErrors(errors);
              saveTransfer.clear();
              if (Object.keys(errors).length === 0) saveTransfer.run();
            }}
          >
            {isSecondary ? (
              <>
                <fieldset className="record">
                  <legend>Primary servers</legend>
                  <div className="stack">
                    {draft.primaries.length === 0 && (
                      <p className="muted">No primary servers configured.</p>
                    )}
                    {draft.primaries.map((entry, idx) => (
                      <div key={entry.id} className="card stack">
                        <div className="form-grid">
                          <TextField
                            code
                            label={`Primary ${String(idx + 1)} address`}
                            placeholder="192.0.2.10"
                            value={entry.address}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                primaries: prev.primaries.map((p) =>
                                  p.id === entry.id ? { ...p, address: value } : p,
                                ),
                              }));
                            }}
                            error={localErrors[`primary.${String(entry.id)}.address`]}
                          />
                          <TextField
                            code
                            label={`Primary ${String(idx + 1)} port`}
                            placeholder="53"
                            inputMode="numeric"
                            value={entry.port}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                primaries: prev.primaries.map((p) =>
                                  p.id === entry.id ? { ...p, port: value } : p,
                                ),
                              }));
                            }}
                            error={localErrors[`primary.${String(entry.id)}.port`]}
                          />
                          <SelectField
                            label={`Primary ${String(idx + 1)} transport`}
                            value={entry.transport}
                            options={primaryTransportOptions}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                primaries: prev.primaries.map((p) =>
                                  p.id === entry.id
                                    ? { ...p, transport: value as PrimaryTransport }
                                    : p,
                                ),
                              }));
                            }}
                          />
                          <TextField
                            code
                            label={`Primary ${String(idx + 1)} TSIG key`}
                            placeholder="xfr.example.net"
                            value={entry.tsigKeyName}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                primaries: prev.primaries.map((p) =>
                                  p.id === entry.id ? { ...p, tsigKeyName: value } : p,
                                ),
                              }));
                            }}
                          />
                          <TextField
                            code
                            label={`Primary ${String(idx + 1)} TLS SNI`}
                            placeholder="ns1.example.net"
                            value={entry.sni}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                primaries: prev.primaries.map((p) =>
                                  p.id === entry.id ? { ...p, sni: value } : p,
                                ),
                              }));
                            }}
                          />
                          <TextField
                            code
                            label={`Primary ${String(idx + 1)} certificate SHA-256`}
                            value={entry.certSha256}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                primaries: prev.primaries.map((p) =>
                                  p.id === entry.id ? { ...p, certSha256: value } : p,
                                ),
                              }));
                            }}
                          />
                        </div>
                        <div>
                          <Button
                            small
                            aria-label={`Remove primary ${String(idx + 1)}`}
                            onPress={() => {
                              setDraft((prev) => ({
                                ...prev,
                                primaries: prev.primaries.filter((p) => p.id !== entry.id),
                              }));
                            }}
                          >
                            Remove
                          </Button>
                        </div>
                      </div>
                    ))}
                    <div>
                      <Button
                        small
                        onPress={() => {
                          setDraft((prev) => ({
                            ...prev,
                            primaries: [
                              ...prev.primaries,
                              {
                                id: nextId(),
                                address: "",
                                port: "",
                                transport: "tcp",
                                tsigKeyName: "",
                                sni: "",
                                certSha256: "",
                              },
                            ],
                          }));
                        }}
                      >
                        Add primary
                      </Button>
                    </div>
                  </div>
                </fieldset>

                <fieldset className="record">
                  <legend>Allow NOTIFY rules</legend>
                  <div className="stack">
                    {draft.allowNotify.length === 0 && (
                      <p className="muted">
                        No extra NOTIFY rules. Primaries listed above may send NOTIFY.
                      </p>
                    )}
                    {draft.allowNotify.map((rule, idx) => (
                      <div key={rule.id} className="card stack">
                        <div className="form-grid">
                          <TextAreaField
                            label={`NOTIFY rule ${String(idx + 1)} CIDRs`}
                            placeholder="192.0.2.0/24"
                            rows={2}
                            value={rule.cidrs}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                allowNotify: prev.allowNotify.map((r) =>
                                  r.id === rule.id ? { ...r, cidrs: value } : r,
                                ),
                              }));
                            }}
                            error={localErrors[`allowNotify.${String(rule.id)}.cidrs`]}
                          />
                          <TextAreaField
                            label={`NOTIFY rule ${String(idx + 1)} TSIG keys`}
                            placeholder="xfr.example.net"
                            rows={2}
                            value={rule.tsigKeys}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                allowNotify: prev.allowNotify.map((r) =>
                                  r.id === rule.id ? { ...r, tsigKeys: value } : r,
                                ),
                              }));
                            }}
                          />
                        </div>
                        <div>
                          <Button
                            small
                            aria-label={`Remove NOTIFY rule ${String(idx + 1)}`}
                            onPress={() => {
                              setDraft((prev) => ({
                                ...prev,
                                allowNotify: prev.allowNotify.filter((r) => r.id !== rule.id),
                              }));
                            }}
                          >
                            Remove
                          </Button>
                        </div>
                      </div>
                    ))}
                    <div>
                      <Button
                        small
                        onPress={() => {
                          setDraft((prev) => ({
                            ...prev,
                            allowNotify: [
                              ...prev.allowNotify,
                              { id: nextId(), cidrs: "", tsigKeys: "" },
                            ],
                          }));
                        }}
                      >
                        Add NOTIFY rule
                      </Button>
                    </div>
                  </div>
                </fieldset>

                <SelectField
                  label="ZONEMD validation"
                  value={draft.zonemdValidation}
                  options={zonemdOptions}
                  onChange={(value) => {
                    setDraft((prev) => ({
                      ...prev,
                      zonemdValidation: value as ZoneMDMode,
                    }));
                  }}
                  hint="RFC 8976 digest verification for incoming zone transfers."
                />

                <fieldset className="record">
                  <legend>DNS UPDATE forwarding</legend>
                  <div className="stack">
                    <Checkbox
                      label="Enable DNS UPDATE forwarding"
                      hint="Forward RFC 2136 UPDATE messages to the primary server."
                      checked={draft.fwdEnabled}
                      onChange={(checked) => {
                        setDraft((prev) => ({ ...prev, fwdEnabled: checked }));
                      }}
                    />
                    {draft.fwdEnabled && (
                      <>
                        <TextAreaField
                          label="Forwarding allowed CIDRs"
                          placeholder="192.0.2.0/24"
                          rows={2}
                          value={draft.fwdAllowCidrs}
                          onChange={(value) => {
                            setDraft((prev) => ({ ...prev, fwdAllowCidrs: value }));
                          }}
                          error={localErrors.fwdAllowCidrs}
                        />
                        <Checkbox
                          label="Require TSIG"
                          checked={draft.fwdRequireTsig}
                          onChange={(checked) => {
                            setDraft((prev) => ({ ...prev, fwdRequireTsig: checked }));
                          }}
                        />
                        <div className="form-grid">
                          <TextField
                            code
                            label="Target primary"
                            placeholder="192.0.2.10:53"
                            value={draft.fwdTargetPrimary}
                            onChange={(value) => {
                              setDraft((prev) => ({ ...prev, fwdTargetPrimary: value }));
                            }}
                          />
                          <SelectField
                            label="Forwarding transport"
                            value={draft.fwdTransport}
                            options={primaryTransportOptions}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                fwdTransport: value as PrimaryTransport,
                              }));
                            }}
                          />
                          <TextField
                            code
                            label="Timeout (seconds)"
                            inputMode="numeric"
                            placeholder="10"
                            value={draft.fwdTimeoutSeconds}
                            onChange={(value) => {
                              setDraft((prev) => ({ ...prev, fwdTimeoutSeconds: value }));
                            }}
                            error={localErrors.fwdTimeoutSeconds}
                          />
                        </div>
                      </>
                    )}
                  </div>
                </fieldset>

                <fieldset className="record">
                  <legend>SOA timer bounds (seconds)</legend>
                  <div className="form-grid">
                    <TextField
                      code
                      label="Minimum refresh"
                      inputMode="numeric"
                      value={draft.timers.minRefresh}
                      onChange={(value) => {
                        setDraft((prev) => ({
                          ...prev,
                          timers: { ...prev.timers, minRefresh: value, minRefreshLegacy: false },
                        }));
                      }}
                      error={localErrors["timer.minRefresh"]}
                    />
                    <TextField
                      code
                      label="Maximum refresh"
                      inputMode="numeric"
                      value={draft.timers.maxRefresh}
                      onChange={(value) => {
                        setDraft((prev) => ({
                          ...prev,
                          timers: { ...prev.timers, maxRefresh: value },
                        }));
                      }}
                      error={localErrors["timer.maxRefresh"]}
                    />
                    <TextField
                      code
                      label="Minimum retry"
                      inputMode="numeric"
                      value={draft.timers.minRetry}
                      onChange={(value) => {
                        setDraft((prev) => ({
                          ...prev,
                          timers: { ...prev.timers, minRetry: value },
                        }));
                      }}
                      error={localErrors["timer.minRetry"]}
                    />
                    <TextField
                      code
                      label="Maximum retry"
                      inputMode="numeric"
                      value={draft.timers.maxRetry}
                      onChange={(value) => {
                        setDraft((prev) => ({
                          ...prev,
                          timers: { ...prev.timers, maxRetry: value },
                        }));
                      }}
                      error={localErrors["timer.maxRetry"]}
                    />
                    <TextField
                      code
                      label="Minimum expire"
                      inputMode="numeric"
                      value={draft.timers.minExpire}
                      onChange={(value) => {
                        setDraft((prev) => ({
                          ...prev,
                          timers: { ...prev.timers, minExpire: value },
                        }));
                      }}
                      error={localErrors["timer.minExpire"]}
                    />
                    <TextField
                      code
                      label="Maximum expire"
                      inputMode="numeric"
                      value={draft.timers.maxExpire}
                      onChange={(value) => {
                        setDraft((prev) => ({
                          ...prev,
                          timers: { ...prev.timers, maxExpire: value },
                        }));
                      }}
                      error={localErrors["timer.maxExpire"]}
                    />
                  </div>
                </fieldset>

                {zone.kind === "secondary_catalog" && (
                  <fieldset className="record">
                    <legend>Catalog group profiles</legend>
                    <div className="stack">
                      {draft.groupProfiles.length === 0 && (
                        <p className="muted">
                          No group profiles configured. Provisioned member zones inherit the catalog
                          defaults above.
                        </p>
                      )}
                      {draft.groupProfiles.map((gp, idx) => (
                        <div key={gp.id} className="card stack">
                          <div className="form-grid">
                            <TextField
                              code
                              label={`Group ${String(idx + 1)} name`}
                              placeholder="eu"
                              value={gp.group}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id ? { ...item, group: value } : item,
                                  ),
                                }));
                              }}
                              error={localErrors[`group.${String(gp.id)}.group`]}
                            />
                            <SelectField
                              label={`Group ${String(idx + 1)} ZONEMD validation`}
                              value={gp.zonemdValidation}
                              options={groupZonemdOptions}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id
                                      ? { ...item, zonemdValidation: value as "" | ZoneMDMode }
                                      : item,
                                  ),
                                }));
                              }}
                            />
                          </div>
                          <TextAreaField
                            label={`Group ${String(idx + 1)} primaries`}
                            placeholder="192.0.2.20:53"
                            hint="Optional host[:port], one per line."
                            rows={2}
                            value={gp.primaries}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                groupProfiles: prev.groupProfiles.map((item) =>
                                  item.id === gp.id ? { ...item, primaries: value } : item,
                                ),
                              }));
                            }}
                            error={localErrors[`group.${String(gp.id)}.primaries`]}
                          />
                          <div className="form-grid">
                            <TextField
                              code
                              label={`Group ${String(idx + 1)} min refresh`}
                              inputMode="numeric"
                              value={gp.timers.minRefresh}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id
                                      ? {
                                          ...item,
                                          timers: {
                                            ...item.timers,
                                            minRefresh: value,
                                            minRefreshLegacy: false,
                                          },
                                        }
                                      : item,
                                  ),
                                }));
                              }}
                              error={localErrors[`group.${String(gp.id)}.minRefresh`]}
                            />
                            <TextField
                              code
                              label={`Group ${String(idx + 1)} max refresh`}
                              inputMode="numeric"
                              value={gp.timers.maxRefresh}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id
                                      ? { ...item, timers: { ...item.timers, maxRefresh: value } }
                                      : item,
                                  ),
                                }));
                              }}
                              error={localErrors[`group.${String(gp.id)}.maxRefresh`]}
                            />
                            <TextField
                              code
                              label={`Group ${String(idx + 1)} min retry`}
                              inputMode="numeric"
                              value={gp.timers.minRetry}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id
                                      ? { ...item, timers: { ...item.timers, minRetry: value } }
                                      : item,
                                  ),
                                }));
                              }}
                              error={localErrors[`group.${String(gp.id)}.minRetry`]}
                            />
                            <TextField
                              code
                              label={`Group ${String(idx + 1)} max retry`}
                              inputMode="numeric"
                              value={gp.timers.maxRetry}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id
                                      ? { ...item, timers: { ...item.timers, maxRetry: value } }
                                      : item,
                                  ),
                                }));
                              }}
                              error={localErrors[`group.${String(gp.id)}.maxRetry`]}
                            />
                            <TextField
                              code
                              label={`Group ${String(idx + 1)} min expire`}
                              inputMode="numeric"
                              value={gp.timers.minExpire}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id
                                      ? { ...item, timers: { ...item.timers, minExpire: value } }
                                      : item,
                                  ),
                                }));
                              }}
                              error={localErrors[`group.${String(gp.id)}.minExpire`]}
                            />
                            <TextField
                              code
                              label={`Group ${String(idx + 1)} max expire`}
                              inputMode="numeric"
                              value={gp.timers.maxExpire}
                              onChange={(value) => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.map((item) =>
                                    item.id === gp.id
                                      ? { ...item, timers: { ...item.timers, maxExpire: value } }
                                      : item,
                                  ),
                                }));
                              }}
                              error={localErrors[`group.${String(gp.id)}.maxExpire`]}
                            />
                          </div>
                          <div>
                            <Button
                              small
                              aria-label={`Remove group profile ${String(idx + 1)}`}
                              onPress={() => {
                                setDraft((prev) => ({
                                  ...prev,
                                  groupProfiles: prev.groupProfiles.filter(
                                    (item) => item.id !== gp.id,
                                  ),
                                }));
                              }}
                            >
                              Remove
                            </Button>
                          </div>
                        </div>
                      ))}
                      <div>
                        <Button
                          small
                          onPress={() => {
                            setDraft((prev) => ({
                              ...prev,
                              groupProfiles: [
                                ...prev.groupProfiles,
                                {
                                  id: nextId(),
                                  group: "",
                                  zonemdValidation: "",
                                  primaries: "",
                                  timers: emptyTimers(),
                                },
                              ],
                            }));
                          }}
                        >
                          Add group profile
                        </Button>
                      </div>
                    </div>
                  </fieldset>
                )}
              </>
            ) : (
              <>
                <fieldset className="record">
                  <legend>Also NOTIFY targets</legend>
                  <div className="stack">
                    {draft.alsoNotify.length === 0 && (
                      <p className="muted">No manual NOTIFY targets configured.</p>
                    )}
                    {draft.alsoNotify.map((target, idx) => (
                      <div key={target.id} className="card stack">
                        <div className="form-grid">
                          <TextField
                            code
                            label={`NOTIFY target ${String(idx + 1)} address`}
                            placeholder="198.51.100.10"
                            value={target.address}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                alsoNotify: prev.alsoNotify.map((t) =>
                                  t.id === target.id ? { ...t, address: value } : t,
                                ),
                              }));
                            }}
                            error={localErrors[`notify.${String(target.id)}.address`]}
                          />
                          <TextField
                            code
                            label={`NOTIFY target ${String(idx + 1)} port`}
                            placeholder="53"
                            inputMode="numeric"
                            value={target.port}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                alsoNotify: prev.alsoNotify.map((t) =>
                                  t.id === target.id ? { ...t, port: value } : t,
                                ),
                              }));
                            }}
                            error={localErrors[`notify.${String(target.id)}.port`]}
                          />
                          <SelectField
                            label={`NOTIFY target ${String(idx + 1)} transport`}
                            value={target.transport}
                            options={notifyTransportOptions}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                alsoNotify: prev.alsoNotify.map((t) =>
                                  t.id === target.id
                                    ? { ...t, transport: value as NotifyTransport }
                                    : t,
                                ),
                              }));
                            }}
                          />
                          <TextField
                            code
                            label={`NOTIFY target ${String(idx + 1)} TSIG key`}
                            placeholder="xfr.example.net"
                            value={target.tsigKeyName}
                            onChange={(value) => {
                              setDraft((prev) => ({
                                ...prev,
                                alsoNotify: prev.alsoNotify.map((t) =>
                                  t.id === target.id ? { ...t, tsigKeyName: value } : t,
                                ),
                              }));
                            }}
                          />
                        </div>
                        <div>
                          <Button
                            small
                            aria-label={`Remove NOTIFY target ${String(idx + 1)}`}
                            onPress={() => {
                              setDraft((prev) => ({
                                ...prev,
                                alsoNotify: prev.alsoNotify.filter((t) => t.id !== target.id),
                              }));
                            }}
                          >
                            Remove
                          </Button>
                        </div>
                      </div>
                    ))}
                    <div>
                      <Button
                        small
                        onPress={() => {
                          setDraft((prev) => ({
                            ...prev,
                            alsoNotify: [
                              ...prev.alsoNotify,
                              {
                                id: nextId(),
                                address: "",
                                port: "",
                                transport: "udp",
                                tsigKeyName: "",
                              },
                            ],
                          }));
                        }}
                      >
                        Add NOTIFY target
                      </Button>
                    </div>
                  </div>
                </fieldset>
                <Checkbox
                  label="Notify zone NS records"
                  hint="Send DNS NOTIFY automatically to name servers listed in apex NS records."
                  checked={draft.notifyZoneNs}
                  onChange={(checked) => {
                    setDraft((prev) => ({ ...prev, notifyZoneNs: checked }));
                  }}
                />
              </>
            )}

            <fieldset className="record">
              <legend>Allow transfer rules</legend>
              <div className="stack">
                {draft.allowTransfer.length === 0 && (
                  <p className="muted">
                    Outbound AXFR/IXFR/XoT/XoQ transfers are refused until at least one rule is
                    added.
                  </p>
                )}
                {draft.allowTransfer.map((rule, idx) => (
                  <div key={rule.id} className="card stack">
                    <div className="form-grid">
                      <TextAreaField
                        label={`Transfer rule ${String(idx + 1)} CIDRs`}
                        placeholder="198.51.100.0/24"
                        rows={2}
                        value={rule.cidrs}
                        onChange={(value) => {
                          setDraft((prev) => ({
                            ...prev,
                            allowTransfer: prev.allowTransfer.map((r) =>
                              r.id === rule.id ? { ...r, cidrs: value } : r,
                            ),
                          }));
                        }}
                        error={localErrors[`xfr.${String(rule.id)}.cidrs`]}
                      />
                      <TextAreaField
                        label={`Transfer rule ${String(idx + 1)} TSIG keys`}
                        placeholder="xfr.example.net"
                        rows={2}
                        value={rule.tsigKeys}
                        onChange={(value) => {
                          setDraft((prev) => ({
                            ...prev,
                            allowTransfer: prev.allowTransfer.map((r) =>
                              r.id === rule.id ? { ...r, tsigKeys: value } : r,
                            ),
                          }));
                        }}
                      />
                      <TextField
                        code
                        label={`Transfer rule ${String(idx + 1)} view`}
                        placeholder="Default view"
                        value={rule.view}
                        onChange={(value) => {
                          setDraft((prev) => ({
                            ...prev,
                            allowTransfer: prev.allowTransfer.map((r) =>
                              r.id === rule.id ? { ...r, view: value } : r,
                            ),
                          }));
                        }}
                      />
                    </div>
                    <div className="row">
                      <Checkbox
                        label={`Rule ${String(idx + 1)} TCP`}
                        checked={rule.tcp}
                        onChange={(checked) => {
                          setDraft((prev) => ({
                            ...prev,
                            allowTransfer: prev.allowTransfer.map((r) =>
                              r.id === rule.id ? { ...r, tcp: checked } : r,
                            ),
                          }));
                        }}
                      />
                      <Checkbox
                        label={`Rule ${String(idx + 1)} XoT`}
                        checked={rule.xot}
                        onChange={(checked) => {
                          setDraft((prev) => ({
                            ...prev,
                            allowTransfer: prev.allowTransfer.map((r) =>
                              r.id === rule.id ? { ...r, xot: checked } : r,
                            ),
                          }));
                        }}
                      />
                      <Checkbox
                        label={`Rule ${String(idx + 1)} XoQ`}
                        checked={rule.xoq}
                        onChange={(checked) => {
                          setDraft((prev) => ({
                            ...prev,
                            allowTransfer: prev.allowTransfer.map((r) =>
                              r.id === rule.id ? { ...r, xoq: checked } : r,
                            ),
                          }));
                        }}
                      />
                    </div>
                    <div>
                      <Button
                        small
                        aria-label={`Remove transfer rule ${String(idx + 1)}`}
                        onPress={() => {
                          setDraft((prev) => ({
                            ...prev,
                            allowTransfer: prev.allowTransfer.filter((r) => r.id !== rule.id),
                          }));
                        }}
                      >
                        Remove
                      </Button>
                    </div>
                  </div>
                ))}
                <div>
                  <Button
                    small
                    onPress={() => {
                      setDraft((prev) => ({
                        ...prev,
                        allowTransfer: [
                          ...prev.allowTransfer,
                          {
                            id: nextId(),
                            cidrs: "",
                            tsigKeys: "",
                            tcp: true,
                            xot: false,
                            xoq: false,
                            view: "",
                          },
                        ],
                      }));
                    }}
                  >
                    Add transfer rule
                  </Button>
                </div>
              </div>
            </fieldset>

            <ChangeError
              title="Could not save transfer configuration"
              change={saveTransfer}
              advice="Read the zone before you try again."
              onRead={() => {
                const conflict = currentZone(saveTransfer.error);
                saveTransfer.settle();
                if (conflict !== undefined) {
                  replace(conflict);
                } else {
                  reload();
                }
                statusResource.reload();
              }}
            >
              {transferConflict !== undefined && (
                <dl className="facts">
                  <div>
                    <dt>Current configuration</dt>
                    <dd>{summarizeConfig(transferConflict.transfer)}</dd>
                  </div>
                  {submittedSummary !== undefined && (
                    <div>
                      <dt>Submitted configuration</dt>
                      <dd>{submittedSummary}</dd>
                    </div>
                  )}
                </dl>
              )}
            </ChangeError>

            {serverTransferChanged && transferConflict === undefined && (
              <Notice tone="info" title="Current transfer configuration read from the server">
                <p>Current configuration on the server: {summarizeConfig(zone.transfer)}.</p>
                <p>
                  Your unsaved changes are kept above. Review them and save again, or reset the form
                  to the server values.
                </p>
                <Button
                  small
                  onPress={() => {
                    syncFromZone(zone);
                  }}
                >
                  Reset form to server values
                </Button>
              </Notice>
            )}

            <div>
              <Button type="submit" look="primary" isPending={saveTransfer.pending}>
                Save transfer configuration
              </Button>
            </div>
          </form>
        )}
      </section>

      {isCatalog &&
        (hasDefaultView ? (
          <CatalogMembersSection
            key={keyOf(zone.name)}
            zone={zone}
            canManage={canManageCatalog}
            onChanged={() => {
              reload();
              statusResource.reload();
            }}
          />
        ) : (
          <section aria-labelledby="catalog-members">
            <h2 id="catalog-members">Catalog members</h2>
            <Notice tone="info" title="Default view access required">
              <p>
                Viewing or managing catalog members requires access to the zone&apos;s default view.
              </p>
            </Notice>
          </section>
        ))}
    </div>
  );
}

function TransferReadOnlySummary({
  kind,
  config,
}: {
  kind: ZoneKind;
  config: ZoneTransferConfig | null;
}) {
  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  return (
    <dl className="pairs">
      <div>
        <dt>Allow transfer rules</dt>
        <dd>{config?.allow_transfer?.length ?? 0}</dd>
      </div>
      {!isSecondary && (
        <>
          <div>
            <dt>Also NOTIFY targets</dt>
            <dd>
              {config?.also_notify && config.also_notify.length > 0 ? (
                <ul className="code-list">
                  {config.also_notify.map((t, idx) => (
                    <li key={`${keyOf(t.address)}-${String(idx)}`}>
                      <Data value={t.address} />
                      {t.port !== undefined ? `:${String(t.port)}` : ""} ({t.transport ?? "udp"})
                    </li>
                  ))}
                </ul>
              ) : (
                "None"
              )}
            </dd>
          </div>
          <div>
            <dt>Notify zone NS</dt>
            <dd>{config?.notify_zone_ns ? "On" : "Off"}</dd>
          </div>
        </>
      )}
      {isSecondary && (
        <>
          <div>
            <dt>Primary servers</dt>
            <dd>
              {config?.primaries && config.primaries.length > 0 ? (
                <ul className="code-list">
                  {config.primaries.map((p, idx) => (
                    <li key={`${keyOf(p.address)}-${String(idx)}`}>
                      <Data value={p.address} />
                      {p.port !== undefined ? `:${String(p.port)}` : ""} ({p.transport ?? "tcp"})
                    </li>
                  ))}
                </ul>
              ) : (
                "None"
              )}
            </dd>
          </div>
          <div>
            <dt>Allow NOTIFY rules</dt>
            <dd>{config?.allow_notify?.length ?? 0}</dd>
          </div>
          <div>
            <dt>ZONEMD validation</dt>
            <dd>{config?.zonemd_validation ?? "disabled"}</dd>
          </div>
          <div>
            <dt>UPDATE forwarding</dt>
            <dd>{config?.update_forwarding?.enabled ? "Enabled" : "Disabled"}</dd>
          </div>
          <div>
            <dt>SOA timer bounds</dt>
            <dd className="code">
              refresh {effectiveMinRefresh(config) ?? 0}–{config?.max_refresh ?? 0}s, retry{" "}
              {config?.min_retry ?? 0}–{config?.max_retry ?? 0}s, expire {config?.min_expire ?? 0}–
              {config?.max_expire ?? 0}s
            </dd>
          </div>
          {kind === "secondary_catalog" && (
            <div>
              <dt>Group profiles</dt>
              <dd>{config?.group_profiles?.length ?? 0}</dd>
            </div>
          )}
        </>
      )}
    </dl>
  );
}

interface CatalogMembersSectionProps {
  zone: Zone;
  canManage: boolean;
  onChanged: () => void;
}

const emptyCooRead = {};

function CatalogMembersSection({ zone, canManage, onChanged }: CatalogMembersSectionProps) {
  const notify = useNotify();
  const { replace } = useZone();
  const membersResource = useResource(`catalog-members/${keyOf(zone.name)}`, (signal) =>
    api.catalogMembers(zone.name, signal),
  );
  const [memberZone, setMemberZone] = useState("");
  const [group, setGroup] = useState("");
  const [uniqueId, setUniqueId] = useState("");
  const [localError, setLocalError] = useState<string>();
  const [removing, setRemoving] = useState<CatalogMember>();

  const serverCoo =
    membersResource.data === undefined ? undefined : exact(membersResource.data.coo);
  const cooEdits = useEdits({ coo: serverCoo ?? "" }, membersResource.data ?? emptyCooRead);
  const cooInput = cooEdits.values.coo;

  const addMember = useAction(async () => {
    const cleanZone = memberZone.trim();
    const cleanGroup = group.trim();
    const cleanUid = uniqueId.trim();
    const cleanCoo = cooInput.trim();
    const cooChanged = serverCoo !== undefined && cleanCoo !== serverCoo;
    if (cooChanged) cooEdits.start();
    let updated: CatalogMembers;
    try {
      updated = await api.addCatalogMember(zone, {
        zone: cleanZone,
        ...(cleanGroup !== "" ? { group: cleanGroup } : {}),
        ...(cleanUid !== "" ? { unique_id: cleanUid } : {}),
        ...(cooChanged ? { coo: cleanCoo === "" ? null : cleanCoo } : {}),
      });
    } catch (error) {
      if (cooChanged) cooEdits.fail(mayBeDone(error));
      throw error;
    }
    membersResource.replace(updated);
    if (cooChanged) cooEdits.settle({ coo: cleanCoo }, { coo: exact(updated.coo) });
    try {
      replace(await api.zone(zone.name, new AbortController().signal));
    } catch {
      onChanged();
    }
    setMemberZone("");
    setGroup("");
    setUniqueId("");
    notify(
      <>
        Catalog member <Data value={cleanZone} /> saved.
      </>,
    );
    onChanged();
  });

  const updateCoo = useAction(async () => {
    const first = membersResource.data?.items[0];
    if (first === undefined) return;
    const cleanCoo = cooInput.trim();
    cooEdits.start();
    let updated: CatalogMembers;
    try {
      updated = await api.addCatalogMember(zone, {
        zone: raw(first.zone),
        ...(first.group !== undefined && exact(first.group) !== ""
          ? { group: raw(first.group) }
          : {}),
        unique_id: raw(first.unique_id),
        coo: cleanCoo === "" ? null : cleanCoo,
      });
    } catch (error) {
      cooEdits.fail(mayBeDone(error));
      throw error;
    }
    membersResource.replace(updated);
    cooEdits.settle({ coo: cleanCoo }, { coo: exact(updated.coo) });
    try {
      replace(await api.zone(zone.name, new AbortController().signal));
    } catch {
      onChanged();
    }
    notify(
      cleanCoo === ""
        ? "Catalog Change of Ownership cleared."
        : "Catalog Change of Ownership updated.",
    );
    onChanged();
  });

  const handleConflictRead = (error: unknown, settle: () => void) => {
    const conflict = currentZone(error);
    settle();
    if (conflict !== undefined) replace(conflict);
    else onChanged();
    membersResource.reload();
  };

  return (
    <section aria-labelledby="catalog-members" className="stack">
      <h2 id="catalog-members">Catalog members</h2>
      <ResourceView what="catalog members" resource={membersResource}>
        {(data) => (
          <div className="stack">
            <dl className="facts">
              <div>
                <dt>Change of Ownership (COO)</dt>
                <dd className="code">
                  {exact(data.coo) === "" ? "None" : <Data value={data.coo} />}
                </dd>
              </div>
              <div>
                <dt>Members</dt>
                <dd className="code">{data.items.length}</dd>
              </div>
            </dl>

            {data.items.length === 0 ? (
              <div className="empty">
                <p>This catalog zone has no member zones.</p>
              </div>
            ) : (
              <Table
                label="Catalog members"
                columns={["Unique ID", "Member zone", "Group", ...(canManage ? ["Actions"] : [])]}
              >
                {data.items.map((member) => (
                  <Row key={keyOf(member.unique_id, member.zone)}>
                    <HeaderCell className="code">
                      <Data value={member.unique_id} />
                    </HeaderCell>
                    <Cell label="Member zone" className="code">
                      <Data value={member.zone} />
                    </Cell>
                    <Cell label="Group" className="code">
                      {member.group === undefined || exact(member.group) === "" ? (
                        <span className="muted">None</span>
                      ) : (
                        <Data value={member.group} />
                      )}
                    </Cell>
                    {canManage && (
                      <Cell className="cell-actions">
                        <Button
                          small
                          aria-label={`Remove member ${plain(member.zone)}`}
                          onPress={() => {
                            setRemoving(member);
                          }}
                        >
                          Remove
                        </Button>
                      </Cell>
                    )}
                  </Row>
                ))}
              </Table>
            )}

            {canManage && (
              <div className="stack form-narrow">
                <form
                  noValidate
                  className="stack"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const trimmed = memberZone.trim();
                    const err = trimmed === "" ? "Enter a member zone name." : nameError(trimmed);
                    setLocalError(err);
                    addMember.clear();
                    if (err === undefined) addMember.run();
                  }}
                >
                  <h3>Add or update member</h3>
                  <div className="form-grid">
                    <TextField
                      code
                      label="Member zone"
                      placeholder="member.example.net"
                      value={memberZone}
                      onChange={(value) => {
                        setMemberZone(value);
                        if (localError !== undefined) setLocalError(undefined);
                      }}
                      error={localError ?? fieldError(addMember.error, "zone")}
                    />
                    <TextField
                      code
                      label="Group"
                      placeholder="eu"
                      value={group}
                      onChange={setGroup}
                      error={fieldError(addMember.error, "group")}
                    />
                    <TextField
                      code
                      label="Unique ID"
                      placeholder="Optional"
                      value={uniqueId}
                      onChange={setUniqueId}
                      error={fieldError(addMember.error, "unique_id")}
                    />
                  </div>
                  <TextField
                    code
                    label="Change of Ownership (COO)"
                    placeholder="new-catalog.example.net"
                    hint={
                      cooEdits.isDisputed("coo") ? (
                        <>
                          Current value on the server:{" "}
                          {exact(data.coo) === "" ? "None" : <Data value={data.coo} />}
                        </>
                      ) : (
                        "Optional target catalog zone for RFC 9432 Change of Ownership. Clear to remove."
                      )
                    }
                    value={cooInput}
                    onChange={(value) => {
                      cooEdits.set("coo", value);
                    }}
                    error={fieldError(addMember.error, "coo") ?? fieldError(updateCoo.error, "coo")}
                  />
                  <ChangeError
                    title="Could not update catalog members"
                    change={addMember}
                    known={
                      fieldError(addMember.error, "zone") !== undefined ||
                      fieldError(addMember.error, "group") !== undefined ||
                      fieldError(addMember.error, "unique_id") !== undefined ||
                      fieldError(addMember.error, "coo") !== undefined
                    }
                    advice="Read the catalog zone before trying again."
                    onRead={() => {
                      handleConflictRead(addMember.error, addMember.settle);
                    }}
                  />
                  <ChangeError
                    title="Could not update Change of Ownership"
                    change={updateCoo}
                    known={fieldError(updateCoo.error, "coo") !== undefined}
                    advice="Read the catalog zone before trying again."
                    onRead={() => {
                      handleConflictRead(updateCoo.error, updateCoo.settle);
                    }}
                  />
                  <div className="row">
                    <Button type="submit" look="primary" isPending={addMember.pending}>
                      Add member
                    </Button>
                    {data.items.length > 0 && (
                      <Button isPending={updateCoo.pending} onPress={updateCoo.run}>
                        Update COO
                      </Button>
                    )}
                  </div>
                </form>
              </div>
            )}
          </div>
        )}
      </ResourceView>

      {removing && (
        <ConfirmDialog
          title="Remove catalog member"
          action="Remove member"
          failure="Could not remove catalog member"
          allowed={canManage}
          onClose={() => {
            setRemoving(undefined);
          }}
          onRead={() => {
            onChanged();
            membersResource.reload();
          }}
          onConfirm={async () => {
            const removedZone = removing.zone;
            await api.deleteCatalogMember(zone, removedZone);
            setRemoving(undefined);
            try {
              replace(await api.zone(zone.name, new AbortController().signal));
            } catch {
              // Reload below will refresh zone version if this fails.
            }
            notify(
              <>
                Catalog member <Data value={removedZone} /> removed.
              </>,
            );
            onChanged();
            membersResource.reload();
          }}
        >
          <p>
            Remove{" "}
            <code>
              <Data value={removing.zone} />
            </code>{" "}
            from catalog{" "}
            <code>
              <Data value={zone.name} />
            </code>
            ? Secondary consumers subscribed to this catalog will unprovision this member zone.
          </p>
        </ConfirmDialog>
      )}
    </section>
  );
}
