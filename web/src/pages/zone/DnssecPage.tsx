import { useState, type ReactNode } from "react";
import { api, ApiError, mayBeDone } from "../../api/client";
import { isProblem } from "../../api/problem";
import type { Denial, Dnssec, DnssecAction, DnssecKey, DsRecord, Zone } from "../../api/types";
import { useResource } from "../../hooks/useResource";
import { ResourceView } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { CopyButton } from "../../ui/CopyButton";
import { Checkbox, Radios, SelectField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { joined, keyOf, type Untrusted } from "../../untrusted";
import {
  dnssecAlgorithmLabels,
  DnssecExportDialog,
  DnssecImportDialog,
  PrivateStatusBadge,
} from "../keys/DnssecKeyDialogs";
import { useZone } from "./context";
import { GenerateWarningsNotice } from "./GeneratePage";

const steps = [
  "The new key is published, and the zone is signed by both keys.",
  "Resolvers forget the old answers: the longest TTL of the zone goes by.",
  "You replace the DS at the registrar and confirm it here.",
  "Resolvers forget the old DS: its TTL goes by.",
  "The old key and its signatures are removed.",
];

const denials = [
  {
    value: "nsec3",
    label: "NSEC3",
    hint: "Default. Makes it harder to list every name of the zone.",
  },
  { value: "nsec", label: "NSEC", hint: "Smaller answers. Anybody can list every name." },
] as const;

const algorithms = [
  { value: "13", label: "13 — ECDSA P-256 / SHA-256 (default)" },
  { value: "14", label: "14 — ECDSA P-384 / SHA-384" },
  { value: "15", label: "15 — Ed25519" },
  { value: "16", label: "16 — Ed448" },
  { value: "8", label: "8 — RSA / SHA-256" },
  { value: "10", label: "10 — RSA / SHA-512" },
];

const rsaKeyBits = [
  { value: "2048", label: "2048 bits (default)" },
  { value: "3072", label: "3072 bits" },
  { value: "4096", label: "4096 bits" },
];

const algorithmLabels: Record<number, string> = {
  8: "RSA/SHA-256",
  10: "RSA/SHA-512",
  13: "ECDSA P-256/SHA-256",
  14: "ECDSA P-384/SHA-384",
  15: "Ed25519",
  16: "Ed448",
};

const digestTypeLabels: Record<number, string> = {
  2: "SHA-256",
  4: "SHA-384",
};

const dsTtls = [
  { value: "3600", label: "1 hour" },
  { value: "21600", label: "6 hours" },
  { value: "86400", label: "24 hours" },
  { value: "172800", label: "48 hours" },
];

interface Question {
  action: DnssecAction;
  title: string;
  button: string;
  done: string;
  look: "danger" | "primary";
  /** Extra field the action needs. */
  asks?: "denial" | "ds_ttl" | "enable" | "roll";
  body: ReactNode;
}

const keyStates: Record<DnssecKey["state"], string> = {
  active: "In use",
  incoming: "New",
  outgoing: "Being replaced",
  spare: "Not in use",
};

const cleanupActions = new Set<DnssecAction>(["disable", "cancel", "confirm-ds-removed"]);

/** State of the signatures of a zone, DS for the registrar and the guided processes. */
export function DnssecPage() {
  const { zone, canManageDnssec, reload } = useZone();
  const isPrimary = zone.kind === "primary";
  const notify = useNotify();
  const resource = useResource(`dnssec/${keyOf(zone.name)}`, (signal) =>
    api.dnssec(zone.name, signal),
  );
  const [question, setQuestion] = useState<Question>();
  const [denial, setDenial] = useState<Denial>("nsec3");
  const [algorithm, setAlgorithm] = useState("13");
  const [keyBits, setKeyBits] = useState("2048");
  const [dsTtl, setDsTtl] = useState("86400");
  const [secretMissing, setSecretMissing] = useState(false);
  const [lostPrivate, setLostPrivate] = useState(false);
  const [importing, setImporting] = useState(false);
  const [exportingKey, setExportingKey] = useState<DnssecKey>();

  const ask = (next: Question) => {
    setDenial(resource.data?.denial === "nsec3" && next.action === "set-denial" ? "nsec" : "nsec3");
    const activeAlg = resource.data?.keys[0]?.algorithm;
    setAlgorithm(next.action === "roll-key" && activeAlg !== undefined ? String(activeAlg) : "13");
    const activeBits = resource.data?.keys[0]?.key_bits;
    setKeyBits(
      next.action === "roll-key" &&
        (activeAlg === 8 || activeAlg === 10) &&
        activeBits !== undefined
        ? String(activeBits)
        : "2048",
    );
    setDsTtl("86400");
    setSecretMissing(false);
    setLostPrivate(false);
    setQuestion(next);
  };

  return (
    <ResourceView what="the DNSSEC state" resource={resource}>
      {(state) => {
        const visibleActions = isPrimary
          ? state.allowed_actions
          : state.state === "unsigned"
            ? []
            : state.allowed_actions.filter((action) => cleanupActions.has(action));
        const canImport =
          canManageDnssec && isPrimary && (state.state === "unsigned" || state.state === "active");
        const canAct = canManageDnssec && (visibleActions.length > 0 || canImport);
        const canConfirm =
          question !== undefined &&
          canManageDnssec &&
          (isPrimary || (state.state !== "unsigned" && cleanupActions.has(question.action)));
        const dynamicDnssecWarnings = (zone.generate_warnings ?? []).filter(
          (w) => w.code === "generate_dnssec_rsa" || w.code === "generate_dnssec_nsec3_white_lies",
        );
        const hasDynamicSynthesis =
          Boolean(zone.auto_ptr?.enabled) || (zone.generate_rule_count ?? 0) > 0;
        return (
          <div className="stack-wide">
            <StateNotice state={state} kind={zone.kind} />
            {isPrimary && hasDynamicSynthesis && (
              <Notice tone="info" title="Dynamic synthesis with on-the-fly DNSSEC (RFC 4470)">
                <p>
                  This zone uses dynamic <code>$GENERATE</code> rules or <code>Auto-PTR</code>. When
                  DNSSEC is active, explicit records stay pre-signed while synthesized answers are
                  signed on the fly and negative responses use RFC 4470 minimally covering NSEC
                  (White Lies). ECDSA P-256 (13) or Ed25519 (15) is recommended over RSA.
                </p>
              </Notice>
            )}
            <GenerateWarningsNotice
              warnings={dynamicDnssecWarnings}
              title="Dynamic DNSSEC warnings"
            />
            {state.warnings.length > 0 && (
              <Notice tone="warning" title={state.warnings.length === 1 ? "Warning" : "Warnings"}>
                {state.warnings.map((warning, i) => (
                  <p key={i}>
                    <Data sentence value={warning.detail} />
                  </p>
                ))}
              </Notice>
            )}
            {canAct && (
              <Actions
                state={{ ...state, allowed_actions: visibleActions }}
                onAsk={ask}
                onImport={
                  canImport
                    ? () => {
                        setImporting(true);
                      }
                    : undefined
                }
              />
            )}
            {state.state === "rolling" && <Steps state={state} />}
            {state.ds.length > 0 && <DsSection state={state} zone={zone.name} />}
            {state.keys.length > 0 && (
              <section aria-labelledby="keys">
                <h2 id="keys">Keys</h2>
                <Table
                  label="Keys"
                  columns={[
                    "Key tag",
                    "Algorithm",
                    "State",
                    "Private key",
                    "Created",
                    "DNSKEY data",
                    ...(canManageDnssec ? ["Actions"] : []),
                  ]}
                >
                  {state.keys.map((key) => (
                    <Row key={`${String(key.key_tag)}-${key.dnskey}`}>
                      <HeaderCell className="code">{key.key_tag}</HeaderCell>
                      <Cell label="Algorithm">
                        {key.algorithm !== undefined ? (
                          <>
                            {key.algorithm} ({dnssecAlgorithmLabels[key.algorithm] ?? "Unknown"})
                            {key.key_bits !== undefined && (
                              <>
                                {" "}
                                <span className="muted">{key.key_bits} bits</span>
                              </>
                            )}
                          </>
                        ) : (
                          "—"
                        )}
                      </Cell>
                      <Cell label="State">{keyStates[key.state]}</Cell>
                      <Cell label="Private key">
                        <PrivateStatusBadge status={key.private_status} />
                      </Cell>
                      <Cell label="Created">
                        <Time value={key.created_at} />
                      </Cell>
                      <Cell label="DNSKEY data">
                        <code>
                          <Data value={key.dnskey} />
                        </code>{" "}
                        <CopyButton
                          what={`DNSKEY data of the key ${String(key.key_tag)}`}
                          text={key.dnskey}
                        />
                      </Cell>
                      {canManageDnssec && (
                        <Cell className="cell-actions">
                          {(key.private_status ?? "present") === "present" && (
                            <Button
                              small
                              aria-label={`Export private key ${String(key.key_tag)}`}
                              onPress={() => {
                                setExportingKey(key);
                              }}
                            >
                              Export private key
                            </Button>
                          )}
                        </Cell>
                      )}
                    </Row>
                  ))}
                </Table>
                <p className="muted">
                  Proof that a name does not exist: {state.denial === "nsec" ? "NSEC" : "NSEC3"}
                  {state.next_denial !== null &&
                    `, until ${state.next_denial === "nsec" ? "NSEC" : "NSEC3"} is ready`}
                  . Some registrars ask for the DNSKEY data of a key instead of the DS.
                </p>
              </section>
            )}
            {importing && (
              <DnssecImportDialog
                zone={zone.name}
                dnssecVersion={state.version}
                dnssecState={state.state}
                onImported={(next) => {
                  setImporting(false);
                  resource.replace(next);
                  reload();
                  notify(
                    next.state === "active"
                      ? "DNSSEC key imported and activated."
                      : next.state === "rolling"
                        ? "DNSSEC rollover key imported."
                        : "DNSSEC key imported. Now add the DS at the registrar.",
                  );
                }}
                onClose={() => {
                  setImporting(false);
                }}
                onRead={() => {
                  resource.reload();
                  reload();
                }}
              />
            )}
            {exportingKey !== undefined && (
              <DnssecExportDialog
                zone={zone.name}
                keyId={exportingKey.id}
                keyTag={exportingKey.key_tag}
                onClose={() => {
                  setExportingKey(undefined);
                }}
              />
            )}
            {question && (
              <ConfirmDialog
                title={question.title}
                action={lostPrivate ? "Proceed without the private key" : question.button}
                failure="Could not change DNSSEC"
                look={lostPrivate ? "danger" : question.look}
                allowed={canConfirm}
                onClose={() => {
                  setQuestion(undefined);
                  setSecretMissing(false);
                  setLostPrivate(false);
                }}
                onRead={() => {
                  resource.reload();
                  reload();
                }}
                onConfirm={async () => {
                  const canRecover =
                    question.action === "confirm-ds" || question.action === "confirm-ds-removed";
                  let next;
                  try {
                    const isRsa = algorithm === "8" || algorithm === "10";
                    const algNum = Number(algorithm) as 8 | 10 | 13 | 14 | 15 | 16;
                    const bitsNum = Number(keyBits) as 2048 | 3072 | 4096;
                    next = await api.dnssecAction(zone.name, question.action, state.version, {
                      ...(question.asks === "denial" || question.asks === "enable"
                        ? { denial }
                        : {}),
                      ...(question.asks === "enable" && algNum !== 13 ? { algorithm: algNum } : {}),
                      ...(question.asks === "roll" &&
                      state.keys[0]?.algorithm !== undefined &&
                      algNum !== state.keys[0].algorithm
                        ? { algorithm: algNum }
                        : {}),
                      ...((question.asks === "enable" || question.asks === "roll") && isRsa
                        ? { algorithm: algNum, key_bits: bitsNum }
                        : {}),
                      ...(question.asks === "ds_ttl" ? { ds_ttl: Number(dsTtl) } : {}),
                      ...(canRecover && lostPrivate ? { lost_private: true } : {}),
                    });
                  } catch (error) {
                    if (
                      canRecover &&
                      error instanceof ApiError &&
                      isProblem(error.problem, "secret_missing")
                    ) {
                      setSecretMissing(true);
                    }
                    if (mayBeDone(error)) resource.drop();
                    throw error;
                  }
                  resource.replace(next);
                  reload();
                  setQuestion(undefined);
                  setSecretMissing(false);
                  setLostPrivate(false);
                  notify(
                    question.action === "enable" && next.next_step !== "publish_ds"
                      ? "The zone is signed. The DS appears after the waiting period."
                      : question.done,
                  );
                }}
              >
                {question.body}
                {(question.asks === "denial" || question.asks === "enable") && (
                  <>
                    {state.warnings
                      .filter((warning) => warning.field === "denial")
                      .map((warning, i) => (
                        <Notice key={i} tone="warning">
                          <p>
                            <Data sentence value={warning.detail} />
                          </p>
                        </Notice>
                      ))}
                    <Radios
                      legend="Proof that a name does not exist"
                      value={denial}
                      options={denials}
                      onChange={(value) => {
                        setDenial(value as Denial);
                      }}
                    />
                  </>
                )}
                {(question.asks === "enable" || question.asks === "roll") && (
                  <>
                    <SelectField
                      label="Algorithm"
                      value={algorithm}
                      options={algorithms}
                      onChange={setAlgorithm}
                    />
                    {(algorithm === "8" || algorithm === "10") && (
                      <SelectField
                        label="RSA key size"
                        value={keyBits}
                        options={rsaKeyBits}
                        onChange={setKeyBits}
                      />
                    )}
                  </>
                )}
                {question.asks === "ds_ttl" && (
                  <SelectField
                    label="TTL of the DS in the parent zone"
                    hint="If you do not know it, keep 24 hours."
                    value={dsTtl}
                    options={dsTtls}
                    onChange={setDsTtl}
                  />
                )}
                {secretMissing && canConfirm && (
                  <div className="stack">
                    <Notice tone="warning" title="Private key permanently lost?">
                      <p>
                        {question.action === "confirm-ds"
                          ? "Wait if another server still has the key. Only if the private key is permanently lost in every server and the registrar already has the DS shown on this page, you can proceed without waiting for it. Otherwise validating resolvers will refuse the zone."
                          : "Wait if another server still has the key. Only if the private key is permanently lost in every server and no DS remains at the registrar, you can proceed without waiting for it. Otherwise validating resolvers will refuse the zone."}
                      </p>
                    </Notice>
                    <Checkbox
                      label={
                        question.action === "confirm-ds"
                          ? "The private key is permanently lost in every server, and the DS is already updated at the registrar"
                          : "The private key is permanently lost in every server, and no DS remains at the registrar"
                      }
                      checked={lostPrivate}
                      onChange={setLostPrivate}
                    />
                  </div>
                )}
              </ConfirmDialog>
            )}
          </div>
        );
      }}
    </ResourceView>
  );
}

function StateNotice({ state, kind }: { state: Dnssec; kind: Zone["kind"] }) {
  if (kind !== "primary" && state.state === "unsigned") {
    return (
      <Notice tone="info" title="Local DNSSEC signing does not apply to this zone">
        <p>
          {kind === "catalog"
            ? "Catalog zones do not use local DNSSEC signing (RFC 9432)."
            : "Secondary zones serve transferred records verbatim and do not sign locally."}
        </p>
      </Notice>
    );
  }
  switch (state.state) {
    case "unsigned":
      return (
        <Notice tone="info" title="This zone is not signed">
          <p>Resolvers cannot check that its answers were not changed on the way.</p>
        </Notice>
      );
    case "awaiting_ds":
      return state.next_step === "publish_ds" ? (
        <Notice tone="warning" title="Signed, waiting for the DS at the registrar">
          <p>
            Add the DS below at the registrar of the domain, and then confirm it here. Until then
            resolvers treat the zone as unsigned.
          </p>
        </Notice>
      ) : (
        <Notice tone="info" title="Signed, waiting before showing the DS">
          {state.wait_until !== null ? (
            <p>
              The DS will appear after <Time value={state.wait_until} />, once resolvers have
              forgotten unsigned answers. Adding a DS earlier would make the domain unreachable.
            </p>
          ) : (
            <p>The zone is still being signed. The waiting period begins when that ends.</p>
          )}
        </Notice>
      );
    case "active":
      return (
        <Notice tone="ok" title="Signed, and the DS is confirmed">
          <p>Signatures renew themselves.</p>
        </Notice>
      );
    case "rolling":
      return (
        <Notice tone="info" title={`Changing the key: step ${String(stepOf(state))} of 5`}>
          {state.next_step === "replace_ds" ? (
            <p>Replace the DS at the registrar with the new one, and then confirm it here.</p>
          ) : state.wait_until !== null ? (
            <p>
              Nothing to do until <Time value={state.wait_until} />. This step cannot be shortened.
            </p>
          ) : (
            <p>The zone is still being signed. The waiting period begins when that ends.</p>
          )}
        </Notice>
      );
    case "disabling":
      return (
        <Notice tone="warning" title="Turning DNSSEC off">
          {state.next_step === "remove_ds" ? (
            <p>
              Remove the DS at the registrar, and then confirm it here. The zone stays signed:
              without its signatures, a DS left there makes the domain unreachable.
            </p>
          ) : state.wait_until !== null ? (
            <p>
              The signatures are removed after <Time value={state.wait_until} />, when resolvers
              have forgotten the DS.
            </p>
          ) : (
            <p>The zone is still being signed. The waiting period begins when that ends.</p>
          )}
        </Notice>
      );
  }
}

const questions = {
  enable: {
    action: "enable",
    title: "Turn DNSSEC on",
    button: "Sign the zone",
    done: "The zone is signed. Now add the DS at the registrar.",
    look: "primary",
    asks: "enable",
    body: <p>A key is created for this zone, and every server signs its answers with it.</p>,
  },
  confirmDs: {
    action: "confirm-ds",
    title: "Confirm the DS",
    button: "The DS is published",
    done: "DS confirmed.",
    look: "primary",
    body: <p>Confirm only after the registrar shows the DS of this page.</p>,
  },
  confirmNewDs: {
    action: "confirm-ds",
    title: "Confirm the new DS",
    button: "The new DS is published",
    done: "New DS confirmed. The old key leaves after the wait.",
    look: "primary",
    asks: "ds_ttl",
    body: (
      <p>
        Confirm only after the registrar shows the new DS and no longer the old one. After this step
        the change cannot be cancelled.
      </p>
    ),
  },
  roll: {
    action: "roll-key",
    title: "Change the key",
    button: "Start the change",
    done: "The key change started.",
    look: "primary",
    asks: "roll",
    body: (
      <p>
        It takes from some hours to a few days, and you will replace the DS at the registrar in the
        middle of it. The zone stays valid the whole time.
      </p>
    ),
  },
  cancel: {
    action: "cancel",
    title: "Cancel the key change",
    button: "Cancel the change",
    done: "Key change cancelled.",
    look: "danger",
    body: (
      <p>
        The new key is removed and the old one stays in use. If you already replaced the DS at the
        registrar, put the old one back first.
      </p>
    ),
  },
  denial: {
    action: "set-denial",
    title: "Change the proof of nonexistence",
    button: "Change",
    done: "The zone is being signed again.",
    look: "primary",
    asks: "denial",
    body: <p>The whole zone is signed again. The DS does not change.</p>,
  },
  cancelDisable: {
    action: "cancel",
    title: "Keep DNSSEC on",
    button: "Keep it on",
    done: "DNSSEC stays on.",
    look: "primary",
    body: (
      <p>
        The zone stays signed as it is. If you already removed the DS at the registrar, add it there
        again.
      </p>
    ),
  },
  disable: {
    action: "disable",
    title: "Turn DNSSEC off",
    button: "Start turning off",
    done: "Now remove the DS at the registrar.",
    look: "danger",
    body: (
      <p>
        The zone stays signed until you remove the DS at the registrar and its TTL goes by. Then the
        key is deleted.
      </p>
    ),
  },
  dsRemoved: {
    action: "confirm-ds-removed",
    title: "Confirm that the DS was removed",
    button: "The DS was removed",
    done: "The signatures leave after the wait.",
    look: "danger",
    asks: "ds_ttl",
    body: (
      <p>
        Confirm only after the registrar no longer shows any DS. If it is still there when the
        signatures leave, the domain becomes unreachable.
      </p>
    ),
  },
} satisfies Record<string, Question>;

function questionFor(action: DnssecAction, { state }: Dnssec): keyof typeof questions {
  switch (action) {
    case "enable":
    case "disable":
      return action;
    case "confirm-ds":
      return state === "rolling" ? "confirmNewDs" : "confirmDs";
    case "roll-key":
      return "roll";
    case "cancel":
      return state === "disabling" ? "cancelDisable" : "cancel";
    case "confirm-ds-removed":
      return "dsRemoved";
    case "set-denial":
      return "denial";
  }
}

function Actions({
  state,
  onAsk,
  onImport,
}: {
  state: Dnssec;
  onAsk: (question: Question) => void;
  onImport?: (() => void) | undefined;
}) {
  const available = state.allowed_actions.map((action) => questionFor(action, state));
  if (available.length === 0 && onImport === undefined) return null;
  return (
    <div className="row">
      {available.map((id, i) => (
        <Button
          key={id}
          look={i === 0 && state.state !== "active" && id !== "cancel" ? "primary" : "plain"}
          onPress={() => {
            onAsk(questions[id]);
          }}
        >
          {questions[id].title}
        </Button>
      ))}
      {onImport !== undefined && (
        <Button look="plain" onPress={onImport}>
          Import key
        </Button>
      )}
    </div>
  );
}

/** Where the change of key is, in the list of steps. */
function stepOf({ next_step }: Dnssec): number {
  if (next_step === "wait_alg_sig") return 1;
  if (next_step === "wait_zone_ttl") return 2;
  if (next_step === "replace_ds") return 3;
  if (next_step === "wait_alg_retire") return 5;
  return 4;
}

function Steps({ state }: { state: Dnssec }) {
  const current = stepOf(state);
  return (
    <section aria-labelledby="steps">
      <h2 id="steps">Steps of the key change</h2>
      <ol className="steps">
        {steps.map((text, i) => {
          const n = i + 1;
          const stage = n < current ? "done" : n === current ? "current" : "next";
          return (
            <li
              key={text}
              data-stage={stage}
              aria-current={stage === "current" ? "step" : undefined}
            >
              {text}
              {stage === "done" && <span className="muted"> Done.</span>}
            </li>
          );
        })}
      </ol>
    </section>
  );
}

function DsSection({ state, zone }: { state: Dnssec; zone: Untrusted }) {
  const hasNew = state.ds.some((d) => d.use === "new");
  return (
    <section aria-labelledby="ds">
      <h2 id="ds">DS for the registrar</h2>
      {state.ds.map((ds) => (
        <DsCard
          key={`${ds.use}-${String(ds.key_tag)}-${ds.digest}`}
          ds={ds}
          zone={zone}
          title={
            state.state !== "rolling"
              ? undefined
              : ds.use === "new"
                ? "New DS: the one the registrar must have"
                : hasNew
                  ? "Present DS: replace it with the new one at the registrar"
                  : "Present DS: it stays until the new one is shown here"
          }
        />
      ))}
    </section>
  );
}

function DsCard({ ds, zone, title }: { ds: DsRecord; zone: Untrusted; title: string | undefined }) {
  const { key_tag, algorithm, digest_type, digest } = ds;
  const record = joined`${zone}. IN DS ${ds.record}`;
  const parts = [
    { label: "Key tag", value: String(key_tag) },
    { label: "Algorithm", value: String(algorithm), note: algorithmLabels[algorithm] },
    { label: "Digest type", value: String(digest_type), note: digestTypeLabels[digest_type] },
    { label: "Digest", value: digest },
  ];
  const which = title === undefined ? "" : ds.use === "new" ? "new " : "present ";
  return (
    <div className="card">
      {title !== undefined && <h3>{title}</h3>}
      <dl className="pairs">
        {parts.map(({ label, value, note }) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>
              <code>
                <Data value={value} />
              </code>{" "}
              {note !== undefined && <span className="muted">{note}</span>}{" "}
              <CopyButton what={`${which}${label.toLowerCase()}`} text={value} />
            </dd>
          </div>
        ))}
        <div>
          <dt>Full record</dt>
          <dd>
            <code>
              <Data value={record} />
            </code>{" "}
            <CopyButton what={`${which}full record`} text={record} />
          </dd>
        </div>
      </dl>
    </div>
  );
}
