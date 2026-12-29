import { Fragment, useState } from "react";
import { api, fieldError } from "../../api/client";
import type { CreatedTsigKey, TsigKey, UpdateRule } from "../../api/types";
import { unsureOf, useAction } from "../../hooks/useAction";
import { usePages, type Pages } from "../../hooks/usePages";
import { ChangeError, PagesView } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Dialog } from "../../ui/Dialog";
import { endOfDay, expiryError, expiryHint } from "../../ui/expiry";
import { Checkbox, SelectField, TextField } from "../../ui/fields";
import { useNotify } from "../../ui/notifications";
import { OnTheList } from "../../ui/OnTheList";
import { useUnsaved } from "../../ui/unsaved";
import { SecretDialog } from "../../ui/SecretDialog";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { joined, keyOf, plain, type Untrusted } from "../../untrusted";
import { useZone } from "./context";

/** Keys that sign DNS UPDATE messages to this zone (specs/013). */
export function TsigKeysPage() {
  const { zone, canManageTsig } = useZone();
  const notify = useNotify();
  const pages = usePages(`tsig/${keyOf(zone.name)}`, (cursor, signal) =>
    api.tsigKeys(zone.name, cursor, signal),
  );
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<CreatedTsigKey>();
  const [deleting, setDeleting] = useState<TsigKey>();
  return (
    <>
      <div className="toolbar">
        <p className="toolbar-text">
          Keys for programs that change this zone by DNS UPDATE (RFC 2136), such as ACME clients.
        </p>
        {canManageTsig && pages.items !== undefined && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New key
          </Button>
        )}
      </div>
      <PagesView what="keys" pages={pages} empty={<p>This zone has no TSIG keys.</p>}>
        {(keys) => (
          <Table
            label="TSIG keys"
            columns={["Name", "Algorithm", "Can change", "Created by", "Expires", "Actions"]}
          >
            {keys.map((key) => (
              <Row key={key.id}>
                <HeaderCell className="code">
                  <Data value={key.key_name} />
                </HeaderCell>
                <Cell label="Algorithm" className="code">
                  {key.algorithm}
                </Cell>
                <Cell label="Can change">
                  <Reach acmeOnly={key.acme_only} acmeName={key.acme_name} rules={key.rules} />
                </Cell>
                <Cell label="Created by">
                  <Data value={key.owner} />
                </Cell>
                <Cell label="Expires">
                  {key.expires_at === null ? "Never" : <Time value={key.expires_at} />}
                </Cell>
                <Cell className="cell-actions">
                  {canManageTsig && (
                    <Button
                      small
                      aria-label={`Delete ${plain(key.name)}`}
                      onPress={() => {
                        setDeleting(key);
                      }}
                    >
                      Delete
                    </Button>
                  )}
                </Cell>
              </Row>
            ))}
          </Table>
        )}
      </PagesView>
      {creating && (
        <NewKeyDialog
          zone={zone.name}
          onClose={() => {
            setCreating(false);
          }}
          pages={pages}
          onCreated={(key) => {
            setCreating(false);
            setCreated(key);
            pages.reload();
          }}
        />
      )}
      {created && (
        <SecretDialog
          title={
            <>
              Key <Data value={created.tsig_key.key_name} /> created
            </>
          }
          what="secret"
          value={created.secret}
          onClose={() => {
            setCreated(undefined);
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title="Delete TSIG key"
          action="Delete key"
          failure="Could not delete the key"
          onClose={() => {
            setDeleting(undefined);
          }}
          onRead={pages.reload}
          onConfirm={async () => {
            await api.deleteTsigKey(zone.name, deleting);
            setDeleting(undefined);
            notify(
              <>
                Key <Data value={deleting.name} /> deleted.
              </>,
            );
            pages.reload();
          }}
        >
          <p>
            Programs that use{" "}
            <code>
              <Data value={deleting.name} />
            </code>{" "}
            stop changing this zone at once.
          </p>
        </ConfirmDialog>
      )}
    </>
  );
}

/** What a key or token may change (or read, when a viewer token has granular rules). */
export function Reach({
  acmeOnly,
  acmeName,
  rules,
  readOnly = false,
}: {
  acmeOnly: boolean;
  acmeName: Untrusted | null;
  rules?: UpdateRule[] | null | undefined;
  readOnly?: boolean;
}) {
  if (rules && rules.length > 0) {
    return (
      <>
        {readOnly ? "Nothing, only reads rules: " : "Rules: "}
        {rules.map((r, i) => (
          <Fragment key={i}>
            {i > 0 && "; "}
            <code>
              <Data value={r.pattern} />
            </code>
            {r.types.length > 0 && ` (${r.types.join(", ")})`}
          </Fragment>
        ))}
      </>
    );
  }
  if (readOnly) return <>Nothing, only reads</>;
  if (!acmeOnly) return <>Every record</>;
  return (
    <>
      Only ACME challenges
      {acmeName !== null && (
        <>
          {" "}
          at or below{" "}
          <code>
            <Data value={acmeName} />
          </code>
        </>
      )}
    </>
  );
}

interface NewKeyDialogProps {
  zone: Untrusted;
  onCreated: (key: CreatedTsigKey) => void;
  onClose: () => void;
  /** The list where it will be. */
  pages: Pages<TsigKey>;
}

function NewKeyDialog({ zone, onCreated, onClose, pages }: NewKeyDialogProps) {
  const [name, setName] = useState("");
  const [sent, setSent] = useState("");
  const [algorithm, setAlgorithm] = useState<TsigKey["algorithm"]>("hmac-sha256");
  const [acmeOnly, setAcmeOnly] = useState(true);
  const [acmeName, setAcmeName] = useState("");
  const [expires, setExpires] = useState("");
  const [badExpiry, setBadExpiry] = useState<string>();
  const typed = [name, acmeName, expires].some((text) => text !== "");
  const chosen = algorithm !== "hmac-sha256" || !acmeOnly;
  const { guard } = useUnsaved(typed || chosen ? "The new key" : undefined);
  const close = () => {
    guard(onClose);
  };
  const create = useAction(async () => {
    const label = name.trim();
    const below = acmeName.trim();
    setSent(label);
    onCreated(
      await unsureOf(
        api.createTsigKey(zone, {
          name: label,
          algorithm,
          acme_only: acmeOnly,
          acme_name: acmeOnly && below !== "" ? below : null,
          expires_at: endOfDay(expires),
        }),
        pages.reload,
      ),
    );
  });
  const problem = (field: string) => fieldError(create.error, field);
  const known = ["name", "acme_name", "expires_at"].some((f) => problem(f) !== undefined);
  return (
    <Dialog title="New TSIG key" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const dateProblem = expiryError(expires);
          setBadExpiry(dateProblem);
          if (dateProblem === undefined) create.run();
        }}
      >
        <TextField
          code
          autoFocus
          label="Name"
          hint={
            <>
              Small letters, digits and hyphens. For the client, the name of the key is this one
              followed by <Data value={joined`.${zone}`} />.
            </>
          }
          value={name}
          onChange={setName}
          error={problem("name")}
        />
        <SelectField
          label="Algorithm"
          value={algorithm}
          options={[
            { value: "hmac-sha256", label: "HMAC-SHA-256" },
            { value: "hmac-sha512", label: "HMAC-SHA-512" },
          ]}
          onChange={(value) => {
            setAlgorithm(value as TsigKey["algorithm"]);
          }}
        />
        <AcmeFields
          acmeOnly={acmeOnly}
          acmeName={acmeName}
          onAcmeOnly={setAcmeOnly}
          onAcmeName={setAcmeName}
          error={problem("acme_name")}
        />
        <TextField
          label="Expires"
          type="date"
          max="9999-12-31"
          hint={expiryHint}
          value={expires}
          onChange={(value) => {
            setExpires(value);
            if (badExpiry !== undefined) setBadExpiry(undefined);
          }}
          error={badExpiry ?? problem("expires_at")}
        />
        <ChangeError
          title="Could not create the key"
          change={create}
          known={known}
          advice={<OnTheList what="key" name={sent} pages={pages} />}
          onRead={pages.reload}
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create key
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

interface AcmeFieldsProps {
  acmeOnly: boolean;
  acmeName: string;
  onAcmeOnly: (value: boolean) => void;
  onAcmeName: (value: string) => void;
  error: Untrusted | undefined;
}

/** The ACME restriction, the same for keys and tokens (specs/013). */
export function AcmeFields(props: AcmeFieldsProps) {
  const { acmeOnly, acmeName, onAcmeOnly, onAcmeName, error } = props;
  return (
    <>
      <Checkbox
        label="Only ACME challenges"
        hint="It changes only TXT records in _acme-challenge."
        checked={acmeOnly}
        onChange={onAcmeOnly}
      />
      {acmeOnly && (
        <TextField
          code
          label="At or below the name"
          placeholder="www.example.net"
          hint="Optional, and complete. Empty means any name of the zone."
          value={acmeName}
          onChange={onAcmeName}
          error={error}
        />
      )}
    </>
  );
}
