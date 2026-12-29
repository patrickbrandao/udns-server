import { useState } from "react";
import { useNavigate } from "react-router";
import { api, ApiError, currentRecordGroup, fieldError, mayBeDone } from "../../api/client";
import { isProblem } from "../../api/problem";
import type { GroupInUseZoneRef, RecordGroup } from "../../api/types";
import { useAction } from "../../hooks/useAction";
import { useEdits } from "../../hooks/useEdits";
import { usePages } from "../../hooks/usePages";
import { useAccount } from "../../session/context";
import { ChangeError } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Checkbox, SelectField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { useUnsaved, useUnsavedRegistry } from "../../ui/unsaved";
import { exact, keyOf, plain, raw } from "../../untrusted";
import { useRecordGroup } from "./context";

interface GroupSettingsValues {
  description: string;
  disabled: boolean;
  allowApexNS: boolean;
}

function valuesOf(group: RecordGroup): GroupSettingsValues {
  return {
    description: exact(group.description),
    disabled: group.disabled,
    allowApexNS: group.allow_apex_ns,
  };
}

/** Administrator settings for a Record Group: metadata updates and deletion (specs/021). */
export function GroupSettingsPage() {
  const { group, reload, replace, drop } = useRecordGroup();
  const account = useAccount();
  const { forget } = useUnsavedRegistry();
  const navigate = useNavigate();
  const notify = useNotify();
  const [deleting, setDeleting] = useState(false);
  const [descError, setDescError] = useState<string>();
  const [tenantId, setTenantId] = useState(() => group.tenant_id ?? "");
  const [syncedTenantVersion, setSyncedTenantVersion] = useState(group.version);
  if (syncedTenantVersion !== group.version) {
    setSyncedTenantVersion(group.version);
    setTenantId(group.tenant_id ?? "");
  }

  const allTenantsPages = usePages(
    account.administrator ? "tenants-group-settings" : "tenants-group-settings/none",
    (cursor, signal) =>
      account.administrator
        ? api.listTenants(cursor, signal)
        : Promise.resolve({ items: [], next_cursor: null }),
  );
  const saveTenant = useAction(async () => {
    const nextTenant = tenantId.trim() === "" ? null : tenantId.trim();
    try {
      replace(await api.updateRecordGroup(group, { tenant_id: nextTenant }));
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify(
      nextTenant === null
        ? "Record group removed from tenant (now global)."
        : `Record group assigned to tenant ${nextTenant}.`,
    );
  });

  const edits = useEdits(valuesOf(group), group);
  const { values, set, changes, isDisputed } = edits;
  const dirty = Object.keys(changes).length > 0;
  useUnsaved(dirty ? `Settings for record group ${plain(group.name)}` : undefined);

  const save = useAction(async () => {
    const sent: Partial<GroupSettingsValues> = {};
    const payload: { description?: string; disabled?: boolean; allow_apex_ns?: boolean } = {};
    if (changes.description !== undefined) {
      sent.description = values.description;
      payload.description = values.description.trim();
    }
    if (changes.disabled !== undefined) {
      sent.disabled = values.disabled;
      payload.disabled = values.disabled;
    }
    if (changes.allowApexNS !== undefined) {
      sent.allowApexNS = values.allowApexNS;
      payload.allow_apex_ns = values.allowApexNS;
    }
    if (Object.keys(payload).length === 0) return;
    edits.start();
    let next: RecordGroup;
    try {
      next = await api.updateRecordGroup(group, payload);
    } catch (error) {
      if (mayBeDone(error)) drop();
      edits.fail(mayBeDone(error));
      throw error;
    }
    replace(next);
    edits.settle(sent, valuesOf(next));
    notify("Record group settings saved.");
  });

  const conflict = currentRecordGroup(save.error);
  const apiDescError = fieldError(save.error, "description");
  const known = apiDescError !== undefined;

  return (
    <div className="stack-wide form-narrow">
      <section aria-labelledby="group-metadata">
        <h2 id="group-metadata">Group metadata</h2>
        <form
          noValidate
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            if (values.description.trim().length > 500) {
              setDescError("Description has at most 500 characters.");
              return;
            }
            setDescError(undefined);
            save.run();
          }}
        >
          <TextField
            label="Description"
            placeholder="Standard web hosting records"
            value={values.description}
            error={descError ?? apiDescError}
            hint={
              isDisputed("description") ? (
                <>
                  Current value on the server:{" "}
                  {raw(group.description) === raw("") ? "None" : <Data value={group.description} />}
                </>
              ) : (
                "Optional summary up to 500 characters."
              )
            }
            onChange={(value) => {
              set("description", value);
              if (descError !== undefined) setDescError(undefined);
            }}
          />
          <Checkbox
            label="Disable record group"
            checked={values.disabled}
            hint={
              isDisputed("disabled")
                ? `Current value on the server: ${group.disabled ? "Disabled" : "Active"}`
                : "Temporarily stops supplying records to linked zones without removing attachments."
            }
            onChange={(checked) => {
              set("disabled", checked);
            }}
          />
          <Checkbox
            label="Allow apex NS records (@ NS)"
            checked={values.allowApexNS}
            hint={
              isDisputed("allowApexNS")
                ? `Current value on the server: ${group.allow_apex_ns ? "Allowed" : "Protected"}`
                : "Permits storing @ NS records inside this record group."
            }
            onChange={(checked) => {
              set("allowApexNS", checked);
            }}
          />
          <ChangeError
            title="Could not save record group settings"
            change={save}
            known={known}
            advice="Read the record group before you try again."
            onRead={() => {
              const latest = currentRecordGroup(save.error);
              save.settle();
              if (latest !== undefined) replace(latest);
              else reload();
            }}
          >
            {conflict !== undefined && (
              <dl className="facts">
                <div>
                  <dt>Current description</dt>
                  <dd>
                    {raw(conflict.description) === raw("") ? (
                      "None"
                    ) : (
                      <Data value={conflict.description} />
                    )}
                  </dd>
                </div>
                <div>
                  <dt>Current status</dt>
                  <dd>{conflict.disabled ? "Disabled" : "Active"}</dd>
                </div>
                <div>
                  <dt>Current apex NS</dt>
                  <dd>{conflict.allow_apex_ns ? "Allowed" : "Protected"}</dd>
                </div>
              </dl>
            )}
          </ChangeError>
          <p>
            <Button type="submit" look="primary" isDisabled={!dirty} isPending={save.pending}>
              Save settings
            </Button>
          </p>
        </form>
      </section>

      {account.administrator && (
        <section aria-labelledby="group-tenant">
          <h2 id="group-tenant">Tenant assignment</h2>
          <p>
            Assign this record group to a tenant, or leave it unassigned as a global record group.
          </p>
          {allTenantsPages.loading ? (
            <p className="loading" role="status">
              Loading tenants…
            </p>
          ) : (
            <SelectField
              label="Tenant"
              value={tenantId}
              options={[
                { value: "", label: "None (global record group)" },
                ...(allTenantsPages.items ?? []).map((t) => ({
                  value: t.slug,
                  label: `${t.slug} — ${plain(t.name)}`,
                })),
              ]}
              onChange={setTenantId}
              error={fieldError(saveTenant.error, "tenant_id")}
            />
          )}
          <ChangeError
            title="Could not change tenant assignment"
            change={saveTenant}
            advice="Read the record group before trying again."
            onRead={() => {
              const latest = currentRecordGroup(saveTenant.error);
              saveTenant.settle();
              if (latest !== undefined) replace(latest);
              else reload();
            }}
          />
          <p>
            <Button
              isDisabled={tenantId === (group.tenant_id ?? "")}
              isPending={saveTenant.pending}
              onPress={saveTenant.run}
            >
              Save group tenant
            </Button>
          </p>
        </section>
      )}

      <section aria-labelledby="delete-group">
        <h2 id="delete-group">Delete record group</h2>
        <p>
          Deleting this record group removes it and its record sets from every server. If zones or
          views are still attached, you must detach them first or force detach and delete.
        </p>
        <Button
          look="danger"
          onPress={() => {
            setDeleting(true);
          }}
        >
          Delete record group…
        </Button>
      </section>

      {deleting && (
        <DeleteRecordGroupDialog
          group={group}
          onClose={() => {
            setDeleting(false);
          }}
          onRead={reload}
          onDeleted={() => {
            forget();
            notify(
              <>
                Record group <Data value={group.name} /> deleted.
              </>,
            );
            void navigate("/record-groups");
          }}
        />
      )}
    </div>
  );
}

function DeleteRecordGroupDialog({
  group,
  onClose,
  onRead,
  onDeleted,
}: {
  group: RecordGroup;
  onClose: () => void;
  onRead: () => void;
  onDeleted: () => void;
}) {
  const [typed, setTyped] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const [force, setForce] = useState(false);
  const [inUseCount, setInUseCount] = useState<number>(group.zone_count);
  const [inUseZones, setInUseZones] = useState<GroupInUseZoneRef[]>([]);
  const [receivedInUseList, setReceivedInUseList] = useState(false);

  const remove = useAction(async () => {
    try {
      await api.deleteRecordGroup(group, force);
    } catch (error) {
      if (error instanceof ApiError && isProblem(error.problem, "group_in_use")) {
        setInUseCount(error.problem.zone_count ?? Math.max(group.zone_count, 1));
        setInUseZones(error.problem.zones ?? []);
        setReceivedInUseList(true);
      }
      throw error;
    }
    onDeleted();
  });

  const close = () => {
    onClose();
    if (remove.error !== undefined) onRead();
  };

  const inUse =
    inUseCount > 0 ||
    (remove.error instanceof ApiError && isProblem(remove.error.problem, "group_in_use"));
  const unlistedCount = Math.max(0, inUseCount - inUseZones.length);

  return (
    <Dialog title="Delete record group" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const wrong = typed !== group.name;
          setMismatch(wrong);
          if (!wrong) remove.run();
        }}
      >
        <p>
          <code>
            <Data value={group.name} />
          </code>{" "}
          and its {group.rrset_count} record {group.rrset_count === 1 ? "set" : "sets"} will be
          deleted from every server. This cannot be undone.
        </p>
        {inUse && (
          <Notice tone="warning" title="Record group is in use">
            <p>
              This record group is still attached to {inUseCount}{" "}
              {inUseCount === 1 ? "zone or view" : "zones or views"}. Detach it first (with optional
              materialization) or enable <strong>Force detach and delete</strong> below.
            </p>
            {inUseZones.length > 0 && (
              <ul className="code-list">
                {inUseZones.map((ref) => (
                  <li key={keyOf(ref.zone, ref.view ?? "")}>
                    <Data value={ref.zone} />
                    {ref.view !== null && (
                      <>
                        {" "}
                        (view <Data value={ref.view} />)
                      </>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {receivedInUseList && unlistedCount > 0 && (
              <p>
                {inUseZones.length === 0
                  ? `None of the ${String(inUseCount)} linked ${inUseCount === 1 ? "zone or view is" : "zones or views are"} listed here (outside your access scope or beyond the displayed limit).`
                  : `${String(unlistedCount)} of the ${String(inUseCount)} linked ${inUseCount === 1 ? "zone or view is" : "zones or views are"} not listed above (outside your access scope or beyond the displayed limit).`}
              </p>
            )}
          </Notice>
        )}
        {inUse && (
          <Checkbox
            label="Force detach and delete"
            hint="Atomically detaches this group from all linked zones and views before deleting it. Records supplied by this group will stop being answered."
            checked={force}
            onChange={setForce}
          />
        )}
        <TextField
          code
          label={
            <>
              Type <Data value={group.name} /> to confirm
            </>
          }
          value={typed}
          onChange={(value) => {
            setTyped(value);
            setMismatch(false);
          }}
          error={
            mismatch ? (
              <>
                Type <Data value={group.name} /> exactly to continue.
              </>
            ) : undefined
          }
        />
        <ChangeError
          title="Could not delete the record group"
          change={remove}
          advice="Close this to see what is there now, or try again: if it was already deleted, the server refuses to do it twice."
          found="Close this to see what is there now."
        />
        <div className="dialog-actions">
          <Button onPress={close}>{remove.unsure ? "Close" : "Cancel"}</Button>
          <Button type="submit" look="danger" isPending={remove.pending}>
            {force ? "Force detach and delete" : "Delete record group"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
