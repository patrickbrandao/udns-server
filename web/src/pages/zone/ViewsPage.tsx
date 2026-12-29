import { Fragment, useState } from "react";
import { Link } from "react-router";
import { api, currentView, fieldError, mayBeDone } from "../../api/client";
import type { View } from "../../api/types";
import { canonicalCidr } from "../../dns/ip";
import { unsureOf, useAction } from "../../hooks/useAction";
import { useEdits } from "../../hooks/useEdits";
import { useResource } from "../../hooks/useResource";
import { useStatus } from "../../layout/status";
import { ChangeError, ResourceView } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Checkbox, SelectField, TextAreaField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { useUnsaved } from "../../ui/unsaved";
import { keyOf, plain, type Untrusted } from "../../untrusted";
import { GroupWarningsNotice } from "../groups/GroupWarningsNotice";
import { fetchRecordGroupOptions, groupPath } from "../groups/path";
import { useZone } from "./context";
import { OnlyReads } from "./OnlyReads";
import { zonePath } from "./path";

const validViewName = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const maxViewNetworks = 1000;
const maxViewCountries = 256;
const shownNetworks = 6;
const needMatchError = "Enter at least one network or country.";

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortViews(items: View[]): View[] {
  return [...items].sort((a, b) => a.priority - b.priority || compareAscii(a.name, b.name));
}

function splitTokens(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter((part) => part !== "");
}

function recordsAddress(zone: Untrusted, view: string): string {
  return `${zonePath(zone)}?view=${encodeURIComponent(view)}`;
}

/** Named views of a zone, ordered by priority ascending and then name ascending (specs/017). */
export function ViewsPage() {
  const { zone, reload, drafts, draftView, syncView, canManageViews, canManageGroupsBinding } =
    useZone();
  const canEditViews = zone.kind === "primary" && canManageViews;
  const canBindGroups = canEditViews && canManageGroupsBinding;
  const { status, refresh: refreshStatus } = useStatus();
  const notify = useNotify();
  const resource = useResource(`views/${keyOf(zone.name)}`, (signal) =>
    api.listViews(zone.name, signal),
  );
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<View>();
  const [deleting, setDeleting] = useState<View>();

  const views = resource.data ? sortViews(resource.data.items) : undefined;
  const hasCountryViews = views?.some((v) => v.countries.length > 0) ?? false;
  const geoipUnavailable =
    hasCountryViews &&
    status !== undefined &&
    (!status.geoip.loaded || status.warnings.some((w) => w.code === "geoip_unavailable"));
  const hasUnsaved = drafts.list.length > 0 || drafts.undone > 0 || drafts.saving;
  const deletingHasDrafts = deleting !== undefined && hasUnsaved && draftView === deleting.name;
  const editingView =
    editing === undefined ? undefined : (views?.find((v) => v.name === editing.name) ?? editing);

  const afterChange = () => {
    resource.reload();
    reload();
    refreshStatus();
  };

  return (
    <>
      <div className="toolbar">
        <p className="toolbar-text">
          Named views are evaluated in ascending priority order (ties break by name). The first view
          matching a client&rsquo;s IP network or country wins; otherwise the default view answers.
          A view stores only overridden record sets and inherits everything else from the default
          view. Matching uses the query&rsquo;s source IP&mdash;usually the recursive resolver, not
          the end user.
        </p>
        {canEditViews && resource.data !== undefined && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New view
          </Button>
        )}
      </div>

      {geoipUnavailable && (
        <Notice tone="warning" title="GeoIP database unavailable">
          <p>
            {status.geoip.configured
              ? "The configured GeoIP database is not loaded on this server. Country conditions do not match any query until geoip.file points to a valid MMDB file; network conditions continue working."
              : "No GeoIP database is configured on this server. Country conditions do not match any query until an operator configures geoip.file; network conditions continue working."}
          </p>
        </Notice>
      )}

      <ResourceView what="views" resource={resource}>
        {() => {
          const ordered = views ?? [];
          if (ordered.length === 0) {
            return (
              <div className="empty">
                <p>This zone has no named views. Every query is answered from the default view.</p>
              </div>
            );
          }
          return (
            <>
              {ordered
                .filter((view) => (view.group_warnings?.length ?? 0) > 0)
                .map((view) => (
                  <GroupWarningsNotice
                    key={`warn-${keyOf(view.name)}`}
                    warnings={view.group_warnings}
                    title={`Record group warnings in view ${plain(view.name)}`}
                  />
                ))}
              <Table
                label="Named views"
                columns={[
                  "Name",
                  "Priority",
                  "Networks",
                  "Countries",
                  "Record groups",
                  "Overrides",
                  "Actions",
                ]}
              >
                {ordered.map((view) => {
                  const label = plain(view.name);
                  const to = recordsAddress(zone.name, view.name);
                  const groups = view.record_groups ?? [];
                  const warnCount = view.group_warnings?.length ?? 0;
                  return (
                    <Row key={keyOf(view.name)}>
                      <HeaderCell className="code">
                        <Data value={view.name} />
                      </HeaderCell>
                      <Cell label="Priority" className="code cell-short">
                        {view.priority}
                      </Cell>
                      <Cell label="Networks">
                        {view.networks.length === 0 ? (
                          <span className="muted">None</span>
                        ) : (
                          <NetworkList networks={view.networks} />
                        )}
                      </Cell>
                      <Cell label="Countries">
                        {view.countries.length === 0 ? (
                          <span className="muted">None</span>
                        ) : (
                          <span className="code">
                            <Data value={view.countries.join(", ")} />
                          </span>
                        )}
                      </Cell>
                      <Cell label="Record groups">
                        {groups.length === 0 ? (
                          <span className="muted">None</span>
                        ) : (
                          <span className="code">
                            {groups.map((g, i) => (
                              <Fragment key={g}>
                                {i > 0 && ", "}
                                <Link to={groupPath(g)}>
                                  <Data value={g} />
                                </Link>
                              </Fragment>
                            ))}
                          </span>
                        )}
                        {warnCount > 0 && (
                          <>
                            {" "}
                            <Badge tone="warning">
                              {warnCount} {warnCount === 1 ? "warning" : "warnings"}
                            </Badge>
                          </>
                        )}
                      </Cell>
                      <Cell label="Overrides">
                        {view.sets === 1 ? "1 set" : `${String(view.sets)} sets`}
                        {view.private && (
                          <>
                            {" "}
                            <Badge tone="neutral">private</Badge>
                          </>
                        )}
                        {view.inactive > 0 && (
                          <>
                            {" "}
                            <Badge tone="warning">{view.inactive} inactive</Badge>
                          </>
                        )}
                      </Cell>
                      <Cell className="cell-actions">
                        <Link
                          className="button button-plain button-small"
                          to={to}
                          aria-label={`Records in ${label}`}
                        >
                          Records
                        </Link>
                        {canEditViews && (
                          <>
                            <Button
                              small
                              aria-label={`Edit view ${label}`}
                              onPress={() => {
                                setEditing(view);
                              }}
                            >
                              Edit
                            </Button>
                            <Button
                              small
                              aria-label={`Delete view ${label}`}
                              onPress={() => {
                                setDeleting(view);
                              }}
                            >
                              Delete
                            </Button>
                          </>
                        )}
                      </Cell>
                    </Row>
                  );
                })}
              </Table>
            </>
          );
        }}
      </ResourceView>

      {creating && (
        <ViewDialog
          zone={zone.name}
          canEdit={canEditViews}
          canBindGroups={canBindGroups}
          onReload={afterChange}
          onClose={() => {
            setCreating(false);
          }}
          onSaved={(saved) => {
            setCreating(false);
            notify(
              <>
                View <Data value={saved.name} /> created.
              </>,
            );
            afterChange();
          }}
        />
      )}

      {editingView && (
        <ViewDialog
          key={keyOf(editingView.name)}
          zone={zone.name}
          view={editingView}
          canEdit={canEditViews}
          canBindGroups={canBindGroups}
          onReload={afterChange}
          onClose={() => {
            setEditing(undefined);
          }}
          onSaved={(saved) => {
            setEditing(undefined);
            notify(
              <>
                View <Data value={saved.name} /> saved.
              </>,
            );
            afterChange();
          }}
        />
      )}

      {deleting && (
        <ConfirmDialog
          title="Delete view"
          action="Delete view"
          failure="Could not delete the view"
          allowed={canEditViews}
          onClose={() => {
            setDeleting(undefined);
          }}
          onRead={afterChange}
          onConfirm={async () => {
            const deletedName = deleting.name;
            await api.deleteView(zone.name, deleting);
            if (draftView === deletedName) syncView("");
            setDeleting(undefined);
            notify(
              <>
                View <Data value={deletedName} /> deleted.
              </>,
            );
            afterChange();
          }}
        >
          <p>
            View{" "}
            <code>
              <Data value={deleting.name} />
            </code>{" "}
            and its{" "}
            {deleting.sets === 1
              ? "1 overridden record set"
              : `${String(deleting.sets)} overridden record sets`}{" "}
            will be removed from every server. The default view is not affected.
          </p>
          {deletingHasDrafts && (
            <p>Your pending unsaved changes in this view will also be discarded.</p>
          )}
        </ConfirmDialog>
      )}
    </>
  );
}

function NetworkList({ networks }: { networks: string[] }) {
  const [all, setAll] = useState(false);
  const visible = all ? networks : networks.slice(0, shownNetworks);
  return (
    <>
      <ul className="code-list">
        {visible.map((network) => (
          <li key={keyOf(network)}>
            <Data value={network} />
          </li>
        ))}
      </ul>
      {networks.length > shownNetworks && !all && (
        <Button
          small
          look="quiet"
          onPress={() => {
            setAll(true);
          }}
        >
          Show all {networks.length}
        </Button>
      )}
    </>
  );
}

interface ViewFormValues {
  priority: string;
  networksText: string;
  countriesText: string;
  isPrivate: boolean;
  recordGroupsJson: string;
}

const defaultViewValues: ViewFormValues = {
  priority: "100",
  networksText: "",
  countriesText: "",
  isPrivate: false,
  recordGroupsJson: "[]",
};

const emptyViewRead = {};

function viewValuesOf(view: View | undefined): ViewFormValues {
  if (view === undefined) return defaultViewValues;
  return {
    priority: String(view.priority),
    networksText: view.networks.join("\n"),
    countriesText: view.countries.join(", "),
    isPrivate: view.private,
    recordGroupsJson: JSON.stringify(view.record_groups ?? []),
  };
}

interface ViewDialogProps {
  zone: Untrusted;
  view?: View;
  canEdit: boolean;
  canBindGroups: boolean;
  onSaved: (view: View) => void;
  onReload: () => void;
  onClose: () => void;
}

function ViewDialog({
  zone,
  view,
  canEdit,
  canBindGroups,
  onSaved,
  onReload,
  onClose,
}: ViewDialogProps) {
  const [base, setBase] = useState(view);
  const [pendingResync, setPendingResync] = useState(false);
  const [name, setName] = useState(base?.name ?? "");
  const [groupToAdd, setGroupToAdd] = useState("");
  const [localErrors, setLocalErrors] = useState<Record<string, string>>({});

  const groupsResource = useResource(
    canBindGroups ? "record-groups-view-options" : "record-groups-view-options/readonly",
    (signal) =>
      canBindGroups
        ? fetchRecordGroupOptions(signal)
        : Promise.resolve({ items: [], truncated: false }),
  );

  const editing = base !== undefined;
  const edits = useEdits(viewValuesOf(base), base ?? emptyViewRead);
  const { values, set, changes, isDisputed } = edits;
  const { priority, networksText, countriesText, isPrivate, recordGroupsJson } = values;
  const selectedGroups = JSON.parse(recordGroupsJson) as string[];
  const setSelectedGroups = (next: string[]) => {
    set("recordGroupsJson", JSON.stringify(next));
  };
  const availableGroups = (groupsResource.data?.items ?? [])
    .map((g) => g.name)
    .filter((g) => !selectedGroups.includes(g));
  const chosenGroupToAdd = availableGroups.includes(groupToAdd)
    ? groupToAdd
    : (availableGroups[0] ?? "");

  const dirty = editing
    ? Object.keys(changes).length > 0
    : name !== "" || Object.keys(changes).length > 0;

  const { guard } = useUnsaved(
    dirty ? (editing ? `What you typed for view ${plain(base.name)}` : "The new view") : undefined,
  );

  const save = useAction(async () => {
    const parsedPriority = Number(priority.trim());
    const networks = splitTokens(networksText);
    const countries = splitTokens(countriesText).map((code) => code.toUpperCase());
    edits.start();
    let saved: View;
    try {
      saved = await unsureOf(
        editing
          ? api.updateView(zone, base, {
              priority: parsedPriority,
              networks,
              countries,
              private: isPrivate,
              ...(changes.recordGroupsJson !== undefined ? { record_groups: selectedGroups } : {}),
            })
          : api.createView(zone, {
              name: name.trim(),
              priority: parsedPriority,
              networks,
              countries,
              private: isPrivate,
              ...(selectedGroups.length > 0 ? { record_groups: selectedGroups } : {}),
            }),
        onReload,
      );
    } catch (error) {
      edits.fail(mayBeDone(error));
      throw error;
    }
    onSaved(saved);
  });

  const close = () => {
    guard(() => {
      if (save.error !== undefined) onReload();
      onClose();
    });
  };

  const validate = (): Record<string, string> => {
    const errors: Record<string, string> = {};
    if (!editing) {
      const trimmed = name.trim();
      if (trimmed === "") {
        errors.name = "Enter a view name.";
      } else if (trimmed === "default") {
        errors.name = "The name default is reserved for the default view.";
      } else if (!validViewName.test(trimmed)) {
        errors.name =
          "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.";
      }
    }
    const prioText = priority.trim();
    const prio = Number(prioText);
    if (!/^\d+$/.test(prioText) || !Number.isInteger(prio) || prio < 1 || prio > 10000) {
      errors.priority = "Must be a whole number from 1 to 10000.";
    }
    const networks = splitTokens(networksText);
    if (networks.length > maxViewNetworks) {
      errors.networks = `Enter at most ${String(maxViewNetworks)} CIDR prefixes.`;
    } else {
      const badNet = networks.find((net) => canonicalCidr(net) === undefined);
      if (badNet !== undefined) {
        errors.networks = `"${badNet}" is not a valid IPv4 or IPv6 CIDR prefix.`;
      }
    }
    const countries = splitTokens(countriesText).map((code) => code.toUpperCase());
    if (countries.length > maxViewCountries) {
      errors.countries = `Enter at most ${String(maxViewCountries)} country codes.`;
    } else {
      const badCountry = countries.find((code) => !/^[A-Z]{2}$/.test(code));
      if (badCountry !== undefined) {
        errors.countries = `"${badCountry}" is not a two-letter ISO 3166-1 alpha-2 country code.`;
      }
    }
    if (
      errors.networks === undefined &&
      errors.countries === undefined &&
      networks.length === 0 &&
      countries.length === 0
    ) {
      errors.networks = needMatchError;
    }
    return errors;
  };

  const clearLocal = (field: string) => {
    setLocalErrors((prev) =>
      field in prev ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== field)) : prev,
    );
  };

  const apiError = (field: string) => fieldError(save.error, field);
  const errorOf = (field: string) => localErrors[field] ?? apiError(field);
  const known = ["name", "priority", "networks", "countries", "private"].some(
    (field) => apiError(field) !== undefined,
  );
  const conflict = editing ? currentView(save.error) : undefined;
  if (
    pendingResync &&
    conflict === undefined &&
    view !== undefined &&
    base !== undefined &&
    view.version !== base.version
  ) {
    setPendingResync(false);
    setBase(view);
  }

  return (
    <Dialog
      title={
        editing ? (
          <>
            Edit view <Data value={base.name} />
          </>
        ) : (
          "New view"
        )
      }
      onClose={close}
    >
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (!canEdit) return;
          const found = validate();
          setLocalErrors(found);
          if (Object.keys(found).length > 0) return;
          save.run();
        }}
      >
        {!canEdit && <OnlyReads what="this" />}
        {!editing && (
          <TextField
            code
            autoFocus
            label="Name"
            placeholder="internal"
            hint="Lowercase letters, digits, hyphens and underscores (1 to 63 characters). Cannot be default."
            value={name}
            onChange={(value) => {
              setName(value);
              clearLocal("name");
            }}
            error={errorOf("name")}
          />
        )}
        <TextField
          code
          autoFocus={editing}
          label="Priority"
          inputMode="numeric"
          hint={
            editing && isDisputed("priority") ? (
              <>
                Current value on the server: <code>{base.priority}</code>
              </>
            ) : (
              "Whole number from 1 to 10000. Lower numbers are evaluated first."
            )
          }
          value={priority}
          onChange={(value) => {
            set("priority", value);
            clearLocal("priority");
          }}
          error={errorOf("priority")}
        />
        <TextAreaField
          label="Networks (CIDR)"
          placeholder={"192.0.2.0/24\n2001:db8::/32"}
          hint={
            editing && isDisputed("networksText") ? (
              <>
                Current value on the server:{" "}
                {base.networks.length === 0 ? "None" : <Data value={base.networks.join(", ")} />}
              </>
            ) : (
              "Optional. IPv4 or IPv6 CIDR prefixes, one per line or separated by commas."
            )
          }
          rows={4}
          value={networksText}
          onChange={(value) => {
            set("networksText", value);
            clearLocal("networks");
          }}
          error={errorOf("networks")}
        />
        <TextField
          code
          label="Countries (ISO alpha-2)"
          placeholder="BR, US"
          hint={
            editing && isDisputed("countriesText") ? (
              <>
                Current value on the server:{" "}
                {base.countries.length === 0 ? "None" : <Data value={base.countries.join(", ")} />}
              </>
            ) : (
              "Optional. Two-letter ISO 3166-1 alpha-2 country codes separated by commas or spaces."
            )
          }
          value={countriesText}
          onChange={(value) => {
            set("countriesText", value);
            setLocalErrors((prev) => {
              const dropMutual = prev.networks === needMatchError;
              if (!("countries" in prev) && !dropMutual) return prev;
              return Object.fromEntries(
                Object.entries(prev).filter(
                  ([k]) => k !== "countries" && !(dropMutual && k === "networks"),
                ),
              );
            });
          }}
          error={errorOf("countries")}
        />
        <Checkbox
          label="Private view (ignore EDNS Client Subnet)"
          disabled={!canEdit}
          hint={
            editing && isDisputed("isPrivate") ? (
              <>Current value on the server: {base.private ? "Yes" : "No"}</>
            ) : (
              "Private split-horizon views are always matched against the transport source IP, never against ECS."
            )
          }
          checked={isPrivate}
          onChange={(checked) => {
            set("isPrivate", checked);
          }}
          error={errorOf("private")}
        />
        <fieldset className="record">
          <legend>Record groups (up to 32)</legend>
          {editing && <GroupWarningsNotice warnings={base.group_warnings} />}
          {editing && isDisputed("recordGroupsJson") && (
            <p className="field-hint">
              Current value on the server:{" "}
              {(base.record_groups?.length ?? 0) === 0
                ? "None"
                : (base.record_groups ?? []).join(", ")}
            </p>
          )}
          {selectedGroups.length === 0 ? (
            <p className="muted">No record groups attached specifically to this view.</p>
          ) : (
            <ol className="group-order-list" aria-label="View record groups">
              {selectedGroups.map((g, index) => (
                <li key={g} className="group-order-item">
                  <span>
                    <Badge tone="neutral">{index}</Badge>{" "}
                    <code className="code">
                      <Data value={g} />
                    </code>
                  </span>
                  <div className="row">
                    <Button
                      small
                      aria-label={`Move up view group ${plain(g)}`}
                      isDisabled={!canBindGroups || index === 0}
                      onPress={() => {
                        const next = [...selectedGroups];
                        const prev = next[index - 1];
                        if (prev === undefined) return;
                        next[index - 1] = g;
                        next[index] = prev;
                        setSelectedGroups(next);
                      }}
                    >
                      Move up
                    </Button>
                    <Button
                      small
                      aria-label={`Move down view group ${plain(g)}`}
                      isDisabled={!canBindGroups || index === selectedGroups.length - 1}
                      onPress={() => {
                        const next = [...selectedGroups];
                        const after = next[index + 1];
                        if (after === undefined) return;
                        next[index + 1] = g;
                        next[index] = after;
                        setSelectedGroups(next);
                      }}
                    >
                      Move down
                    </Button>
                    <Button
                      small
                      aria-label={`Remove view group ${plain(g)}`}
                      isDisabled={!canBindGroups}
                      onPress={() => {
                        setSelectedGroups(selectedGroups.filter((item) => item !== g));
                      }}
                    >
                      Remove
                    </Button>
                  </div>
                </li>
              ))}
            </ol>
          )}
          {canBindGroups && selectedGroups.length < 32 && availableGroups.length > 0 && (
            <div className="row">
              <SelectField
                label="Add record group"
                value={chosenGroupToAdd}
                options={availableGroups.map((g) => ({ value: g, label: g }))}
                onChange={setGroupToAdd}
              />
              <Button
                onPress={() => {
                  if (chosenGroupToAdd === "") return;
                  setSelectedGroups([...selectedGroups, chosenGroupToAdd]);
                }}
              >
                Add group
              </Button>
            </div>
          )}
          {canBindGroups && groupsResource.data?.truncated === true && (
            <p className="field-hint">
              Showing the first {groupsResource.data.items.length} record groups. To attach another
              group to this view, open it under Record groups and use Linked zones.
            </p>
          )}
          {apiError("record_groups") !== undefined && (
            <p className="field-error">
              <Data sentence value={apiError("record_groups") ?? ""} />
            </p>
          )}
        </fieldset>
        <ChangeError
          title={editing ? "Could not save the view" : "Could not create the view"}
          change={save}
          known={known}
          advice={
            editing
              ? "Read the current view before trying again, or try again: if it already changed, the server refuses to overwrite it."
              : "Close this to see whether the view is on the list, or try again: if it was already created, the server refuses a duplicate name."
          }
          onRead={() => {
            if (conflict !== undefined) {
              setBase(conflict);
              setPendingResync(false);
            } else if (view !== undefined && base !== undefined && view.version !== base.version) {
              setBase(view);
              setPendingResync(false);
            } else {
              setPendingResync(true);
            }
            save.settle();
            onReload();
          }}
        >
          {conflict !== undefined && (
            <dl className="facts">
              <div>
                <dt>Current priority</dt>
                <dd className="code">{conflict.priority}</dd>
              </div>
              <div>
                <dt>Current networks</dt>
                <dd className="code">
                  {conflict.networks.length === 0 ? (
                    "None"
                  ) : (
                    <Data value={conflict.networks.join(", ")} />
                  )}
                </dd>
              </div>
              <div>
                <dt>Current countries</dt>
                <dd className="code">
                  {conflict.countries.length === 0 ? (
                    "None"
                  ) : (
                    <Data value={conflict.countries.join(", ")} />
                  )}
                </dd>
              </div>
              <div>
                <dt>Current private</dt>
                <dd>{conflict.private ? "Yes" : "No"}</dd>
              </div>
              <div>
                <dt>Current record groups</dt>
                <dd className="code">
                  {(conflict.record_groups?.length ?? 0) === 0
                    ? "None"
                    : (conflict.record_groups ?? []).join(", ")}
                </dd>
              </div>
            </dl>
          )}
        </ChangeError>
        <div className="dialog-actions">
          <Button onPress={close}>{canEdit ? "Cancel" : "Close"}</Button>
          {canEdit && (
            <Button type="submit" look="primary" isPending={save.pending}>
              {editing ? "Save view" : "Create view"}
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}
