import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, ApiError, fieldError } from "../../api/client";
import { isProblem } from "../../api/problem";
import type { RecordGroup } from "../../api/types";
import { unsureOf, useAction } from "../../hooks/useAction";
import { useListPagination, usePaginated } from "../../hooks/useListPagination";
import { usePages } from "../../hooks/usePages";
import { adminTenants, isTenantAdmin } from "../../layout/access";
import { Page } from "../../layout/Page";
import { useAccount } from "../../session/context";
import { ChangeError, LoadError, Loading } from "../../ui/Async";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { Dialog } from "../../ui/Dialog";
import { Checkbox, SelectField, TextField } from "../../ui/fields";
import { Notice } from "../../ui/Notice";
import { useNotify } from "../../ui/notifications";
import { PaginationBar } from "../../ui/PaginationBar";
import { SearchField } from "../../ui/SearchField";
import { Cell, HeaderCell, Row, Table } from "../../ui/Table";
import { Time } from "../../ui/Timestamp";
import { useUnsaved } from "../../ui/unsaved";
import { VirtualRows } from "../../ui/VirtualList";
import { keyOf, plain, raw } from "../../untrusted";
import { groupPath } from "./path";

const validGroupName = /^[a-z0-9][a-z0-9_-]{0,62}$/;

/** Reusable Record Groups visible to the account, with search and creation (specs/021). */
export function RecordGroupsPage() {
  const account = useAccount();
  const canCreate = account.administrator || isTenantAdmin(account);
  const navigate = useNavigate();
  const notify = useNotify();
  const [params] = useSearchParams();
  const search = params.get("search") ?? "";
  const { page, perPage, setPage, setPerPage } = useListPagination("groups", 100);
  const list = usePaginated(
    `record-groups/${search}/${String(page)}/${String(perPage)}`,
    (signal) =>
      api.listRecordGroups(
        search,
        perPage === "all" ? { perPage: "all" } : { page, perPage },
        signal,
      ),
  );
  const [creating, setCreating] = useState(false);

  const noZoneAccess = list.error instanceof ApiError && isProblem(list.error.problem, "forbidden");
  const groups = list.items;

  return (
    <Page
      title="Record groups"
      actions={
        canCreate && (
          <Button
            look="primary"
            onPress={() => {
              setCreating(true);
            }}
          >
            New record group
          </Button>
        )
      }
    >
      <div className="toolbar" role="search">
        <SearchField
          code
          param="search"
          label="Find a record group"
          placeholder="Name or description"
        />
      </div>

      {noZoneAccess ? (
        <Notice tone="info" title="No zone access">
          <p>
            No zones are assigned to your account yet, so you cannot view record groups. Ask an
            administrator for access.
          </p>
        </Notice>
      ) : (
        <>
          {list.error !== undefined && !list.loading && (
            <LoadError what="record groups" error={list.error} onRetry={list.reload} />
          )}
          {groups === undefined && list.loading && <Loading what="record groups" />}
          {groups !== undefined && list.totalCount === 0 && page === 1 && (
            <div className="empty">
              {search !== "" ? (
                <p>
                  No record group matches{" "}
                  <code>
                    <Data value={search} />
                  </code>
                  .
                </p>
              ) : canCreate ? (
                <p>There are no record groups yet. Create one to share records across zones.</p>
              ) : (
                <p>There are no record groups yet.</p>
              )}
            </div>
          )}
          {groups !== undefined && (list.totalCount > 0 || page > 1) && (
            <>
              {groups.length === 0 ? (
                <div className="empty">
                  <p>This page has no record groups.</p>
                </div>
              ) : (
                <Table
                  label="Record groups"
                  columns={["Group", "Description", "Record sets", "Linked zones", "Changed"]}
                >
                  <VirtualRows
                    items={groups}
                    enabled={perPage === "all"}
                    colSpan={5}
                    renderRow={(group) => (
                      <Row key={keyOf(group.name)}>
                        <HeaderCell className="code">
                          <Link to={groupPath(group.name)}>
                            <Data value={group.name} />
                          </Link>
                          {group.disabled && (
                            <>
                              {" "}
                              <Badge tone="warning">Disabled</Badge>
                            </>
                          )}
                          {group.allow_apex_ns && (
                            <>
                              {" "}
                              <Badge tone="info">Allow apex NS</Badge>
                            </>
                          )}
                          {group.tenant_id !== undefined &&
                            group.tenant_id !== null &&
                            group.tenant_id !== "" && (
                              <>
                                {" "}
                                <Badge tone="info">{group.tenant_id}</Badge>
                              </>
                            )}
                          {group.role !== undefined && (
                            <>
                              {" "}
                              <Badge tone="neutral">{group.role}</Badge>
                            </>
                          )}
                        </HeaderCell>
                        <Cell label="Description">
                          {raw(group.description) === raw("") ? (
                            <span className="muted">None</span>
                          ) : (
                            <Data value={group.description} />
                          )}
                        </Cell>
                        <Cell label="Record sets" className="number">
                          {group.rrset_count}
                          {group.inactive_rrset_count > 0 && (
                            <>
                              {" "}
                              <Badge tone="warning">{group.inactive_rrset_count} inactive</Badge>
                            </>
                          )}
                        </Cell>
                        <Cell label="Linked zones" className="number">
                          {group.zone_count}
                        </Cell>
                        <Cell label="Changed">
                          <Time value={group.updated_at} />
                        </Cell>
                      </Row>
                    )}
                  />
                </Table>
              )}
              <PaginationBar
                what="record groups"
                singular="record group"
                shownCount={groups.length}
                totalCount={list.totalCount}
                page={page}
                perPage={perPage}
                totalPages={list.totalPages}
                truncated={list.truncated}
                loading={list.loading}
                onPageChange={setPage}
                onPerPageChange={setPerPage}
                onSwitchToPaginated={() => {
                  setPerPage(100);
                }}
              />
            </>
          )}
        </>
      )}

      {creating && (
        <NewRecordGroupDialog
          onClose={() => {
            setCreating(false);
          }}
          onReload={list.reload}
          onCreated={(created) => {
            setCreating(false);
            notify(
              <>
                Record group <Data value={created.name} /> created.
              </>,
            );
            void navigate(groupPath(created.name));
          }}
        />
      )}
    </Page>
  );
}

interface NewRecordGroupDialogProps {
  onCreated: (group: RecordGroup) => void;
  onReload: () => void;
  onClose: () => void;
}

function NewRecordGroupDialog({ onCreated, onReload, onClose }: NewRecordGroupDialogProps) {
  const account = useAccount();
  const myAdminTenants = adminTenants(account);
  const allTenantsPages = usePages(
    account.administrator ? "tenants-new-group" : "tenants-new-group/none",
    (cursor, signal) =>
      account.administrator
        ? api.listTenants(cursor, signal)
        : Promise.resolve({ items: [], next_cursor: null }),
  );
  const tenantOptions = account.administrator
    ? [
        { value: "", label: "None (global record group)" },
        ...(allTenantsPages.items ?? []).map((t) => ({
          value: t.slug,
          label: `${t.slug} — ${plain(t.name)}`,
        })),
      ]
    : myAdminTenants.map((t) => ({
        value: t.slug,
        label: `${t.slug} — ${plain(t.name)}`,
      }));
  const [tenantId, setTenantId] = useState(() =>
    account.administrator ? "" : (myAdminTenants[0]?.slug ?? ""),
  );
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [allowApexNS, setAllowApexNS] = useState(false);
  const [disabled, setDisabled] = useState(false);
  const [localErrors, setLocalErrors] = useState<Record<string, string>>({});

  const dirty = name !== "" || description !== "" || allowApexNS || disabled;
  const { guard, forget } = useUnsaved(dirty ? "The new record group" : undefined);

  const create = useAction(async () => {
    const created = await unsureOf(
      api.createRecordGroup({
        name: name.trim(),
        description: description.trim(),
        allow_apex_ns: allowApexNS,
        disabled,
        ...(tenantId !== "" ? { tenant_id: tenantId } : {}),
      }),
      onReload,
    );
    forget();
    onCreated(created);
  });

  const close = () => {
    guard(() => {
      if (create.error !== undefined) onReload();
      onClose();
    });
  };

  const validate = (): Record<string, string> => {
    const found: Record<string, string> = {};
    const trimmed = name.trim();
    if (trimmed === "") {
      found.name = "Enter a group name.";
    } else if (!validGroupName.test(trimmed)) {
      found.name =
        "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores (up to 63 characters).";
    }
    if (description.trim().length > 500) {
      found.description = "Description has at most 500 characters.";
    }
    return found;
  };

  const clearLocal = (field: string) => {
    setLocalErrors((prev) =>
      field in prev ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== field)) : prev,
    );
  };

  const apiNameError = fieldError(create.error, "name");
  const apiDescError = fieldError(create.error, "description");
  const known = apiNameError !== undefined || apiDescError !== undefined;

  return (
    <Dialog title="New record group" onClose={close}>
      <form
        noValidate
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          const found = validate();
          setLocalErrors(found);
          if (Object.keys(found).length > 0) return;
          create.run();
        }}
      >
        {(tenantOptions.length > 1 || (!account.administrator && tenantOptions.length > 0)) && (
          <SelectField
            label="Tenant"
            value={tenantId}
            options={tenantOptions}
            onChange={setTenantId}
            error={fieldError(create.error, "tenant_id")}
            hint={
              account.administrator
                ? "Optional. Assign this record group to a tenant."
                : "New record groups belong to this tenant."
            }
          />
        )}
        <TextField
          code
          autoFocus
          label="Name"
          placeholder="std-site-01"
          hint="Lowercase letters, digits, hyphens and underscores (1 to 63 characters)."
          value={name}
          error={localErrors.name ?? apiNameError}
          onChange={(value) => {
            setName(value);
            clearLocal("name");
          }}
        />
        <TextField
          label="Description"
          placeholder="Standard web hosting records"
          hint="Optional summary of what this record group supplies (up to 500 characters)."
          value={description}
          error={localErrors.description ?? apiDescError}
          onChange={(value) => {
            setDescription(value);
            clearLocal("description");
          }}
        />
        <Checkbox
          label="Allow apex NS records (@ NS)"
          hint="Off by default so record groups cannot accidentally override zone delegations."
          checked={allowApexNS}
          onChange={setAllowApexNS}
        />
        <Checkbox
          label="Start disabled"
          hint="Disabled groups keep their records and zone links without supplying DNS answers."
          checked={disabled}
          onChange={setDisabled}
        />
        <ChangeError
          title="Could not create the record group"
          change={create}
          known={known}
          advice="Close this to see whether the group is on the list, or try again: if it was already created, the server refuses a duplicate name."
        />
        <div className="dialog-actions">
          <Button onPress={close}>Cancel</Button>
          <Button type="submit" look="primary" isPending={create.pending}>
            Create record group
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
