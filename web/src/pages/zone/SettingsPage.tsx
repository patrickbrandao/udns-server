import { useState } from "react";
import { useNavigate } from "react-router";
import { api, mayBeDone } from "../../api/client";
import { useAction } from "../../hooks/useAction";
import { ChangeError } from "../../ui/Async";
import { Button } from "../../ui/Button";
import { Data } from "../../ui/Data";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { SelectField, TextField } from "../../ui/fields";
import { useNotify } from "../../ui/notifications";
import { Time } from "../../ui/Timestamp";
import { useUnsavedRegistry } from "../../ui/unsaved";
import { plain } from "../../untrusted";
import { useZone } from "./context";

/** What only administrators change in a zone: query logging and deletion. */
export function SettingsPage() {
  const { zone, reload, replace, drop } = useZone();
  const { forget } = useUnsavedRegistry();
  const navigate = useNavigate();
  const notify = useNotify();
  const [hours, setHours] = useState("24");
  const [deleting, setDeleting] = useState(false);
  const [confineChoice, setConfineChoice] = useState(() =>
    zone.confine_to_zone === true ? "on" : zone.confine_to_zone === false ? "off" : "inherit",
  );
  const [reportMode, setReportMode] = useState(() =>
    zone.report_channel === null || zone.report_channel === undefined
      ? "inherit"
      : plain(zone.report_channel) === ""
        ? "off"
        : "custom",
  );
  const [reportDomain, setReportDomain] = useState(() =>
    zone.report_channel === null || zone.report_channel === undefined
      ? ""
      : plain(zone.report_channel),
  );
  const { enabled } = zone.query_log;
  const ecsEnabled = zone.ecs_enabled;
  const toggle = useAction(async () => {
    const end = hours === "" ? null : Number(hours);
    try {
      replace(await api.setZoneQueryLog(zone, { enabled: !enabled, hours: enabled ? null : end }));
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify(enabled ? "Query logging is off." : "Query logging is on.");
  });
  const isSecondary = zone.kind === "secondary" || zone.kind === "secondary_catalog";
  const sendNotify = useAction(async () => {
    const res = await api.notifyZone(zone.name);
    notify(
      res.notify_failed > 0
        ? `NOTIFY sent to ${String(res.sent)} target(s) (${String(res.notify_failed)} failed).`
        : `NOTIFY sent to ${String(res.sent)} target(s).`,
    );
  });
  const triggerResync = useAction(async () => {
    await api.resyncZone(zone.name);
    notify("Zone resynchronization scheduled.");
  });
  const toggleEcs = useAction(async () => {
    try {
      replace(await api.setZoneEcs(zone, { enabled: !ecsEnabled }));
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify(
      ecsEnabled
        ? "EDNS Client Subnet is off for this zone."
        : "EDNS Client Subnet is on for this zone.",
    );
  });
  const saveProtocolOptions = useAction(async () => {
    const confine = confineChoice === "on" ? true : confineChoice === "off" ? false : null;
    const report =
      reportMode === "inherit" ? null : reportMode === "off" ? "" : reportDomain.trim();
    try {
      replace(
        await api.setZoneOptions(zone, {
          confine_to_zone: confine,
          report_channel: report,
        }),
      );
    } catch (error) {
      if (mayBeDone(error)) drop();
      throw error;
    }
    notify("DNS protocol options saved.");
  });

  return (
    <div className="stack-wide form-narrow">
      <section aria-labelledby="query-log">
        <h2 id="query-log">Query logging</h2>
        <p>
          {enabled ? (
            <>
              On for this zone, in every server
              {zone.query_log.until === null ? (
                ", with no end set."
              ) : (
                <>
                  , until <Time value={zone.query_log.until} />.
                </>
              )}
            </>
          ) : (
            "Off. When on, every server writes each query to this zone in its query log, with the address of who asks."
          )}
        </p>
        {!enabled && (
          <SelectField
            label="For how long"
            value={hours}
            options={[
              { value: "1", label: "1 hour" },
              { value: "4", label: "4 hours" },
              { value: "24", label: "24 hours" },
              { value: "72", label: "72 hours" },
              { value: "", label: "Until I turn it off" },
            ]}
            onChange={setHours}
          />
        )}
        <ChangeError
          title="Could not change query logging"
          change={toggle}
          advice="Read the zone before you try again."
          onRead={() => {
            toggle.settle();
            reload();
          }}
        />
        <p>
          <Button isPending={toggle.pending} onPress={toggle.run}>
            {enabled ? "Turn query logging off" : "Turn query logging on"}
          </Button>
        </p>
      </section>
      <section aria-labelledby="zone-ecs">
        <h2 id="zone-ecs">EDNS Client Subnet (ECS)</h2>
        <p>
          {ecsEnabled
            ? "On. Public views of this zone evaluate truncated EDNS Client Subnet prefixes (at most /24 for IPv4 and /56 for IPv6) and return SCOPE PREFIX-LENGTH. Private views always ignore ECS."
            : "Off. Queries for this zone ignore EDNS Client Subnet options and select views strictly by the resolver source IP."}
        </p>
        <ChangeError
          title="Could not change EDNS Client Subnet"
          change={toggleEcs}
          advice="Read the zone before you try again."
          onRead={() => {
            toggleEcs.settle();
            reload();
          }}
        />
        <p>
          <Button isPending={toggleEcs.pending} onPress={toggleEcs.run}>
            {ecsEnabled ? "Turn ECS off" : "Turn ECS on"}
          </Button>
        </p>
      </section>
      <section aria-labelledby="zone-protocol-options">
        <h2 id="zone-protocol-options">DNS protocol options</h2>
        <p>
          Override server-wide zone isolation (confine-to-zone) and RFC 9567 DNS Error Reporting
          (report channel) for this zone, or inherit the server configuration.
        </p>
        <SelectField
          label="Confine answers to this zone"
          value={confineChoice}
          options={[
            { value: "inherit", label: "Inherit server default" },
            { value: "on", label: "On (isolate from other local zones)" },
            { value: "off", label: "Off" },
          ]}
          onChange={setConfineChoice}
        />
        <SelectField
          label="DNS error reporting (RFC 9567)"
          value={reportMode}
          options={[
            { value: "inherit", label: "Inherit server default" },
            { value: "off", label: "Disabled for this zone" },
            { value: "custom", label: "Custom monitoring agent domain" },
          ]}
          onChange={setReportMode}
        />
        {reportMode === "custom" && (
          <TextField
            label="Report channel agent domain"
            hint="Domain name of the RFC 9567 monitoring agent, e.g. agent.example.net."
            value={reportDomain}
            onChange={setReportDomain}
            code
          />
        )}
        <ChangeError
          title="Could not change DNS protocol options"
          change={saveProtocolOptions}
          advice="Read the zone before you try again."
          onRead={() => {
            saveProtocolOptions.settle();
            reload();
          }}
        />
        <p>
          <Button isPending={saveProtocolOptions.pending} onPress={saveProtocolOptions.run}>
            Save protocol options
          </Button>
        </p>
      </section>
      <section aria-labelledby="zone-transfers">
        <h2 id="zone-transfers">Zone transfers</h2>
        <p>
          Zone role: <code>{zone.kind}</code>.
          {isSecondary
            ? " Records are transferred from configured primary servers and are read-only locally."
            : " Outbound AXFR/IXFR/XoT/XoQ transfers are refused by default until allow_transfer rules are configured."}
        </p>
        {isSecondary ? (
          <>
            <ChangeError
              title="Could not resynchronize zone"
              change={triggerResync}
              advice="Check the primary servers and try again."
            />
            <p>
              <Button isPending={triggerResync.pending} onPress={triggerResync.run}>
                Resync now
              </Button>
            </p>
          </>
        ) : (
          <>
            <ChangeError
              title="Could not send NOTIFY"
              change={sendNotify}
              advice="Check the NOTIFY targets and try again."
            />
            <p>
              <Button isPending={sendNotify.pending} onPress={sendNotify.run}>
                Send NOTIFY
              </Button>
            </p>
          </>
        )}
      </section>
      <section aria-labelledby="delete-zone">
        <h2 id="delete-zone">Delete the zone</h2>
        <p>
          Every server stops answering for it, and its records, keys and history are lost. Creating
          it again does not bring them back.
        </p>
        <Button
          look="danger"
          onPress={() => {
            setDeleting(true);
          }}
        >
          Delete zone…
        </Button>
      </section>
      {deleting && (
        <ConfirmDialog
          title="Delete zone"
          action="Delete zone"
          failure="Could not delete the zone"
          typed={zone.name}
          onClose={() => {
            setDeleting(false);
          }}
          onRead={reload}
          onConfirm={async () => {
            await api.deleteZone(zone);
            // Leaving must not ask about changes to a zone that no longer exists.
            forget();
            notify(
              <>
                Zone <Data value={zone.name} /> deleted.
              </>,
            );
            await navigate("/zones");
          }}
        >
          <p>
            <code>
              <Data value={zone.name} />
            </code>{" "}
            and its {zone.rrset_count} record sets are deleted from every server. This cannot be
            undone.
          </p>
        </ConfirmDialog>
      )}
    </div>
  );
}
