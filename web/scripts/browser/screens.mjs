// What each page offers to each role (specs/010). The test opens every address of
// src/routes.tsx as each of these people, finds every link, button and checkbox on the
// screen and fails when:
//   - a page has no rule here for one of them;
//   - an action that the role has is missing, or one that the API would refuse is there;
//   - a control is in none of the lists below, so a new one also has to say whose it is.

/** Who opens the pages, and in which zone. `tabs` are the sections of a zone they see. */
export const people = {
  administrator: {
    account: "admin",
    zone: "example.net",
    menu: ["administration"],
    tabs: ["TSIG keys", "settings"],
  },
  editor: { account: "editor", zone: "example.net", menu: [], tabs: ["TSIG keys"] },
  reader: { account: "viewer", zone: "example.net", menu: [], tabs: [] },
  // The same account, in a zone where it only reads.
  "editor of another zone": { account: "editor", zone: "example.org", menu: [], tabs: [] },
};

/** Actions and pages that not everybody has, by the names of their controls. */
const restricted = {
  administration:
    /^(Tenants|Accounts|Servers|Logs|Query logging and debug|Logged queries|Audit|Access|Server TLS & ACME|System Keys|Go to the accounts|See the servers|Change (query logging|debug mode))$/,
  "TSIG keys": /^TSIG keys$/,
  "keys TSIG tab": /^TSIG Keys$/,
  settings: /^(Settings|Change it)$/,
  "create zones":
    /^(New zone|New reverse zone|Create (the first one|zone|\d+ zones|only .+)|Enable automatic wildcard certificate \(zone \+ \*\.zone\))$/,
  "delete the zone": /^Delete zone…$/,
  "change records":
    /^(Add record set|Open editor|(Edit|Delete|Select) \S+ [A-Z0-9]+|Override locally \S+ [A-Z0-9]+)$/,
  "restore records": /^(Undo this batch|Restore|Compare with now) /,
  "change TSIG keys":
    /^(New( TSIG)? key|(Edit scope of|Rotate) [a-z0-9-]+(\.[a-z0-9-]+)*|Delete (?!certificate$)[a-z0-9-]+(\.[a-z0-9-]+)*|Export (?!queries$)[a-z0-9-]+(\.[a-z0-9-]+)*)$/,
  "change views": /^(New view|(Edit|Delete) view [a-z0-9][a-z0-9_-]*)$/,
  "change generate": /^(New rule|(Edit|Delete) generate rule [0-9A-Za-z_-]+)$/,
  "change DNSSEC":
    /^(Turn DNSSEC (on|off)|Confirm (the|that)|Change the (key|proof)|Cancel the key|Keep DNSSEC on|Import (DNSSEC )?key|Export (private key \d+|DNSSEC key \d+ of \S+)).*$/,
  "create record certificates": /^New record certificate$/,
  "manage certificates":
    /^(Check \/ Renew now|Upload manual certificate|Revoke|Delete certificate|Save certificate settings|Enable automatic certificate|Enable DNS-01 per-record self-service|Include zone apex|Include wildcard \(\*\.zone\)|Rotate private key on each renewal)$/,
  "download certificates":
    /^(Download privkey\.pem|Download bundle JSON|Encrypt private key with passphrase \(optional\))$/,
  "roll zone acme": /^Roll account key for [a-z0-9][a-z0-9_.-]*$/,
  "manage vault keys": /^New managed key$/,
  "manage server TLS":
    /^(Export (TLS private|ACME account) key|Download .+ PEM|Allow expired certificate.*|Install certificate|Generate CSR|Cancel pending CSR|Complete CSR|Renew certificate|Roll ACME account key)$/,
  "manage system keys": /^(Rotate master key|Generate secret)$/,
  "turn logs on and off": /^Turn (query logging|debug mode) (on|off)$/,
  "export queries": /^Export queries$/,
  "send notify": /^Send NOTIFY$/,
  "change transfers":
    /^(Resync now|Add (transfer rule|NOTIFY target|primary|NOTIFY rule|group profile)|Remove (transfer rule|NOTIFY target|primary|NOTIFY rule|group profile) \d+|Rule \d+ (TCP|XoT|XoQ)|Notify zone NS records|Enable DNS UPDATE forwarding|Require TSIG|Save transfer configuration|Add member|Update COO|Remove member .+)$/,
  "change zone settings":
    /^(Enable zone|Disable zone|Turn ECS (on|off)|Save routing options|Enable dynamic Auto-PTR synthesis.*|Save protocol options|Save tenant|Export BIND zone file|Overwrite existing non-apex records|Validate import \(dry run\)|Import records|Clone zone|Resync now|Add group|Save record groups|Move (up|down) [a-z0-9][a-z0-9_-]*|Detach [a-z0-9][a-z0-9_-]*|Remove [a-z0-9][a-z0-9_-]*)$/,
  "manage record groups": /^(New record group|Delete record group…)$/,
  "attach record groups":
    /^(Attach to zones|(Select|Detach) [a-z0-9-]+(\.[a-z0-9-]+)+( \([a-z0-9_-]+\))?)$/,
  "change record group settings":
    /^(Disable record group|Allow apex NS records \(@ NS\)|Save settings|Save group tenant)$/,
  "change accounts":
    /^(New account|Save|Administrator|Give access|Give group access|Configure .+|Close .+|Make (editor|viewer) in .+|Remove access to .+|Add to tenant|Remove from tenant .+|Reset password…|Deactivate|Activate|Delete account…)$/,
  "manage tenants":
    /^(New tenant|Delete tenant…|Add tenant member|Save tenant settings|Permissions for .+|Remove .+ from .+|New zone in tenant)$/,
  "change the group": /^(Read again|Retire .+)$/,
};

/** Controls for whoever sees the page: reading, moving around and the own account. */
const free = [
  /^(udns-server|Zones|Record groups|Keys|DNSSEC Keys|Zone Certificates|Managed Keys|Sign in|Sign out|Cancel|Your account, \w+|Go to the zones|Go to record groups|Go to tenants)$/,
  /^(Records|Generate \(\$GENERATE\)|Views|DNSSEC|Certificate|Transfers|History|Linked zones)$/,
  /^TLS: .+ certificate for \S+$/,
  /^(Download (cert|chain|fullchain|pubkey)\.pem|Download SHA256SUMS|Inspect version \d+)$/,
  /^Manage key [a-z0-9][a-z0-9_.-]*( of \S+)?$/,
  /^Records in [a-z0-9][a-z0-9_-]*$/,
  /^(Manage views|Manage \$GENERATE rules|Switch to Default view|Show inherited|Test)$/,
  /^(Load more|Show all \d+|Show (?:it|them)|Only inactive \(\d+\)|Copy .+)$/,
  /^(List|Tree|Domain tree|Search|Search all records|Open full view|Open group record|Include disabled|Clear filter|Reset filters|Clear highlight)$/,
  /^(First page|Previous page|Next page|Last page|Page \d+|Switch to paginated view|Load more children)$/,
  /^Group: [a-z0-9][a-z0-9_-]*$/,
  /^(Show|Hide) \d+ changes? of .+$/,
  /^(Change password|change it here|New token|Revoke .+)$/,
  // A zone or FQDN in a list, which always has a dot: a single word may be an action without a rule.
  /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/,
  // Seeded accounts, record groups, and tenants of src/mock/state.ts.
  /^(admin|editor|viewer|newcomer|former|acme-admin|acme-viewer|std-site-01|mail-common|acme|beta)$/,
];

/** The groups of `restricted` that a control belongs to, or undefined when it has no rule. */
export function groupsOf(name) {
  const groups = Object.keys(restricted).filter((group) => restricted[group].test(name));
  return groups.length > 0 || free.some((pattern) => pattern.test(name)) ? groups : undefined;
}

/** The page is not for this person, who sees the same as in an address that does not exist. */
const refused = false;
const everybody = (can) => Object.fromEntries(Object.keys(people).map((name) => [name, can]));
const administratorOnly = (can) => ({ ...everybody(refused), administrator: can });

/**
 * By address pattern: the heading, and what each person can do there. "{zone}" is the zone of
 * the person, who also has the `menu` and the `tabs` above.
 */
export const rules = {
  "/login": { heading: "Zones", ...everybody([]), administrator: ["create zones"] },
  "/": { heading: "Zones", ...everybody([]), administrator: ["create zones"] },
  "/zones": { heading: "Zones", ...everybody([]), administrator: ["create zones"] },
  "/tree": { heading: "Domain tree", ...everybody([]), administrator: ["create zones"] },
  "/search": { heading: "Search records", ...everybody([]) },
  "/zones/new": { heading: "New zone", ...administratorOnly(["create zones"]) },
  "/zones/new-reverse": { heading: "New reverse zone", ...administratorOnly(["create zones"]) },
  "/zones/:zone": {
    heading: "{zone} Records",
    administrator: ["change records"],
    editor: ["change records"],
    reader: [],
    "editor of another zone": [],
  },
  "/zones/:zone/generate": {
    heading: "{zone} Generate ($GENERATE)",
    administrator: ["change generate"],
    editor: [],
    reader: [],
    "editor of another zone": [],
  },
  "/zones/:zone/views": {
    heading: "{zone} Views",
    administrator: ["change views"],
    editor: [],
    reader: [],
    "editor of another zone": [],
  },
  "/zones/:zone/dnssec": {
    heading: "{zone} DNSSEC",
    administrator: ["change DNSSEC"],
    editor: [],
    reader: [],
    "editor of another zone": [],
  },
  "/zones/:zone/certificate": {
    heading: "{zone} Certificate",
    administrator: ["create record certificates", "manage certificates", "download certificates"],
    editor: ["create record certificates"],
    reader: [],
    "editor of another zone": [],
  },
  "/zones/:zone/transfers": {
    heading: "{zone} Transfers",
    administrator: ["send notify", "change transfers"],
    editor: [],
    reader: [],
    "editor of another zone": [],
  },
  "/zones/:zone/history": {
    heading: "{zone} History",
    administrator: ["restore records"],
    editor: ["restore records"],
    reader: [],
    "editor of another zone": [],
  },
  "/zones/:zone/tsig-keys": {
    heading: "{zone} TSIG keys",
    administrator: ["change TSIG keys"],
    editor: ["change TSIG keys"],
    reader: refused,
    "editor of another zone": refused,
  },
  "/zones/:zone/settings": {
    heading: "{zone} Settings",
    ...administratorOnly([
      "turn logs on and off",
      "change zone settings",
      "send notify",
      "delete the zone",
    ]),
  },
  "/record-groups": {
    heading: "Record groups",
    ...everybody([]),
    administrator: ["manage record groups"],
  },
  "/record-groups/:group": {
    heading: "std-site-01 Records",
    ...everybody([]),
    administrator: ["change records"],
  },
  "/record-groups/:group/zones": {
    heading: "std-site-01 Linked zones",
    administrator: ["attach record groups"],
    editor: ["attach record groups"],
    reader: [],
    "editor of another zone": ["attach record groups"],
  },
  "/record-groups/:group/history": {
    heading: "std-site-01 History",
    ...everybody([]),
    administrator: ["restore records"],
  },
  "/record-groups/:group/settings": {
    heading: "std-site-01 Settings",
    ...administratorOnly(["change record group settings", "manage record groups"]),
  },
  "/tenants": { heading: "Tenants", ...administratorOnly(["manage tenants"]) },
  "/tenants/:tenant": {
    heading: "Tenant acme",
    ...administratorOnly(["manage tenants", "create zones"]),
  },
  "/keys": {
    heading: "DNSSEC Keys",
    administrator: ["change DNSSEC", "keys TSIG tab"],
    editor: ["keys TSIG tab"],
    reader: [],
    "editor of another zone": ["keys TSIG tab"],
  },
  "/keys/tsig": {
    heading: "TSIG Keys",
    administrator: ["change TSIG keys", "keys TSIG tab"],
    editor: ["change TSIG keys", "keys TSIG tab"],
    reader: refused,
    "editor of another zone": ["change TSIG keys", "keys TSIG tab"],
  },
  "/keys/zone-certificates": {
    heading: "Zone Certificates",
    administrator: ["keys TSIG tab", "roll zone acme"],
    editor: ["keys TSIG tab"],
    reader: [],
    "editor of another zone": ["keys TSIG tab"],
  },
  "/keys/managed": {
    heading: "Managed Keys",
    administrator: ["keys TSIG tab", "manage vault keys"],
    editor: ["keys TSIG tab"],
    reader: [],
    "editor of another zone": ["keys TSIG tab"],
  },
  "/keys/tls": {
    heading: "Server TLS & ACME",
    ...administratorOnly(["keys TSIG tab", "manage server TLS"]),
  },
  "/keys/system": {
    heading: "System Keys",
    ...administratorOnly(["keys TSIG tab", "manage system keys"]),
  },
  "/account": { heading: "Your account", ...everybody([]) },
  "/password": { heading: "Change password", bare: true, ...everybody([]) },
  "/users": { heading: "Accounts", ...administratorOnly(["change accounts"]) },
  "/users/:user": { heading: "Account editor", ...administratorOnly(["change accounts"]) },
  "/servers": { heading: "Servers", ...administratorOnly(["change the group"]) },
  "/logs": { heading: "Query logging and debug", ...administratorOnly(["turn logs on and off"]) },
  "/logs/queries": { heading: "Logged queries", ...administratorOnly(["export queries"]) },
  "/logs/audit": { heading: "Audit", ...administratorOnly([]) },
  "/logs/access": { heading: "Access", ...administratorOnly([]) },
  "/*": { heading: "Page not found", ...everybody([]) },
  // Ends the session: always the last one.
  "/sign-out": { heading: "Sign in", bare: true, ...everybody([]) },
};

/** Other states of the same pages, with other data. */
export const states = [
  { path: "/zones?search=nothing-like-this", heading: "Zones", can: ["create zones"] },
  { path: "/search?q=www.example.net", heading: "Search records", can: [] },
  {
    path: "/zones/example.net?highlight=www:A",
    heading: "example.net Records",
    can: ["change records"],
  },
  { path: "/zones/big.example.net", heading: "big.example.net Records", can: ["change records"] },
  {
    path: "/zones/example.net?view=internal",
    heading: "example.net Records",
    can: ["change records"],
  },
  {
    path: "/zones/2.0.192.in-addr.arpa/generate",
    heading: "2.0.192.in-addr.arpa Generate ($GENERATE)",
    can: ["change generate"],
  },
  ...["example.org", "example.com", "corp.example.net", "old.example.org", "shop.example.com"].map(
    (zone) => ({
      path: `/zones/${zone}/dnssec`,
      heading: `${zone} DNSSEC`,
      can: ["change DNSSEC"],
    }),
  ),
  {
    path: "/zones/shop.example.com/settings",
    heading: "shop.example.com Settings",
    can: ["turn logs on and off", "change zone settings", "send notify", "delete the zone"],
  },
  { path: "/zones/nothing.example", heading: "Zone not found", can: [] },
  { path: "/record-groups/no-such-group", heading: "Record group not found", can: [] },
  { path: "/tenants/no-such-tenant", heading: "Tenant not found", can: [] },
  { path: "/users/admin", heading: "Account admin", can: ["change accounts"] },
  { path: "/users/nobody", heading: "Account not found", can: [] },
  { as: "editor", path: "/zones/shop.example.com", can: ["change records"] },
  { as: "editor", path: "/zones/example.com", heading: "Zone not found", can: [] },
  { as: "reader", path: "/zones/example.com/settings", heading: "Zone not found", can: [] },
].map((state) => ({
  as: "administrator",
  heading: `${state.path.split("/")[2]} Records`,
  ...state,
}));

/** Address to open for a route: every parameter has data that exists. */
export function addressOf(route, zone) {
  return route
    .replace(":zone", zone)
    .replace(":group", "std-site-01")
    .replace(":tenant", "acme")
    .replace(":user", "editor")
    .replace("*", "no/such");
}

/** Every address that a person opens, in order, with what must be there. */
export function visits(name, routes) {
  const { zone, menu, tabs } = people[name];
  const groupTabs = name === "administrator" ? ["settings"] : [];
  const list = [];
  for (const route of routes) {
    const rule = rules[route];
    const can = rule?.[name];
    if (can === undefined) throw new Error(`screens.mjs has no rule for ${route} as ${name}`);
    const path = addressOf(route, zone);
    if (can === refused) list.push({ path, heading: "Page not found", can: menu, refused: true });
    else {
      list.push({
        path,
        heading: rule.heading.replace("{zone}", zone),
        can: [
          ...can,
          ...(rule.bare ? [] : menu),
          ...(route.includes(":zone") ? tabs : []),
          ...(route.includes(":group") ? groupTabs : []),
        ],
      });
    }
  }
  for (const { as, path, heading, can } of states) {
    if (as !== name) continue;
    const inZone = path.startsWith("/zones/") && !heading.endsWith("not found");
    const inGroup = path.startsWith("/record-groups/") && !heading.endsWith("not found");
    list.push({
      path,
      heading,
      can: [...can, ...menu, ...(inZone ? tabs : []), ...(inGroup ? groupTabs : [])],
    });
  }
  const last = ({ path }) => (path === "/sign-out" ? 1 : 0);
  return list.sort((a, b) => last(a) - last(b));
}
