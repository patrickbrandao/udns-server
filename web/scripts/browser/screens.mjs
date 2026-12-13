// Every address of src/routes.tsx, with the account that opens it. `absent` lists actions
// that the API would refuse to that account, and that must not be on the screen.
const adminNav = /^(Accounts|Servers|Logs)$/;
const changes = /^(Add|Edit|Delete|Undo|Restore|Retire|Turn|Change the|Select)\b/;

export const screens = {
  admin: [
    { path: "/zones", heading: "Zones" },
    { path: "/zones?search=nothing-like-this", heading: "Zones" },
    { path: "/zones/new", heading: "New zone" },
    { path: "/zones/new-reverse", heading: "New reverse zone" },
    { path: "/zones/example.net", heading: "example.net Records" },
    { path: "/zones/big.example.net", heading: "big.example.net Records" },
    { path: "/zones/example.net/dnssec", heading: "example.net DNSSEC" },
    { path: "/zones/example.org/dnssec", heading: "example.org DNSSEC" },
    { path: "/zones/example.com/dnssec", heading: "example.com DNSSEC" },
    { path: "/zones/corp.example.net/dnssec", heading: "corp.example.net DNSSEC" },
    { path: "/zones/old.example.org/dnssec", heading: "old.example.org DNSSEC" },
    { path: "/zones/shop.example.com/dnssec", heading: "shop.example.com DNSSEC" },
    { path: "/zones/example.net/history", heading: "example.net History" },
    { path: "/zones/example.net/tsig-keys", heading: "example.net TSIG keys" },
    { path: "/zones/shop.example.com/settings", heading: "shop.example.com Settings" },
    { path: "/zones/example.org/settings", heading: "example.org Settings" },
    { path: "/zones/nothing.example", heading: "Zone not found" },
    { path: "/account", heading: "Your account" },
    { path: "/password", heading: "Change password" },
    { path: "/users", heading: "Accounts" },
    { path: "/users/admin", heading: "Account admin" },
    { path: "/users/editor", heading: "Account editor" },
    { path: "/users/nobody", heading: "Account not found" },
    { path: "/servers", heading: "Servers" },
    { path: "/logs", heading: "Query logging and debug" },
    { path: "/logs/audit", heading: "Audit" },
    { path: "/logs/access", heading: "Access" },
    { path: "/no/such/page", heading: "Page not found" },
  ],
  editor: [
    { path: "/zones", heading: "Zones", absent: [adminNav, /^New/] },
    { path: "/zones/example.net", heading: "example.net Records", absent: [/^Settings$/] },
    { path: "/zones/example.org", heading: "example.org Records", absent: [changes, /^TSIG/] },
    { path: "/zones/example.net/dnssec", heading: "example.net DNSSEC", absent: [changes] },
    { path: "/account", heading: "Your account" },
    { path: "/zones/new", heading: "Page not found" },
    { path: "/users", heading: "Page not found" },
    { path: "/servers", heading: "Page not found" },
    { path: "/logs", heading: "Page not found" },
    { path: "/zones/example.com", heading: "Zone not found" },
  ],
  viewer: [
    {
      path: "/zones/example.net",
      heading: "example.net Records",
      absent: [changes, /^TSIG|^Settings$/],
    },
    { path: "/zones/example.net/history", heading: "example.net History", absent: [changes] },
    { path: "/zones/example.net/dnssec", heading: "example.net DNSSEC", absent: [changes] },
  ],
};
