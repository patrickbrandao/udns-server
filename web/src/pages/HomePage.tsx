import { Page } from "../layout/Page";

/** Start page of the interface. */
export function HomePage() {
  return (
    <Page title="Overview">
      <p>
        This is the web interface of udns-server, an authoritative DNS server. The screens for
        zones, records, DNSSEC and accounts appear here as they become available.
      </p>
    </Page>
  );
}
