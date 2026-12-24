package metrics

import "github.com/patrickbrandao/udns-server/internal/server"

// TransferCollector writes Prometheus metrics for zone transfers, DNS NOTIFY,
// Secondary zone expiration, Catalog Zones, and Update Forwarding (specs/019, specs/014, D-0062).
func TransferCollector(stats func() server.TransferStats) Collector {
	return CollectorFunc(func(w *Writer) {
		if stats == nil {
			return
		}
		s := stats()
		w.Family("udns_xfr_out_total", "Outbound zone transfers served, by protocol, type and result.", Counter)
		for _, c := range s.XFROut {
			w.Sample(float64(c.Count), L("protocol", c.Protocol), L("type", c.Type), L("result", c.Result))
		}
		w.Family("udns_xfr_in_total", "Inbound zone transfers attempted for Secondary zones, by protocol, type and result.", Counter)
		for _, c := range s.XFRIn {
			w.Sample(float64(c.Count), L("protocol", c.Protocol), L("type", c.Type), L("result", c.Result))
		}
		w.Family("udns_notify_sent_total", "Outbound DNS NOTIFY messages sent, by result.", Counter)
		for _, c := range s.NotifySent {
			w.Sample(float64(c.Count), L("result", c.Result))
		}
		w.Family("udns_secondary_expire_seconds", "Seconds remaining until local expiration of each Secondary zone.", Gauge)
		for _, z := range s.SecondaryExpire {
			w.Sample(z.Seconds, L("zone", z.Zone))
		}
		w.Family("udns_catalog_members", "Number of member zones tracked by each Catalog Zone.", Gauge)
		for _, c := range s.CatalogMembers {
			w.Sample(float64(c.Members), L("zone", c.Zone))
		}
		w.Family("udns_update_forwarded_total", "DNS UPDATE messages forwarded from Secondary zones to external Primaries, by result.", Counter)
		for _, c := range s.UpdateForwarded {
			w.Sample(float64(c.Count), L("result", c.Result))
		}
	})
}
