package metrics

import (
	"bytes"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/server"
)

func TestTransferCollector(t *testing.T) {
	col := TransferCollector(func() server.TransferStats {
		return server.TransferStats{
			XFROut: []server.XFRCounterSample{
				{Protocol: "tcp", Type: "axfr", Result: "ok", Count: 3},
				{Protocol: "xoq", Type: "ixfr", Result: "refused", Count: 1},
			},
			XFRIn: []server.XFRCounterSample{
				{Protocol: "xot", Type: "axfr", Result: "ok", Count: 2},
			},
			NotifySent: []server.ResultCounterSample{
				{Result: "ok", Count: 5},
			},
			SecondaryExpire: []server.SecondaryExpireSample{
				{Zone: "sec.example", Seconds: 3600},
			},
			CatalogMembers: []server.CatalogMembersSample{
				{Zone: "cat.example", Members: 4},
			},
			UpdateForwarded: []server.ResultCounterSample{
				{Result: "ok", Count: 2},
			},
		}
	})
	var buf bytes.Buffer
	w := NewWriter(&buf)
	col.Collect(w)
	if err := w.Err(); err != nil {
		t.Fatalf("Writer.Err() = %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`udns_xfr_out_total{protocol="tcp",type="axfr",result="ok"} 3`,
		`udns_xfr_out_total{protocol="xoq",type="ixfr",result="refused"} 1`,
		`udns_xfr_in_total{protocol="xot",type="axfr",result="ok"} 2`,
		`udns_notify_sent_total{result="ok"} 5`,
		`udns_secondary_expire_seconds{zone="sec.example"} 3600`,
		`udns_catalog_members{zone="cat.example"} 4`,
		`udns_update_forwarded_total{result="ok"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q:\n%s", want, out)
		}
	}
}
