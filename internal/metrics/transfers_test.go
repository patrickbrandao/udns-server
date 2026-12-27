package metrics

import (
	"bytes"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/server"
)

func TestTransferCollector(t *testing.T) {
	sampleStats := func() server.TransferStats {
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
				{Zone: "sec1.example", Seconds: 3600},
				{Zone: "sec2.example", Seconds: 900},
			},
			CatalogMembers: []server.CatalogMembersSample{
				{Zone: "cat1.example", Members: 4},
				{Zone: "cat2.example", Members: 3},
			},
			UpdateForwarded: []server.ResultCounterSample{
				{Result: "ok", Count: 2},
			},
		}
	}

	// Default mode: aggregate gauges without unbounded per-zone labels (specs/014, specs/019).
	var buf bytes.Buffer
	w := NewWriter(&buf)
	TransferCollector(sampleStats).Collect(w)
	if err := w.Err(); err != nil {
		t.Fatalf("Writer.Err() = %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`udns_xfr_out_total{protocol="tcp",type="axfr",result="ok"} 3`,
		`udns_xfr_out_total{protocol="xoq",type="ixfr",result="refused"} 1`,
		`udns_xfr_in_total{protocol="xot",type="axfr",result="ok"} 2`,
		`udns_notify_sent_total{result="ok"} 5`,
		"udns_secondary_expire_seconds 900\n",
		"udns_catalog_members 7\n",
		`udns_update_forwarded_total{result="ok"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `zone="`) {
		t.Errorf("default TransferCollector must not emit per-zone labels:\n%s", out)
	}

	// Empty secondary zones must omit udns_secondary_expire_seconds in default mode.
	buf.Reset()
	w = NewWriter(&buf)
	TransferCollector(func() server.TransferStats { return server.TransferStats{} }).Collect(w)
	if err := w.Err(); err != nil {
		t.Fatalf("Writer.Err() empty = %v", err)
	}
	emptyOut := buf.String()
	if strings.Contains(emptyOut, "udns_secondary_expire_seconds") {
		t.Errorf("expected udns_secondary_expire_seconds omitted when no secondary zones exist:\n%s", emptyOut)
	}
	if !strings.Contains(emptyOut, "udns_catalog_members 0\n") {
		t.Errorf("expected udns_catalog_members 0 when no catalogs exist:\n%s", emptyOut)
	}

	// Nil stats callback is a safe no-op.
	buf.Reset()
	w = NewWriter(&buf)
	TransferCollector(nil).Collect(w)
	if err := w.Err(); err != nil || buf.Len() != 0 {
		t.Fatalf("nil stats collector: err=%v buf=%q", err, buf.String())
	}

	// Opt-in PerZone mode emits per-zone labels when explicitly enabled.
	buf.Reset()
	w = NewWriter(&buf)
	TransferCollectorWithOptions(sampleStats, TransferCollectorOptions{PerZone: true}).Collect(w)
	if err := w.Err(); err != nil {
		t.Fatalf("Writer.Err() PerZone = %v", err)
	}
	pzOut := buf.String()
	for _, want := range []string{
		`udns_secondary_expire_seconds{zone="sec1.example"} 3600`,
		`udns_secondary_expire_seconds{zone="sec2.example"} 900`,
		`udns_catalog_members{zone="cat1.example"} 4`,
		`udns_catalog_members{zone="cat2.example"} 3`,
	} {
		if !strings.Contains(pzOut, want) {
			t.Errorf("PerZone metrics output missing %q:\n%s", want, pzOut)
		}
	}
}
