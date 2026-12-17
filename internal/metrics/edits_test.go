package metrics

import (
	"strings"
	"testing"
)

func TestEditsCollectorAndCounters(t *testing.T) {
	var c EditCounters
	c.IncEdit("web")
	c.IncEdit("web")
	c.IncEdit("api")
	c.IncEdit("mcp")
	c.IncEdit("dns-update")
	c.IncEdit("cli")
	c.IncEdit("server")
	c.IncEdit("unknown-ignored")
	c.IncConflict()
	c.IncConflict()
	c.IncConflict()

	out := gather(t, EditsCollector(func() EditStats {
		return c.Snapshot(4)
	}))

	wants := []string{
		`udns_edits_total{source="web"} 2`,
		`udns_edits_total{source="api"} 1`,
		`udns_edits_total{source="mcp"} 1`,
		`udns_edits_total{source="dns-update"} 1`,
		`udns_edits_total{source="cli"} 1`,
		`udns_edits_total{source="server"} 1`,
		`udns_conflicts_total 3`,
		`udns_inactive_rrsets 4`,
	}
	for _, want := range wants {
		if !strings.Contains(out, "\n"+want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "unknown-ignored") {
		t.Errorf("unknown source must not be emitted:\n%s", out)
	}
}

func TestEditsCollectorEmpty(t *testing.T) {
	out := gather(t, EditsCollector(func() EditStats { return EditStats{} }))
	for _, src := range EditSources {
		want := `udns_edits_total{source="` + src + `"} 0`
		if !strings.Contains(out, "\n"+want+"\n") {
			t.Errorf("missing zero sample %q in:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "\nudns_conflicts_total 0\n") {
		t.Errorf("missing udns_conflicts_total 0 in:\n%s", out)
	}
	if !strings.Contains(out, "\nudns_inactive_rrsets 0\n") {
		t.Errorf("missing udns_inactive_rrsets 0 in:\n%s", out)
	}
}
