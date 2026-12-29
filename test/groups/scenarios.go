package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	stdGroupName   = "std-site-01"
	stdWWWInitial  = "198.51.100.10"
	stdWWWUpdated  = "198.51.100.20"
	stdWWWPostDet  = "198.51.100.30"
	stdBlogTarget  = "proxy.cdn.example."
	stdDMARCRecord = `"v=DMARC1; p=none; rua=mailto:dmarc@{{zone}}; literal=\{{zone}}; fqdn={{zone_fqdn}}"`
	stdSPFRecord   = `"v=spf1 include:_spf.{{zone}} ~all"`
)

// probeHoldAfterDetach controls how long continuous DNS probes run after detach materialize=true.
// Kept short enough for fast E2E runs and overridden to 50ms in unit tests.
var probeHoldAfterDetach = 1200 * time.Millisecond

// serialsFile records pre-edit SOA serials per (node, zone) to prove serial advancement on edit.
type serialsFile struct {
	Serials map[string]map[string]uint32 `json:"serials"`
}

func scaleZoneName(i int) string {
	return fmt.Sprintf("z%03d.groups.test", i)
}

func waitPeersSynchronized(ctx context.Context, cli *apiClient, baseURL, cookie string, wantCount int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastBody string
	for {
		code, raw, _, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/servers", cookie, "", nil, nil)
		if err == nil && code == http.StatusOK {
			lastBody = string(raw)
			var resp struct {
				Items []struct {
					Name      string `json:"name"`
					Self      bool   `json:"self"`
					Connected bool   `json:"connected"`
				} `json:"items"`
			}
			if json.Unmarshal(raw, &resp) == nil && len(resp.Items) >= wantCount {
				ready := 0
				for _, it := range resp.Items {
					if it.Self || it.Connected {
						ready++
					}
				}
				if ready >= wantCount {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for %d peers on %s (last=%s)", wantCount, baseURL, lastBody)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func createGroupViaAPI(ctx context.Context, cli *apiClient, baseURL, cookie, name, desc string) error {
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups", cookie, "", nil, map[string]any{
		"name":        name,
		"description": desc,
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create group %s: status=%d err=%w body=%s", name, code, err, raw)
	}
	return nil
}

func enableZoneDNSSEC(ctx context.Context, cli *apiClient, baseURL, cookie, zone, denial string) ([]dsEntry, error) {
	u := baseURL + "/api/v1/zones/" + zone + "/dnssec"
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodGet, u, cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status=%d err=%w body=%s", u, code, err, raw)
	}
	code, raw, hdr, err = cli.doJSON(ctx, http.MethodPost, u+"/enable", cookie, "",
		map[string]string{"If-Match": hdr.Get("ETag")}, map[string]any{})
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("enable dnssec %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	if denial == "nsec" {
		code, raw, _, err = cli.doJSON(ctx, http.MethodPost, u+"/set-denial", cookie, "",
			map[string]string{"If-Match": hdr.Get("ETag")}, map[string]any{"denial": "nsec"})
		if err != nil || code != http.StatusOK {
			return nil, fmt.Errorf("set-denial nsec %s: status=%d err=%w body=%s", zone, code, err, raw)
		}
	}
	return extractDSEntries(zone, raw)
}

func getZoneETag(ctx context.Context, cli *apiClient, baseURL, cookie, zone string) (string, error) {
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+zone, cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("GET zone %s: status=%d err=%w body=%s", zone, code, err, raw)
	}
	etag := hdr.Get("ETag")
	if etag == "" {
		var z struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &z) == nil && z.Version != "" {
			etag = `"` + z.Version + `"`
		}
	}
	return etag, nil
}

func putZoneRRset(ctx context.Context, cli *apiClient, baseURL, cookie, zone, owner, typ, ifMatch, ifNoneMatch string, body map[string]any) (string, error) {
	hdr := map[string]string{}
	if ifMatch != "" {
		hdr["If-Match"] = ifMatch
	}
	if ifNoneMatch != "" {
		hdr["If-None-Match"] = ifNoneMatch
	}
	u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/%s", baseURL, zone, owner, typ)
	code, raw, respHdr, err := cli.doJSON(ctx, http.MethodPut, u, cookie, "", hdr, body)
	if err != nil || (code != http.StatusCreated && code != http.StatusOK) {
		return "", fmt.Errorf("PUT %s: status=%d err=%w body=%s", u, code, err, raw)
	}
	etag := respHdr.Get("ETag")
	if etag == "" {
		var r struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &r) == nil && r.Version != "" {
			etag = `"` + r.Version + `"`
		}
	}
	return etag, nil
}

func deleteZoneRRset(ctx context.Context, cli *apiClient, baseURL, cookie, zone, owner, typ, ifMatch string) error {
	u := fmt.Sprintf("%s/api/v1/zones/%s/rrsets/%s/%s", baseURL, zone, owner, typ)
	code, raw, _, err := cli.doJSON(ctx, http.MethodDelete, u, cookie, "", map[string]string{"If-Match": ifMatch}, nil)
	if err != nil || code != http.StatusNoContent {
		return fmt.Errorf("DELETE %s: status=%d err=%w body=%s", u, code, err, raw)
	}
	return nil
}

// setupScaleOptions configures Scenario A (std-site-01 linked to 200 zones across 3 P2P nodes).
type setupScaleOptions struct {
	baseURL     string
	dnsNodes    []string
	bootPass    string
	permPass    string
	totalZones  int
	signedZones int
	anchorsPath string
	serialsPath string
}

// runSetupScale creates std-site-01, creates totalZones (with signedZones DNSSEC-enabled across NSEC3 & NSEC),
// attaches std-site-01 to all zones in one batch, verifies DNS expansion across all zones x all P2P nodes,
// and saves DS trust anchors + initial SOA serials.
func runSetupScale(ctx context.Context, opts setupScaleOptions, out io.Writer) error {
	if opts.totalZones < 2 || opts.signedZones < 1 || opts.signedZones > opts.totalZones {
		return fmt.Errorf("invalid zone counts: total=%d signed=%d", opts.totalZones, opts.signedZones)
	}
	cli := newAPIClient(30 * time.Second)
	cookie, err := cli.rotateBootstrapPassword(ctx, opts.baseURL, "admin", opts.bootPass, opts.permPass)
	if err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}

	if err := waitPeersSynchronized(ctx, cli, opts.baseURL, cookie, len(opts.dnsNodes), 30*time.Second); err != nil {
		return err
	}

	// 1. Create std-site-01 and populate all 5 RRsets in a single atomic batch.
	if err := createGroupViaAPI(ctx, cli, opts.baseURL, cookie, stdGroupName, "Standard web hosting profile (200-zone E2E)"); err != nil {
		return err
	}
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, opts.baseURL+"/api/v1/record-groups/"+stdGroupName+"/batches", cookie, "", nil, map[string]any{
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "version": nil, "ttl": 300, "records": []string{stdWWWInitial}},
			{"op": "put", "name": "@", "type": "MX", "version": nil, "ttl": 300, "records": []string{"10 mail"}},
			{"op": "put", "name": "blog", "type": "CNAME", "version": nil, "ttl": 300, "records": []string{stdBlogTarget}},
			{"op": "put", "name": "@", "type": "TXT", "version": nil, "ttl": 300, "records": []string{stdSPFRecord}},
			{"op": "put", "name": "_dmarc", "type": "TXT", "version": nil, "ttl": 300, "records": []string{stdDMARCRecord}},
		},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("populate %s batch: status=%d err=%w body=%s", stdGroupName, code, err, raw)
	}

	// 2. Create totalZones in batches of 50 zones.
	allZones := make([]string, 0, opts.totalZones)
	for i := 1; i <= opts.totalZones; i++ {
		allZones = append(allZones, scaleZoneName(i))
	}
	for start := 0; start < len(allZones); start += 50 {
		end := min(start+50, len(allZones))
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, opts.baseURL+"/api/v1/zones", cookie, "", nil, map[string]any{
			"names":       allZones[start:end],
			"contact":     "hostmaster.groups.test.",
			"nameservers": []string{"ns1.groups.test.", "ns2.groups.test.", "ns3.groups.test."},
		})
		if err != nil || code != http.StatusCreated {
			return fmt.Errorf("create zones [%d..%d]: status=%d err=%w body=%s", start+1, end, code, err, raw)
		}
	}

	// 3. Enable DNSSEC on z001..z<signedZones> (using NSEC on the last 2 when signedZones >= 4, NSEC3 on the rest).
	anchors := anchorsFile{Zones: make(map[string][]dsEntry, opts.signedZones)}
	for i := 1; i <= opts.signedZones; i++ {
		z := scaleZoneName(i)
		denial := "nsec3"
		if opts.signedZones >= 4 && i > opts.signedZones-2 {
			denial = "nsec"
		}
		ds, err := enableZoneDNSSEC(ctx, cli, opts.baseURL, cookie, z, denial)
		if err != nil {
			return err
		}
		anchors.Zones[z] = ds
	}

	// 4. Attach std-site-01 to ALL 200 zones in ONE atomic batch.
	targets := make([]map[string]any, 0, len(allZones))
	for _, z := range allZones {
		targets = append(targets, map[string]any{"zone": z})
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, opts.baseURL+"/api/v1/record-groups/"+stdGroupName+"/attach", cookie, "", nil, map[string]any{
		"targets": targets,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("attach %s to %d zones: status=%d err=%w body=%s", stdGroupName, len(allZones), code, err, raw)
	}

	// 5. Verify ALL 200 zones across ALL P2P nodes for every record type and capture initial SOA serials.
	serials := serialsFile{Serials: make(map[string]map[string]uint32, len(opts.dnsNodes))}
	for _, node := range opts.dnsNodes {
		serials.Serials[node] = make(map[string]uint32, len(allZones))
	}

	// First wait on the last signed zone & last unsigned zone across all nodes so replication/signing has settled.
	for _, node := range opts.dnsNodes {
		if err := waitDNSExact(ctx, node, "www."+scaleZoneName(opts.signedZones)+".", dns.TypeA, []string{stdWWWInitial}, true, 30*time.Second); err != nil {
			return fmt.Errorf("wait initial signed propagation on %s: %w", node, err)
		}
		if err := waitDNSExact(ctx, node, "www."+scaleZoneName(opts.totalZones)+".", dns.TypeA, []string{stdWWWInitial}, false, 30*time.Second); err != nil {
			return fmt.Errorf("wait initial unsigned propagation on %s: %w", node, err)
		}
	}

	if err := verifyAllScaleZones(ctx, opts.dnsNodes, allZones, opts.signedZones, stdWWWInitial, &serials); err != nil {
		return err
	}

	anchorsRaw, err := json.MarshalIndent(anchors, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(opts.anchorsPath, anchorsRaw, 0o644); err != nil {
		return err
	}
	serialsRaw, err := json.MarshalIndent(serials, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(opts.serialsPath, serialsRaw, 0o644); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "groups [setup-scale]: created %s + %d zones (%d DNSSEC-signed) and verified all 5 expanded RRsets across %d P2P nodes\n",
		stdGroupName, opts.totalZones, opts.signedZones, len(opts.dnsNodes))
	return nil
}

// verifyAllScaleZones checks www A, @ MX, blog CNAME, @ TXT (SPF), and _dmarc TXT (with literal {{zone}}
// and {{zone_fqdn}}) across every (node, zone) pair in parallel and optionally records SOA serials.
func verifyAllScaleZones(ctx context.Context, nodes, zones []string, signedCount int, wantWWW string, serials *serialsFile) error {
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	sem := make(chan struct{}, 16)
	for _, node := range nodes {
		for idx, z := range zones {
			signed := idx < signedCount
			wg.Add(1)
			go func(nodeAddr, zone string, isSigned bool) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				mu.Lock()
				alreadyFailed := firstErr != nil
				mu.Unlock()
				if alreadyFailed {
					return
				}

				fqdn := zone + "."
				checks := []struct {
					qname string
					qtype dns.Type
					want  []string
				}{
					{"www." + fqdn, dns.TypeA, []string{wantWWW}},
					{fqdn, dns.TypeMX, []string{expectedMX(zone)}},
					{"blog." + fqdn, dns.TypeCNAME, []string{stdBlogTarget}},
					{fqdn, dns.TypeTXT, []string{expectedSPF(zone)}},
					{"_dmarc." + fqdn, dns.TypeTXT, []string{expectedDMARC(zone)}},
				}
				for _, ch := range checks {
					if err := waitDNSExact(ctx, nodeAddr, ch.qname, ch.qtype, ch.want, isSigned, 15*time.Second); err != nil {
						mu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						mu.Unlock()
						return
					}
				}
				if serials != nil {
					ser, err := querySOASerial(ctx, nodeAddr, zone)
					if err != nil {
						mu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						mu.Unlock()
						return
					}
					mu.Lock()
					serials.Serials[nodeAddr][zone] = ser
					mu.Unlock()
				}
			}(node, z, signed)
		}
	}
	wg.Wait()
	return firstErr
}

// propagateEditOptions configures editing www A in std-site-01 and verifying 200-zone P2P propagation + SOA serial advance.
type propagateEditOptions struct {
	baseURL     string
	dnsNodes    []string
	permPass    string
	totalZones  int
	signedZones int
	serialsPath string
	newIP       string
}

func runPropagateEdit(ctx context.Context, opts propagateEditOptions, out io.Writer) error {
	cli := newAPIClient(30 * time.Second)
	cookie, err := cli.signIn(ctx, opts.baseURL, "admin", opts.permPass)
	if err != nil {
		return fmt.Errorf("sign in admin: %w", err)
	}

	rawSer, err := os.ReadFile(opts.serialsPath)
	if err != nil {
		return fmt.Errorf("read serials %s: %w", opts.serialsPath, err)
	}
	var before serialsFile
	if err := json.Unmarshal(rawSer, &before); err != nil {
		return fmt.Errorf("parse serials: %w", err)
	}

	// Read current version of www/A in std-site-01.
	wwwVer, err := getGroupRRsetVersion(ctx, cli, opts.baseURL, cookie, stdGroupName, "www", "A")
	if err != nil {
		return err
	}

	t0 := time.Now()
	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, opts.baseURL+"/api/v1/record-groups/"+stdGroupName+"/batches", cookie, "", nil, map[string]any{
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "version": wwwVer, "ttl": 300, "records": []string{opts.newIP}},
		},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("edit %s www A -> %s: status=%d err=%w body=%s", stdGroupName, opts.newIP, code, err, raw)
	}

	allZones := make([]string, 0, opts.totalZones)
	for i := 1; i <= opts.totalZones; i++ {
		allZones = append(allZones, scaleZoneName(i))
	}

	// Verify ALL 200 zones across ALL 3 P2P nodes serve opts.newIP (with RRSIG on signed zones) AND advanced SOA serial.
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	sem := make(chan struct{}, 16)
	for _, node := range opts.dnsNodes {
		for idx, z := range allZones {
			signed := idx < opts.signedZones
			wg.Add(1)
			go func(nodeAddr, zone string, isSigned bool) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				mu.Lock()
				alreadyFailed := firstErr != nil
				mu.Unlock()
				if alreadyFailed {
					return
				}

				if err := waitDNSExact(ctx, nodeAddr, "www."+zone+".", dns.TypeA, []string{opts.newIP}, isSigned, 30*time.Second); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				afterSer, err := querySOASerial(ctx, nodeAddr, zone)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				prevSer := before.Serials[nodeAddr][zone]
				if dns.SerialCompare(afterSer, prevSer) <= 0 {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("SOA serial did not advance for %s on %s: before=%d after=%d", zone, nodeAddr, prevSer, afterSer)
					}
					mu.Unlock()
					return
				}
			}(node, z, signed)
		}
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	elapsed := time.Since(t0)

	_, _ = fmt.Fprintf(out, "groups [propagate-edit]: single batch on ns1 propagated www=%s + SOA serial advance to all %d zones x %d P2P nodes in %s\n",
		opts.newIP, opts.totalZones, len(opts.dnsNodes), elapsed.Round(time.Millisecond))
	return nil
}

func getGroupRRsetVersion(ctx context.Context, cli *apiClient, baseURL, cookie, group, owner, typ string) (string, error) {
	u := fmt.Sprintf("%s/api/v1/record-groups/%s/rrsets?type=%s", baseURL, group, typ)
	code, raw, _, err := cli.doJSON(ctx, http.MethodGet, u, cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("GET %s: status=%d err=%w body=%s", u, code, err, raw)
	}
	var resp struct {
		Items []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			Version string `json:"version"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	for _, it := range resp.Items {
		if it.Name == owner && it.Type == typ && it.Version != "" {
			return it.Version, nil
		}
	}
	return "", fmt.Errorf("group %s rrset %s/%s not found in %s", group, owner, typ, raw)
}

// runPrecedence verifies Scenario B:
//   - explicit zone record beats group (merge:false) without duplication; deleting restores group value
//   - precedence zona > g1 > g2 > template
//   - reordering [g1, g2] -> [g2, g1] switches served owner/type
//   - merge:true across [g1, g2] + zone sums & deduplicates values; override_groups:true replaces merged set
func runPrecedence(ctx context.Context, baseURL string, dnsNodes []string, permPass string, totalZones int, out io.Writer) error {
	cli := newAPIClient(20 * time.Second)
	cookie, err := cli.signIn(ctx, baseURL, "admin", permPass)
	if err != nil {
		return err
	}

	// Part 1: Explicit zone override on an attached std-site-01 zone (e.g., z050 or z002).
	overrideZone := scaleZoneName(min(50, totalZones))
	explicitETag, err := putZoneRRset(ctx, cli, baseURL, cookie, overrideZone, "www", "A", "", "*", map[string]any{
		"ttl":     300,
		"records": []string{"203.0.113.99"},
	})
	if err != nil {
		return err
	}
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, "www."+overrideZone+".", dns.TypeA, []string{"203.0.113.99"}, false, 15*time.Second); err != nil {
			return fmt.Errorf("explicit override on %s (%s): %w", overrideZone, node, err)
		}
	}

	// Verify GET /zones/{zone}/rrsets?include_inherited=true marks the shadowed std-site-01 set as overridden=true.
	code, raw, _, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+overrideZone+"/rrsets?include_inherited=true&name=www&type=A", cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET include_inherited on %s: status=%d err=%w body=%s", overrideZone, code, err, raw)
	}
	var inhResp struct {
		Items []struct {
			Origin      string `json:"origin"`
			SourceGroup string `json:"source_group"`
			Overridden  bool   `json:"overridden"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &inhResp); err != nil {
		return err
	}
	sawOverridden := false
	for _, it := range inhResp.Items {
		if it.Origin == "group" && it.SourceGroup == stdGroupName && it.Overridden {
			sawOverridden = true
		}
	}
	if !sawOverridden {
		return fmt.Errorf("expected overridden=true for %s in include_inherited response: %s", stdGroupName, raw)
	}

	// Delete explicit override -> std-site-01 IP (198.51.100.20) must return immediately on all P2P nodes.
	if err := deleteZoneRRset(ctx, cli, baseURL, cookie, overrideZone, "www", "A", explicitETag); err != nil {
		return err
	}
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, "www."+overrideZone+".", dns.TypeA, []string{stdWWWUpdated}, false, 15*time.Second); err != nil {
			return fmt.Errorf("restore group value after override delete on %s (%s): %w", overrideZone, node, err)
		}
	}

	// Part 2: Legacy template + two groups [g1, g2] with merge:false (app A) and merge:true (@ TXT with duplicate).
	const (
		tplZone  = "tpl.groups.test"
		precZone = "prec.groups.test"
	)
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones", cookie, "", nil, map[string]any{
		"names":       []string{tplZone, precZone},
		"contact":     "hostmaster.groups.test.",
		"nameservers": []string{"ns1.groups.test.", "ns2.groups.test.", "ns3.groups.test."},
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create tpl/prec zones: status=%d err=%w body=%s", code, err, raw)
	}
	if _, err := putZoneRRset(ctx, cli, baseURL, cookie, tplZone, "tplonly", "A", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.200"},
	}); err != nil {
		return err
	}
	if _, err := putZoneRRset(ctx, cli, baseURL, cookie, tplZone, "app", "A", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.201"},
	}); err != nil {
		return err
	}

	for _, g := range []struct {
		name    string
		changes []map[string]any
	}{
		{
			name: "g1",
			changes: []map[string]any{
				{"op": "put", "name": "app", "type": "A", "version": nil, "ttl": 300, "records": []string{"198.51.100.1"}},
				{"op": "put", "name": "@", "type": "TXT", "version": nil, "ttl": 300, "merge": true, "records": []string{`"spf-g1"`, `"shared-dedup"`}},
			},
		},
		{
			name: "g2",
			changes: []map[string]any{
				{"op": "put", "name": "app", "type": "A", "version": nil, "ttl": 300, "records": []string{"198.51.100.2"}},
				{"op": "put", "name": "onlyg2", "type": "A", "version": nil, "ttl": 300, "records": []string{"198.51.100.22"}},
				{"op": "put", "name": "@", "type": "TXT", "version": nil, "ttl": 300, "merge": true, "records": []string{`"verif-g2"`, `"shared-dedup"`}},
			},
		},
	} {
		if err := createGroupViaAPI(ctx, cli, baseURL, cookie, g.name, "precedence group "+g.name); err != nil {
			return err
		}
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups/"+g.name+"/batches", cookie, "", nil, map[string]any{
			"changes": g.changes,
		})
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("populate group %s: status=%d err=%w body=%s", g.name, code, err, raw)
		}
	}

	// Set template=tpl.groups.test and record_groups=[g1, g2] on prec.groups.test.
	precETag, err := getZoneETag(ctx, cli, baseURL, cookie, precZone)
	if err != nil {
		return err
	}
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/zones/"+precZone+"/options", cookie, "",
		map[string]string{"If-Match": precETag},
		map[string]any{"template": tplZone, "record_groups": []string{"g1", "g2"}})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("set prec options [g1,g2]: status=%d err=%w body=%s", code, err, raw)
	}
	precETag = hdr.Get("ETag")

	wantMerged3 := []string{`"shared-dedup"`, `"spf-g1"`, `"verif-g2"`}
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, "app."+precZone+".", dns.TypeA, []string{"198.51.100.1"}, false, 15*time.Second); err != nil {
			return fmt.Errorf("g1 > g2 > template on %s: %w", node, err)
		}
		if err := waitDNSExact(ctx, node, "onlyg2."+precZone+".", dns.TypeA, []string{"198.51.100.22"}, false, 15*time.Second); err != nil {
			return fmt.Errorf("g2 fallback on %s: %w", node, err)
		}
		if err := waitDNSExact(ctx, node, "tplonly."+precZone+".", dns.TypeA, []string{"192.0.2.200"}, false, 15*time.Second); err != nil {
			return fmt.Errorf("template fallback on %s: %w", node, err)
		}
		if err := waitDNSExact(ctx, node, precZone+".", dns.TypeTXT, wantMerged3, false, 15*time.Second); err != nil {
			return fmt.Errorf("merge:true dedup TXT on %s: %w", node, err)
		}
	}

	// Invert order to [g2, g1] -> app A must switch from g1 (198.51.100.1) to g2 (198.51.100.2)!
	code, raw, _, err = cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/zones/"+precZone+"/options", cookie, "",
		map[string]string{"If-Match": precETag},
		map[string]any{"record_groups": []string{"g2", "g1"}})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("reorder prec options [g2,g1]: status=%d err=%w body=%s", code, err, raw)
	}
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, "app."+precZone+".", dns.TypeA, []string{"198.51.100.2"}, false, 15*time.Second); err != nil {
			return fmt.Errorf("reordered [g2,g1] app A on %s: %w", node, err)
		}
	}

	// Explicit @ TXT (override_groups=false) merges with g1 + g2 -> 4 unique TXT values.
	txtETag, err := putZoneRRset(ctx, cli, baseURL, cookie, precZone, "@", "TXT", "", "*", map[string]any{
		"ttl": 300, "records": []string{`"zone-extra"`},
	})
	if err != nil {
		return err
	}
	wantMerged4 := []string{`"shared-dedup"`, `"spf-g1"`, `"verif-g2"`, `"zone-extra"`}
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, precZone+".", dns.TypeTXT, wantMerged4, false, 15*time.Second); err != nil {
			return fmt.Errorf("zone + merge:true 4 TXTs on %s: %w", node, err)
		}
	}

	// Explicit @ TXT with override_groups=true replaces the entire merged set!
	txtETag, err = putZoneRRset(ctx, cli, baseURL, cookie, precZone, "@", "TXT", txtETag, "", map[string]any{
		"ttl": 300, "override_groups": true, "records": []string{`"override-only"`},
	})
	if err != nil {
		return err
	}
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, precZone+".", dns.TypeTXT, []string{`"override-only"`}, false, 15*time.Second); err != nil {
			return fmt.Errorf("override_groups:true on %s: %w", node, err)
		}
	}

	// Delete explicit @ TXT -> restores the 3 deduplicated merged group TXTs.
	if err := deleteZoneRRset(ctx, cli, baseURL, cookie, precZone, "@", "TXT", txtETag); err != nil {
		return err
	}
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, precZone+".", dns.TypeTXT, wantMerged3, false, 15*time.Second); err != nil {
			return fmt.Errorf("restore merged TXTs after delete on %s: %w", node, err)
		}
	}

	_, _ = fmt.Fprintf(out, "groups [precedence]: passed (zone > g1 > g2 > template, [g1,g2]->[g2,g1], merge:true dedup, override_groups:true across %d nodes)\n",
		len(dnsNodes))
	return nil
}

// runCNAMEIsolation verifies Scenario C (D-0067 cross-zone CNAME conflict without blocking or leaking tenant names).
func runCNAMEIsolation(ctx context.Context, baseURL string, dnsNodes []string, permPass string, out io.Writer) error {
	cli := newAPIClient(20 * time.Second)
	adminCookie, err := cli.signIn(ctx, baseURL, "admin", permPass)
	if err != nil {
		return err
	}

	const (
		tenantA    = "tenant-a.example"
		tenantB    = "tenant-b.example"
		promoGroup = "shared-promo"
	)

	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/zones", adminCookie, "", nil, map[string]any{
		"names":       []string{tenantA, tenantB},
		"contact":     "hostmaster.groups.test.",
		"nameservers": []string{"ns1.groups.test.", "ns2.groups.test.", "ns3.groups.test."},
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("create tenant zones: status=%d err=%w body=%s", code, err, raw)
	}

	// Provision tenant-scoped editors alice (only tenant-a) and bob (only tenant-b).
	mkTenantUser := func(username, zone string) (string, error) {
		initP := "InitTenantPass-1!"
		permP := "PermTenantPass-1!"
		code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/users", adminCookie, "", nil, map[string]any{
			"username":      username,
			"email":         username + "@groups.test",
			"administrator": false,
			"password":      initP,
		})
		if err != nil || code != http.StatusCreated {
			return "", fmt.Errorf("create user %s: status=%d err=%w body=%s", username, code, err, raw)
		}
		code, raw, _, err = cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/users/"+username+"/permissions/"+zone, adminCookie, "",
			map[string]string{"If-None-Match": "*"}, map[string]any{"role": "editor"})
		if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
			return "", fmt.Errorf("grant editor to %s on %s: status=%d err=%w body=%s", username, zone, code, err, raw)
		}
		return cli.rotateBootstrapPassword(ctx, baseURL, username, initP, permP)
	}

	aliceCookie, err := mkTenantUser("alice", tenantA)
	if err != nil {
		return err
	}
	bobCookie, err := mkTenantUser("bob", tenantB)
	if err != nil {
		return err
	}

	// Create shared-promo, attach to both tenants, and seed explicit promo A on tenant-b.example.
	if err := createGroupViaAPI(ctx, cli, baseURL, adminCookie, promoGroup, "Shared promo group"); err != nil {
		return err
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups/"+promoGroup+"/attach", adminCookie, "", nil, map[string]any{
		"targets": []map[string]any{{"zone": tenantA}, {"zone": tenantB}},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("attach %s: status=%d err=%w body=%s", promoGroup, code, err, raw)
	}
	if _, err := putZoneRRset(ctx, cli, baseURL, bobCookie, tenantB, "promo", "A", "", "*", map[string]any{
		"ttl": 300, "records": []string{"192.0.2.55"},
	}); err != nil {
		return err
	}

	// 0. Bob (before KindGroupPermission) receives 404 anti-oracle on GET /record-groups/shared-promo/zones (F19).
	code, _, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/record-groups/"+promoGroup+"/zones", bobCookie, "", nil, nil)
	if err != nil || code != http.StatusNotFound {
		return fmt.Errorf("bob GET group zones without group permission: status=%d err=%w (want 404)", code, err)
	}

	// Grant both alice and bob explicit viewer permission on shared-promo (F19 specs/022: groups are fail-closed)
	// so each sees ONLY their own zone's link and warnings without cross-tenant leakage (D-0067).
	for _, u := range []string{"alice", "bob"} {
		code, raw, _, err = cli.doJSON(ctx, http.MethodPut, baseURL+"/api/v1/users/"+u+"/group-permissions/"+promoGroup, adminCookie, "",
			map[string]string{"If-None-Match": "*"}, map[string]any{"role": "viewer"})
		if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
			return fmt.Errorf("grant viewer on %s to %s: status=%d err=%w body=%s", promoGroup, u, code, err, raw)
		}
	}

	// 1. Alice (tenant-a + group viewer) calls GET /record-groups/shared-promo/zones -> must see ONLY tenant-a, ZERO leak of tenant-b!
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/record-groups/"+promoGroup+"/zones", aliceCookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("alice GET group zones: status=%d err=%w body=%s", code, err, raw)
	}
	if !strings.Contains(string(raw), tenantA) || strings.Contains(string(raw), tenantB) {
		return fmt.Errorf("D-0067 violation in alice GET group zones: %s", raw)
	}

	// 2. Alice attempting dry_run batch on shared-promo -> 403 forbidden AND zero leak of tenant-b!
	promoBatch := map[string]any{
		"changes": []map[string]any{
			{"op": "put", "name": "promo", "type": "CNAME", "version": nil, "ttl": 300, "records": []string{"campaign.cdn.example."}},
		},
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups/"+promoGroup+"/batches?dry_run=true", aliceCookie, "", nil, promoBatch)
	if err != nil || code != http.StatusForbidden || strings.Contains(string(raw), tenantB) {
		return fmt.Errorf("alice dry_run batch: status=%d err=%w body=%s (want 403 without tenant-b leak)", code, err, raw)
	}

	// 3. Alice GET /zones/tenant-b.example -> 404 anti-oracle.
	code, _, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+tenantB, aliceCookie, "", nil, nil)
	if err != nil || code != http.StatusNotFound {
		return fmt.Errorf("alice GET %s: status=%d err=%w (want 404)", tenantB, code, err)
	}

	// 4. Admin dry_run previews promo CNAME -> succeeds (200), warns cname_conflict_suppressed ONLY on tenant-b!
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups/"+promoGroup+"/batches?dry_run=true", adminCookie, "", nil, promoBatch)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("admin dry_run promo CNAME: status=%d err=%w body=%s", code, err, raw)
	}
	var dryResp struct {
		Batch              *string `json:"batch"`
		ImpactedZonesCount int     `json:"impacted_zones_count"`
		ImpactedZones      []struct {
			Zone     string `json:"zone"`
			Warnings []struct {
				Code        string `json:"code"`
				Owner       string `json:"owner"`
				Type        string `json:"type"`
				SourceGroup string `json:"source_group"`
			} `json:"warnings"`
		} `json:"impacted_zones"`
	}
	if err := json.Unmarshal(raw, &dryResp); err != nil {
		return err
	}
	if dryResp.Batch != nil || dryResp.ImpactedZonesCount != 2 {
		return fmt.Errorf("unexpected dry_run result: %s", raw)
	}
	sawTenantBWarn := false
	for _, imp := range dryResp.ImpactedZones {
		if imp.Zone == tenantA && len(imp.Warnings) > 0 {
			return fmt.Errorf("unexpected warning on %s in dry_run: %s", tenantA, raw)
		}
		if imp.Zone == tenantB {
			for _, w := range imp.Warnings {
				if w.Code == "cname_conflict_suppressed" && w.Owner == "promo" && w.Type == "CNAME" && w.SourceGroup == promoGroup {
					sawTenantBWarn = true
				}
			}
		}
	}
	if !sawTenantBWarn {
		return fmt.Errorf("dry_run missing cname_conflict_suppressed warning on %s: %s", tenantB, raw)
	}

	// 5. Real commit of promo CNAME succeeds without being blocked by tenant-b's explicit promo A!
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups/"+promoGroup+"/batches", adminCookie, "", nil, promoBatch)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("commit promo CNAME: status=%d err=%w body=%s", code, err, raw)
	}

	// 6. Verify DNS across all P2P nodes: tenant-a serves CNAME, tenant-b keeps explicit A!
	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, "promo."+tenantA+".", dns.TypeCNAME, []string{"campaign.cdn.example."}, false, 15*time.Second); err != nil {
			return fmt.Errorf("tenant-a promo CNAME on %s: %w", node, err)
		}
		if err := waitDNSExact(ctx, node, "promo."+tenantB+".", dns.TypeA, []string{"192.0.2.55"}, false, 15*time.Second); err != nil {
			return fmt.Errorf("tenant-b promo A on %s: %w", node, err)
		}
	}

	// 7. Bob sees cname_conflict_suppressed in GET /zones/tenant-b.example; Alice sees 0 warnings and zero tenant-b leak.
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+tenantB, bobCookie, "", nil, nil)
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), "cname_conflict_suppressed") {
		return fmt.Errorf("bob GET %s missing cname_conflict_suppressed: status=%d err=%w body=%s", tenantB, code, err, raw)
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+tenantA, aliceCookie, "", nil, nil)
	if err != nil || code != http.StatusOK || strings.Contains(string(raw), "cname_conflict_suppressed") || strings.Contains(string(raw), tenantB) {
		return fmt.Errorf("alice GET %s unexpected warning or leak: status=%d err=%w body=%s", tenantA, code, err, raw)
	}

	// 8. DELETE attached group without ?force=true must return 409 group_in_use.
	code, raw, hdr, err := cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/record-groups/"+promoGroup, adminCookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET group %s: status=%d err=%w body=%s", promoGroup, code, err, raw)
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodDelete, baseURL+"/api/v1/record-groups/"+promoGroup, adminCookie, "",
		map[string]string{"If-Match": hdr.Get("ETag")}, nil)
	if err != nil || code != http.StatusConflict || !strings.Contains(string(raw), "group_in_use") {
		return fmt.Errorf("DELETE in-use group: status=%d err=%w body=%s (want 409 group_in_use)", code, err, raw)
	}

	_, _ = fmt.Fprintf(out, "groups [cname-isolation]: passed (D-0067 cross-tenant non-leakage, non-blocking CNAME conflict warning, 409 group_in_use)\n")
	return nil
}

// runDetachMaterialize verifies Scenario D: detaching std-site-01 from signed z001.groups.test with
// materialize:true causes zero DNS unavailability/errors, materializes all 5 RRsets into z001's own
// records, and isolates z001 from a subsequent edit of std-site-01 (198.51.100.30).
func runDetachMaterialize(ctx context.Context, baseURL string, dnsNodes []string, permPass string, totalZones, signedZones int, out io.Writer) error {
	cli := newAPIClient(30 * time.Second)
	cookie, err := cli.signIn(ctx, baseURL, "admin", permPass)
	if err != nil {
		return err
	}

	detachZone := scaleZoneName(1)
	stillSignedZone := scaleZoneName(min(2, signedZones))
	stillUnsignedZone := scaleZoneName(totalZones)
	wantDMARC := expectedDMARC(detachZone)

	// Continuous DNS probe loop across all P2P nodes during detach materialize=true.
	probeCtx, stopProbes := context.WithCancel(ctx)
	var (
		probeCount atomic.Int64
		failCount  atomic.Int64
		failMu     sync.Mutex
		firstFail  error
		probeWG    sync.WaitGroup
	)
	probeWG.Add(1)
	go func() {
		defer probeWG.Done()
		i := 0
		for {
			select {
			case <-probeCtx.Done():
				return
			default:
			}
			node := dnsNodes[i%len(dnsNodes)]
			i++
			valsA, sigA, rcA, errA := queryDNSValues(probeCtx, node, "www."+detachZone+".", dns.TypeA, true)
			if probeCtx.Err() != nil {
				return
			}
			probeCount.Add(1)
			if errA != nil || rcA != dns.RCodeNoError || !sigA || !slices.Equal(valsA, []string{stdWWWUpdated}) {
				failCount.Add(1)
				failMu.Lock()
				if firstFail == nil {
					firstFail = fmt.Errorf("probe www A on %s: rc=%s sig=%t vals=%v err=%w", node, rcA, sigA, valsA, errA)
				}
				failMu.Unlock()
			}
			valsT, sigT, rcT, errT := queryDNSValues(probeCtx, node, "_dmarc."+detachZone+".", dns.TypeTXT, true)
			if probeCtx.Err() != nil {
				return
			}
			probeCount.Add(1)
			if errT != nil || rcT != dns.RCodeNoError || !sigT || !slices.Equal(valsT, []string{wantDMARC}) {
				failCount.Add(1)
				failMu.Lock()
				if firstFail == nil {
					firstFail = fmt.Errorf("probe _dmarc TXT on %s: rc=%s sig=%t vals=%v err=%w", node, rcT, sigT, valsT, errT)
				}
				failMu.Unlock()
			}
			select {
			case <-probeCtx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()

	// Wait until probes have warmed up before firing detach.
	warmDeadline := time.Now().Add(5 * time.Second)
	for probeCount.Load() < 6 && time.Now().Before(warmDeadline) {
		time.Sleep(15 * time.Millisecond)
	}

	code, raw, _, err := cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups/"+stdGroupName+"/detach", cookie, "", nil, map[string]any{
		"materialize": true,
		"targets":     []map[string]any{{"zone": detachZone}},
	})
	if err != nil || code != http.StatusOK {
		stopProbes()
		probeWG.Wait()
		return fmt.Errorf("detach materialize=true on %s: status=%d err=%w body=%s", detachZone, code, err, raw)
	}

	select {
	case <-ctx.Done():
		stopProbes()
		probeWG.Wait()
		return ctx.Err()
	case <-time.After(probeHoldAfterDetach):
	}
	stopProbes()
	probeWG.Wait()

	if f := failCount.Load(); f > 0 {
		return fmt.Errorf("detach materialize=true suffered %d/%d failed DNS probes (first: %w)", f, probeCount.Load(), firstFail)
	}
	if probeCount.Load() < 10 {
		return fmt.Errorf("too few DNS probes executed during detach: %d", probeCount.Load())
	}

	// Verify record_groups is now empty on z001 and all 5 RRsets are materialized as own records.
	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+detachZone, cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET %s after detach: status=%d err=%w body=%s", detachZone, code, err, raw)
	}
	var zMeta struct {
		RecordGroups []string `json:"record_groups"`
	}
	if err := json.Unmarshal(raw, &zMeta); err != nil {
		return err
	}
	if len(zMeta.RecordGroups) != 0 {
		return fmt.Errorf("%s still has record_groups=%v after detach", detachZone, zMeta.RecordGroups)
	}

	code, raw, _, err = cli.doJSON(ctx, http.MethodGet, baseURL+"/api/v1/zones/"+detachZone+"/rrsets", cookie, "", nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("GET own rrsets of %s: status=%d err=%w body=%s", detachZone, code, err, raw)
	}
	var ownSets struct {
		Items []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &ownSets); err != nil {
		return err
	}
	have := map[string]bool{}
	for _, it := range ownSets.Items {
		have[it.Name+"/"+it.Type] = true
	}
	for _, wantKey := range []string{"www/A", "@/MX", "blog/CNAME", "@/TXT", "_dmarc/TXT"} {
		if !have[wantKey] {
			return fmt.Errorf("materialized own rrsets of %s missing %s (got %v)", detachZone, wantKey, have)
		}
	}

	// Mutate std-site-01 www A -> 198.51.100.30 and prove attached zones update while materialized z001 stays at 198.51.100.20!
	wwwVer, err := getGroupRRsetVersion(ctx, cli, baseURL, cookie, stdGroupName, "www", "A")
	if err != nil {
		return err
	}
	code, raw, _, err = cli.doJSON(ctx, http.MethodPost, baseURL+"/api/v1/record-groups/"+stdGroupName+"/batches", cookie, "", nil, map[string]any{
		"changes": []map[string]any{
			{"op": "put", "name": "www", "type": "A", "version": wwwVer, "ttl": 300, "records": []string{stdWWWPostDet}},
		},
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("post-detach edit %s www A -> %s: status=%d err=%w body=%s", stdGroupName, stdWWWPostDet, code, err, raw)
	}

	for _, node := range dnsNodes {
		if err := waitDNSExact(ctx, node, "www."+stillSignedZone+".", dns.TypeA, []string{stdWWWPostDet}, true, 20*time.Second); err != nil {
			return fmt.Errorf("attached signed zone %s did not update on %s: %w", stillSignedZone, node, err)
		}
		if err := waitDNSExact(ctx, node, "www."+stillUnsignedZone+".", dns.TypeA, []string{stdWWWPostDet}, false, 20*time.Second); err != nil {
			return fmt.Errorf("attached unsigned zone %s did not update on %s: %w", stillUnsignedZone, node, err)
		}
		if err := waitDNSExact(ctx, node, "www."+detachZone+".", dns.TypeA, []string{stdWWWUpdated}, true, 10*time.Second); err != nil {
			return fmt.Errorf("materialized detached zone %s changed unexpectedly on %s: %w", detachZone, node, err)
		}
	}

	_, _ = fmt.Fprintf(out, "groups [detach-materialize]: passed (%d continuous DO=1 probes with 0 failures, all 5 RRsets materialized, post-detach isolation verified)\n",
		probeCount.Load())
	return nil
}
