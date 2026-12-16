package main

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// metricsSnapshot holds the DNS and DNSSEC counters scraped from /metrics.
type metricsSnapshot struct {
	signedZones      float64
	pendingSigs      float64
	udpBuckets       map[float64]uint64 // upper bound in seconds (Inf for +Inf) -> cumulative count
	udpCount         uint64
	udpSumSeconds    float64
	udpAnswersTotal  uint64
	udpServfailTotal uint64
	limitedTotal     uint64
}

func scrapeMetrics(ctx context.Context, client *http.Client, metricsURL string) (metricsSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/metrics", nil)
	if err != nil {
		return metricsSnapshot{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return metricsSnapshot{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return metricsSnapshot{}, fmt.Errorf("/metrics returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return metricsSnapshot{}, err
	}
	return parseMetrics(string(body)), nil
}

// parseMetrics parses the Prometheus text exposition lines we need from /metrics.
func parseMetrics(text string) metricsSnapshot {
	snap := metricsSnapshot{udpBuckets: map[float64]uint64{}}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseFloat(fields[len(fields)-1], 64)
		if err != nil {
			continue
		}
		metric := fields[0]
		name, labels := splitMetric(metric)
		switch name {
		case "udns_dnssec_zones":
			if labels["state"] == "signed" {
				snap.signedZones = val
			}
		case "udns_dnssec_pending_signatures":
			snap.pendingSigs = val
		case "udns_dns_answer_seconds_bucket":
			if labels["transport"] == "udp" {
				leStr := labels["le"]
				var le float64
				if leStr == "+Inf" {
					le = math.Inf(1)
				} else if parsed, perr := strconv.ParseFloat(leStr, 64); perr == nil {
					le = parsed
				} else {
					continue
				}
				snap.udpBuckets[le] = uint64(val)
			}
		case "udns_dns_answer_seconds_count":
			if labels["transport"] == "udp" {
				snap.udpCount = uint64(val)
			}
		case "udns_dns_answer_seconds_sum":
			if labels["transport"] == "udp" {
				snap.udpSumSeconds = val
			}
		case "udns_dns_answers_total":
			if labels["transport"] == "udp" {
				snap.udpAnswersTotal += uint64(val)
				if labels["rcode"] == "SERVFAIL" {
					snap.udpServfailTotal += uint64(val)
				}
			}
		case "udns_dns_limited_answers_total":
			snap.limitedTotal += uint64(val)
		}
	}
	return snap
}

func splitMetric(s string) (string, map[string]string) {
	open := strings.IndexByte(s, '{')
	if open < 0 || !strings.HasSuffix(s, "}") {
		return s, nil
	}
	name := s[:open]
	inner := s[open+1 : len(s)-1]
	labels := map[string]string{}
	for part := range strings.SplitSeq(inner, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		labels[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return name, labels
}

// serverDNSStats summarizes the delta of server-side DNS metrics across a measurement window.
type serverDNSStats struct {
	count    uint64
	meanUS   float64
	pctLE5ms float64
	p99MS    float64
	servfail uint64
	limited  uint64
}

func diffDNSStats(before, after metricsSnapshot) serverDNSStats {
	var st serverDNSStats
	if after.udpCount > before.udpCount {
		st.count = after.udpCount - before.udpCount
	}
	if after.udpServfailTotal > before.udpServfailTotal {
		st.servfail = after.udpServfailTotal - before.udpServfailTotal
	}
	if after.limitedTotal > before.limitedTotal {
		st.limited = after.limitedTotal - before.limitedTotal
	}
	if st.count == 0 {
		return st
	}
	sumDelta := after.udpSumSeconds - before.udpSumSeconds
	if sumDelta < 0 {
		sumDelta = 0
	}
	st.meanUS = (sumDelta / float64(st.count)) * 1e6

	bounds := make([]float64, 0, len(after.udpBuckets))
	for b := range after.udpBuckets {
		bounds = append(bounds, b)
	}
	sort.Float64s(bounds)

	var le5 uint64
	target99 := 0.99 * float64(st.count)
	prevBound := 0.0
	var prevCum uint64
	found99 := false
	for _, b := range bounds {
		cum := uint64(0)
		if after.udpBuckets[b] > before.udpBuckets[b] {
			cum = after.udpBuckets[b] - before.udpBuckets[b]
		}
		if math.Abs(b-0.005) < 1e-9 {
			le5 = cum
		}
		if !found99 && float64(cum) >= target99 {
			found99 = true
			switch {
			case math.IsInf(b, 1):
				st.p99MS = prevBound * 1000
			case cum > prevCum:
				frac := (target99 - float64(prevCum)) / float64(cum-prevCum)
				st.p99MS = (prevBound + frac*(b-prevBound)) * 1000
			default:
				st.p99MS = b * 1000
			}
		}
		if !math.IsInf(b, 1) {
			prevBound = b
		}
		prevCum = cum
	}
	st.pctLE5ms = 100 * float64(le5) / float64(st.count)
	return st
}
