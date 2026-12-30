package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"time"
)

const (
	defaultBenchIters  = 40
	defaultBenchWarmup = 5
	maxSearchP99MS     = 150.0 // specs/024 RNF-02: <= 150 ms p99 over 500 zones / 50,000 records
)

type searchBenchCase struct {
	Label    string
	Query    string
	Match    string
	Scope    string
	MinCount int
}

type benchStats struct {
	Label  string
	N      int
	P50MS  float64
	P95MS  float64
	P99MS  float64
	MaxMS  float64
	Result int
}

func defaultBenchCases() []searchBenchCase {
	return []searchBenchCase{
		{Label: "exact_fqdn", Query: "h00050.z250.example.com", Match: "exact", Scope: "name", MinCount: 1},
		{Label: "substring", Query: "h00050.z25", Match: "substring", Scope: "name", MinCount: 10},
		{Label: "wildcard", Query: "h0005?.z25*.example.com", Match: "wildcard", Scope: "name", MinCount: 50},
		{Label: "regex_re2", Query: `^h0005[0-5]\.z25[0-9]\.example\.com$`, Match: "regex", Scope: "name", MinCount: 60},
		{Label: "value_ip", Query: "198.51.100.42", Match: "auto", Scope: "value", MinCount: 1},
	}
}

func percentileMS(sorted []time.Duration, pct float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(pct*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return float64(sorted[idx]) / float64(time.Millisecond)
}

func runSearchBenchmark(
	ctx context.Context,
	rest *restClient,
	pool *tokenPool,
	cases []searchBenchCase,
	warmup, iters int,
	maxP99MS float64,
	out io.Writer,
) ([]benchStats, error) {
	if iters <= 0 {
		iters = defaultBenchIters
	}
	if warmup < 0 {
		warmup = 0
	}
	if maxP99MS <= 0 {
		maxP99MS = maxSearchP99MS
	}

	var allDurations []time.Duration
	results := make([]benchStats, 0, len(cases))

	for _, bc := range cases {
		params := url.Values{}
		params.Set("q", bc.Query)
		if bc.Match != "" {
			params.Set("match", bc.Match)
		}
		if bc.Scope != "" {
			params.Set("scope", bc.Scope)
		}
		reqPath := "/api/v1/search/records?" + params.Encode()

		// Warmup iterations (discarded from latency distribution).
		for range warmup {
			tok, err := pool.acquire(ctx)
			if err != nil {
				return nil, err
			}
			code, raw, _, err := rest.doJSONOnce(ctx, http.MethodGet, reqPath, "", tok, "", "", nil)
			if err != nil || code != http.StatusOK {
				return nil, fmt.Errorf("bench warmup %s: status=%d err=%w body=%s", bc.Label, code, err, raw)
			}
		}

		durs := make([]time.Duration, 0, iters)
		lastCount := 0
		for i := range iters {
			tok, err := pool.acquire(ctx)
			if err != nil {
				return nil, err
			}
			t0 := time.Now()
			code, raw, _, err := rest.doJSONOnce(ctx, http.MethodGet, reqPath, "", tok, "", "", nil)
			elapsed := time.Since(t0)
			if err != nil || code != http.StatusOK {
				return nil, fmt.Errorf("bench %s iter=%d: status=%d err=%w body=%s", bc.Label, i, code, err, raw)
			}
			var body struct {
				TotalCount int `json:"total_count"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				return nil, fmt.Errorf("bench %s decode: %w", bc.Label, err)
			}
			if body.TotalCount < bc.MinCount {
				return nil, fmt.Errorf("bench %s iter=%d: total_count=%d, want >= %d", bc.Label, i, body.TotalCount, bc.MinCount)
			}
			lastCount = body.TotalCount
			durs = append(durs, elapsed)
			allDurations = append(allDurations, elapsed)
		}

		slices.Sort(durs)
		st := benchStats{
			Label:  bc.Label,
			N:      len(durs),
			P50MS:  percentileMS(durs, 0.50),
			P95MS:  percentileMS(durs, 0.95),
			P99MS:  percentileMS(durs, 0.99),
			MaxMS:  percentileMS(durs, 1.00),
			Result: lastCount,
		}
		results = append(results, st)
		_, _ = fmt.Fprintf(out, "navigation [bench %s]: n=%d matches=%d p50=%.2f ms p95=%.2f ms p99=%.2f ms max=%.2f ms (goal <= %.0f ms)\n",
			st.Label, st.N, st.Result, st.P50MS, st.P95MS, st.P99MS, st.MaxMS, maxP99MS)
		if st.P99MS > maxP99MS {
			return results, fmt.Errorf("RNF-02 FAILED on %s: p99=%.2f ms exceeds %.0f ms", st.Label, st.P99MS, maxP99MS)
		}
	}

	slices.Sort(allDurations)
	overallP50 := percentileMS(allDurations, 0.50)
	overallP95 := percentileMS(allDurations, 0.95)
	overallP99 := percentileMS(allDurations, 0.99)
	overallMax := percentileMS(allDurations, 1.00)
	_, _ = fmt.Fprintf(out, "navigation [bench overall]: n=%d p50=%.2f ms p95=%.2f ms p99=%.2f ms max=%.2f ms (goal <= %.0f ms)\n",
		len(allDurations), overallP50, overallP95, overallP99, overallMax, maxP99MS)
	if overallP99 > maxP99MS {
		return results, fmt.Errorf("RNF-02 FAILED overall: p99=%.2f ms exceeds %.0f ms", overallP99, maxP99MS)
	}
	return results, nil
}
