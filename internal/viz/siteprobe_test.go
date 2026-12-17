// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSiteProbeGraphOverlay(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	hops := `[
		{"url":"https://www.example.test/","status":302,"ip":"192.0.2.2",
		 "dns":{"A":["192.0.2.2"],"cname_chain":[["www.example.test","edge.example.test"]]}},
		{"url":"https://external.test/","status":200,"http_version":"2","tls":"verified",
		 "timings_ms":{"ttfb":7.5},"headers":{"cache-status":"edge; hit"},
		 "tls_certificate":{"cn":"external.test","sha256":"` + hash + `","days_remaining":0}}
	]`
	report := siteProbeTestCSV(t, [][]string{
		{"https://www.example.test/", "2026-12-15T00:00:00Z", "HTTP response", hops},
		{"https://www.example.test/", "2026-12-16T00:00:00Z", "HTTP response", hops},
		{"https://old.example.test/", "2026-12-01T00:00:00Z", "HTTP response", `[{"url":"https://old.example.test/"}]`},
		{"https://outofscope.test/", "2026-12-16T00:00:00Z", "HTTP response", `[{"url":"https://outofscope.test/"}]`},
		{"", "2026-12-16T00:00:00Z", "Invalid input", "[]"},
	})
	base := []Node{{ID: 0, Type: "FQDN", Label: "www.example.test"}}
	since := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	nodes, edges, err := addSiteProbeData(report, []string{"example.test"}, since, base, nil)
	require.NoError(t, err)
	require.Equal(t, base[0], nodes[0])

	counts := make(map[string]int)
	for _, node := range nodes {
		counts[node.Type]++
		require.NotContains(t, node.Label, "outofscope.test")
		require.NotContains(t, node.Label, "old.example.test")
		if node.Type == siteProbeObservationType && strings.Contains(node.Title, "HTTP/2") {
			require.Contains(t, node.Title, "ttfb: 7.5 ms")
			require.Contains(t, node.Title, "cache-status: edge; hit")
			require.Contains(t, node.Title, "Certificate CN: external.test")
			require.Contains(t, node.Title, "Certificate days remaining: 0")
		}
	}
	require.Equal(t, 3, counts["FQDN"]) // Merged hostname, CNAME target and external redirect.
	require.Equal(t, 1, counts["IPAddress"])
	require.Equal(t, 1, counts["TLSCertificate"])
	require.Equal(t, 4, counts[siteProbeObservationType])

	links := make(map[string]int)
	for _, edge := range edges {
		links[edge.Label]++
		if edge.Label == "connected_to" {
			require.Equal(t, siteProbeObservationType, nodes[edge.From].Type)
		}
	}
	require.Equal(t, 1, links["cname"])
	require.Equal(t, 1, links["dns_a"])
	require.Equal(t, 2, links["connected_to"])
	require.Equal(t, 2, links["redirects_to"])
	require.Equal(t, 2, links["served_certificate"])
}

func TestSiteProbeCSVError(t *testing.T) {
	_, _, err := addSiteProbeData(strings.NewReader("url,checked_utc,outcome\n"), nil, time.Time{}, nil, nil)
	require.ErrorContains(t, err, `missing SiteProbe CSV column "hops"`)

	report := siteProbeTestCSV(t, [][]string{{"https://example.test/", "2026-12-16T00:00:00Z", "DNS only", "[{"}})
	_, _, err = addSiteProbeData(report, nil, time.Time{}, nil, nil)
	require.ErrorContains(t, err, "SiteProbe CSV line 2: decode hops")
}

func TestSiteProbeExportEscaping(t *testing.T) {
	details := "SiteProbe detail\nCache: <edge> \"hit\""
	nodes := []Node{{ID: 0, Type: siteProbeObservationType, Label: `hop "0"`, Title: details}}
	var out bytes.Buffer
	require.NoError(t, WriteD3Data(&out, nodes, nil))
	require.Contains(t, out.String(), "tooltip.textContent = node.label")
	_, data, ok := strings.Cut(out.String(), "var graph = ")
	require.True(t, ok)
	data, _, ok = strings.Cut(data, ";\n")
	require.True(t, ok)
	require.NotContains(t, data, "<edge>")
	var graph d3Graph
	require.NoError(t, json.Unmarshal([]byte(data), &graph))
	require.Equal(t, details, graph.Nodes[0].Label)
	require.Equal(t, siteProbeObservationType, graph.Nodes[0].Type)

	out.Reset()
	require.NoError(t, WriteDOTData(&out, nodes, nil))
	require.Contains(t, out.String(), `label="hop \"0\""`)
	require.Contains(t, out.String(), `tooltip="SiteProbe detail\nCache: <edge> \"hit\""`)
}

func siteProbeTestCSV(t *testing.T, rows [][]string) *bytes.Buffer {
	t.Helper()
	var report bytes.Buffer
	writer := csv.NewWriter(&report)
	require.NoError(t, writer.Write([]string{"url", "checked_utc", "outcome", "hops"}))
	require.NoError(t, writer.WriteAll(rows))
	return &report
}
