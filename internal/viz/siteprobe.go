// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	oam "github.com/owasp-amass/open-asset-model"
)

const siteProbeObservationType = "SiteProbeObservation"

type siteProbeHop struct {
	URL         string             `json:"url"`
	IP          string             `json:"ip"`
	Status      int                `json:"status"`
	HTTPVersion string             `json:"http_version"`
	TLS         string             `json:"tls"`
	Headers     map[string]string  `json:"headers"`
	Timings     map[string]float64 `json:"timings_ms"`
	DNS         struct {
		IPv4  []string   `json:"A"`
		IPv6  []string   `json:"AAAA"`
		CNAME [][]string `json:"cname_chain"`
	} `json:"dns"`
	Certificate struct {
		CN            string   `json:"cn"`
		Issuer        string   `json:"issuer"`
		Expires       string   `json:"expires_utc"`
		DaysRemaining *float64 `json:"days_remaining"`
		SHA256        string   `json:"sha256"`
	} `json:"tls_certificate"`
}

type siteProbeNodeKey struct{ kind, value string }

type siteProbeEdgeKey struct {
	from, to int
	label    string
}

type siteProbeGraph struct {
	nodes   []Node
	edges   []Edge
	nodeIDs map[siteProbeNodeKey]int
	linked  map[siteProbeEdgeKey]bool
}

// addSiteProbeData adds observations to the export graph from a saved CSV report.
func addSiteProbeData(input io.Reader, domains []string, since time.Time, nodes []Node, edges []Edge) ([]Node, []Edge, error) {
	graph := siteProbeGraph{
		nodes: nodes, edges: edges,
		nodeIDs: make(map[siteProbeNodeKey]int), linked: make(map[siteProbeEdgeKey]bool),
	}
	for _, node := range nodes {
		graph.nodeIDs[siteProbeNodeKey{node.Type, node.Label}] = node.ID
	}
	for _, edge := range edges {
		graph.linked[siteProbeEdgeKey{edge.From, edge.To, edge.Label}] = true
	}

	reader := csv.NewReader(input)
	header, err := reader.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("read SiteProbe CSV header: %w", err)
	}
	columns := make(map[string]int, len(header))
	header[0] = strings.TrimPrefix(header[0], "\uFEFF")
	for i, name := range header {
		if _, ok := columns[name]; ok {
			return nil, nil, fmt.Errorf("duplicate SiteProbe CSV column %q", name)
		}
		columns[name] = i
	}
	for _, name := range []string{"url", "hops", "checked_utc", "outcome"} {
		if _, ok := columns[name]; !ok {
			return nil, nil, fmt.Errorf("missing SiteProbe CSV column %q", name)
		}
	}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			return graph.nodes, graph.edges, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read SiteProbe CSV: %w", err)
		}
		line, _ := reader.FieldPos(0)
		if err := graph.addReport(row, columns, line, domains, since); err != nil {
			return nil, nil, fmt.Errorf("SiteProbe CSV line %d: %w", line, err)
		}
	}
}

func (graph *siteProbeGraph) addReport(row []string, columns map[string]int, line int, domains []string, since time.Time) error {
	target := row[columns["url"]]
	if target == "" {
		return nil // SiteProbe could not normalize this input.
	}
	root, err := parseSiteProbeURL(target)
	if err != nil {
		return err
	}
	if len(domains) > 0 && !domainNameInScope(root.Hostname(), domains) {
		return nil
	}
	checked, err := time.Parse(time.RFC3339, row[columns["checked_utc"]])
	if err != nil {
		return fmt.Errorf("invalid checked_utc: %w", err)
	}
	if !since.IsZero() && checked.Before(since) {
		return nil
	}
	var hops []siteProbeHop
	if err := json.Unmarshal([]byte(row[columns["hops"]]), &hops); err != nil {
		return fmt.Errorf("decode hops: %w", err)
	}
	summary := "Run outcome: " + row[columns["outcome"]]
	if col, ok := columns["edge_providers"]; ok && row[col] != "" {
		var providers []string
		if err := json.Unmarshal([]byte(row[col]), &providers); err != nil {
			return fmt.Errorf("decode edge_providers: %w", err)
		}
		if len(providers) > 0 {
			summary += "\nObserved edge providers: " + strings.Join(providers, ", ")
		}
	}
	if col, ok := columns["comparison_status"]; ok && row[col] != "" {
		summary += "\nBaseline comparison: " + row[col]
	}
	previous := -1
	for index, hop := range hops {
		u, err := parseSiteProbeURL(hop.URL)
		if err != nil {
			return fmt.Errorf("hop %d: %w", index, err)
		}
		host := graph.addHost(u.Hostname())
		address := graph.addNode(string(oam.URL), u.String(), u.String(), "URL: "+u.String())
		label := fmt.Sprintf("%s · hop %d", checked.UTC().Format(time.RFC3339), index)
		observation := graph.addNode(siteProbeObservationType, fmt.Sprintf("%d/%d", line, index), label,
			hop.title(fmt.Sprintf("SiteProbe %s\n%s\n%s", label, u, summary)))
		graph.link(host, address, "url")
		graph.link(address, observation, "observed_as")
		if previous >= 0 {
			graph.link(previous, observation, "redirects_to")
		}
		previous = observation
		graph.addNetwork(hop, host, observation)
		if hash := strings.ToLower(hop.Certificate.SHA256); validFingerprint(hash) {
			label := hash
			if cn := hop.Certificate.CN; cn != "" {
				label = fmt.Sprintf("%s (%s)", cn, hash[:12])
			}
			cert := graph.addNode(string(oam.TLSCertificate), hash, label, "TLS certificate SHA-256: "+hash)
			graph.link(observation, cert, "served_certificate")
		}
	}
	return nil
}

func (graph *siteProbeGraph) addNetwork(hop siteProbeHop, host, observation int) {
	for _, alias := range hop.DNS.CNAME {
		if len(alias) == 2 && alias[0] != "" && alias[1] != "" {
			graph.link(graph.addHost(alias[0]), graph.addHost(alias[1]), "cname")
		}
	}
	for _, record := range []struct {
		label string
		ips   []string
	}{{"dns_a", hop.DNS.IPv4}, {"dns_aaaa", hop.DNS.IPv6}, {"connected_to", []string{hop.IP}}} {
		for _, ip := range record.ips {
			address, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			source := host
			if record.label == "connected_to" {
				source = observation
			}
			graph.link(source, graph.addHost(address.String()), record.label)
		}
	}
}

func (hop siteProbeHop) title(title string) string {
	lines := []string{title}
	if hop.Status != 0 {
		status := "HTTP status: " + strconv.Itoa(hop.Status)
		if hop.HTTPVersion != "" {
			status += " (HTTP/" + hop.HTTPVersion + ")"
		}
		lines = append(lines, status)
	}
	for _, key := range []string{"dns", "connect", "tls_handshake", "ttfb", "transfer"} {
		if value, ok := hop.Timings[key]; ok {
			lines = append(lines, fmt.Sprintf("%s: %g ms", key, value))
		}
	}
	for _, key := range []string{"server", "cache-status", "age", "x-cache", "x-cache-remote", "akamai-cache-status", "cf-cache-status", "x-sucuri-cache"} {
		if value := hop.Headers[key]; value != "" {
			lines = append(lines, key+": "+value)
		}
	}
	for _, entry := range []struct{ label, value string }{
		{"TLS verification", hop.TLS}, {"Certificate CN", hop.Certificate.CN},
		{"Certificate issuer", hop.Certificate.Issuer}, {"Certificate expiry UTC", hop.Certificate.Expires},
	} {
		if entry.value != "" {
			lines = append(lines, entry.label+": "+entry.value)
		}
	}
	if days := hop.Certificate.DaysRemaining; days != nil {
		lines = append(lines, fmt.Sprintf("Certificate days remaining: %g", *days))
	}
	return strings.Join(lines, "\n")
}

func parseSiteProbeURL(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("expected a SiteProbe HTTP(S) URL")
	}
	return parsed, nil
}

func validFingerprint(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

func (graph *siteProbeGraph) addHost(host string) int {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	kind := string(oam.FQDN)
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
		kind = string(oam.IPAddress)
	}
	return graph.addNode(kind, host, host, kind+": "+host)
}

func (graph *siteProbeGraph) addNode(kind, key, label, title string) int {
	index := siteProbeNodeKey{kind, key}
	if id, ok := graph.nodeIDs[index]; ok {
		return id
	}
	id := len(graph.nodes)
	graph.nodeIDs[index] = id
	graph.nodes = append(graph.nodes, Node{ID: id, Type: kind, Label: label, Title: title})
	return id
}

func (graph *siteProbeGraph) link(from, to int, label string) {
	key := siteProbeEdgeKey{from, to, label}
	if graph.linked[key] {
		return
	}
	graph.linked[key] = true
	graph.edges = append(graph.edges, Edge{From: from, To: to, Label: label, Title: label})
}
