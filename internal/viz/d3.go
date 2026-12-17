// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	_ "embed"
	"html/template"
	"io"

	oam "github.com/owasp-amass/open-asset-model"
)

//go:embed d3.html.tmpl
var d3Template string

type d3Edge struct {
	Source      int    `json:"source"`
	Destination int    `json:"target"`
	Label       string `json:"label"`
}

type d3Node struct {
	ID    int    `json:"id"`
	Num   int    `json:"num"`
	Label string `json:"label"`
	Color string `json:"color"`
	Type  string `json:"type"`
}

type d3Graph struct {
	MaxNum int      `json:"maxNum"`
	Nodes  []d3Node `json:"nodes"`
	Edges  []d3Edge `json:"edges"`
}

// WriteD3Data generates a HTML file that displays the Amass graph using D3.
func WriteD3Data(output io.Writer, nodes []Node, edges []Edge) error {
	colors := map[string]string{
		string(oam.Account):          "chocolate",
		string(oam.AutnumRecord):     "yellow",
		string(oam.AutonomousSystem): "blue",
		string(oam.ContactRecord):    "cornsilk",
		string(oam.DomainRecord):     "yellow",
		string(oam.File):             "azure",
		string(oam.FQDN):             "green",
		string(oam.FundsTransfer):    "red",
		string(oam.Identifier):       "chocolate",
		string(oam.IPAddress):        "orange",
		string(oam.IPNetRecord):      "yellow",
		string(oam.Location):         "darkgray",
		string(oam.Netblock):         "pink",
		string(oam.Organization):     "aqua",
		string(oam.Person):           "bisque",
		string(oam.Phone):            "coral",
		string(oam.Product):          "darkslategrey",
		string(oam.ProductRelease):   "darkslategrey",
		string(oam.Service):          "darkslategrey",
		string(oam.TLSCertificate):   "deeppink",
		string(oam.URL):              "steelblue",
		siteProbeObservationType:     "slateblue",
	}

	graph := &d3Graph{MaxNum: 1, Nodes: make([]d3Node, 0, len(nodes)), Edges: make([]d3Edge, 0, len(edges))}

	for idx, node := range nodes {
		graph.Nodes = append(graph.Nodes, d3Node{
			ID:    idx,
			Label: node.Title,
			Color: colors[node.Type],
			Type:  node.Type,
		})
	}

	for _, edge := range edges {
		graph.Edges = append(graph.Edges, d3Edge{
			Source:      edge.From,
			Destination: edge.To,
			Label:       edge.Title,
		})
		graph.Nodes[edge.From].Num++
		graph.Nodes[edge.To].Num++
	}

	for _, node := range graph.Nodes {
		if node.Num > graph.MaxNum {
			graph.MaxNum = node.Num
		}
	}

	t := template.Must(template.New("graph").Parse(d3Template))
	return t.Execute(output, graph)
}
