package main

// Discovery parse: EndpointSlice (discovery.k8s.io/v1) + Endpoints
// fallback. Port of p84.py parse_endpointslices / parse_endpoints /
// _merge_identity / _merge_port / _pick_port semantics:
//   - ready only: conditions.ready=false excluded even if serving;
//     ready=true or null/absent (unknown) included (k8s rule, p84
//     audit #5 kept + labelled: dead agent with null ready costs one
//     bounded timeout per cycle, parallel).
//   - identity: endpoint nodeName wins (agent cert is per node),
//     targetRef.name fallback; same ip with two different same-tier
//     identities = conflict, pin dropped, never guess.
//   - port: slice/subset ports, named agent/totals/http preferred,
//     else first TCP; same ip with two ports = conflict, port
//     dropped (AGENT_PORT fallback), never guess.
//   - addresses may be IPv4 or IPv6; both kept as-is (poll URL uses
//     net.JoinHostPort, so IPv6 is bracketed).

import (
	"encoding/json"
	"sort"
	"strings"
)

type AgentRef struct {
	IP         string
	ServerName string
	Port       int // 0 = use AGENT_PORT fallback
	// Node: EndpointSlice/Endpoints nodeName for this IP ("" if only
	// targetRef or conflict). Phase90 leg B shared-identity mode
	// checks the agent payload node_id against this, fail closed.
	Node string
}

type discAcc struct {
	ips     []string
	seen    map[string]bool
	names   map[string]string
	nodes   map[string]string
	sources map[string]string // ip -> nodeName|targetRef|conflict ; ip+":port" -> conflict
	ports   map[string]int
}

func newDiscAcc() *discAcc {
	return &discAcc{seen: map[string]bool{}, names: map[string]string{},
		nodes: map[string]string{}, sources: map[string]string{},
		ports: map[string]int{}}
}

// mergeIdentity mirrors p84 _merge_identity.
func (a *discAcc) mergeIdentity(ip, name, src string) {
	if name == "" {
		return
	}
	if a.sources[ip] == "conflict" {
		// pin stays dropped
	} else if cur, ok := a.names[ip]; ok && cur != name {
		if src == "nodeName" && a.sources[ip] == "targetRef" {
			a.names[ip] = name
			a.sources[ip] = src
		} else if src == "targetRef" && a.sources[ip] == "nodeName" {
			// nodeName already wins
		} else {
			delete(a.names, ip)
			a.sources[ip] = "conflict"
		}
	} else if _, ok := a.names[ip]; !ok || src == "nodeName" {
		a.names[ip] = name
		a.sources[ip] = src
	}
}

func (a *discAcc) mergePort(ip string, port int) {
	if port == 0 {
		return
	}
	if cur, ok := a.ports[ip]; ok && cur != port {
		delete(a.ports, ip)
		a.sources[ip+":port"] = "conflict"
	} else if a.sources[ip+":port"] != "conflict" {
		a.ports[ip] = port
	}
}

func (a *discAcc) add(ip, nodeName, targetRef string, port int) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	if !a.seen[ip] {
		a.seen[ip] = true
		a.ips = append(a.ips, ip)
	}
	a.mergePort(ip, port)
	node := strings.TrimSpace(nodeName)
	tname := strings.TrimSpace(targetRef)
	switch {
	case node != "":
		if cur, ok := a.nodes[ip]; ok && cur != node {
			delete(a.nodes, ip) // two nodeNames, one IP: never guess
			a.sources[ip+":node"] = "conflict"
		} else if a.sources[ip+":node"] != "conflict" {
			a.nodes[ip] = node
		}
		a.mergeIdentity(ip, node, "nodeName")
	case tname != "":
		a.mergeIdentity(ip, tname, "targetRef")
	}
}

func (a *discAcc) refs() []AgentRef {
	ips := append([]string(nil), a.ips...)
	sort.Strings(ips) // p84 returns sorted ips
	out := make([]AgentRef, 0, len(ips))
	for _, ip := range ips {
		out = append(out, AgentRef{IP: ip, ServerName: a.names[ip], Port: a.ports[ip], Node: a.nodes[ip]})
	}
	return out
}

type discPort struct {
	Name     string `json:"name"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// pickPort mirrors p84 _pick_port.
func pickPort(ports []discPort) int {
	var cands []discPort
	for _, p := range ports {
		proto := p.Protocol
		if proto == "" {
			proto = "TCP"
		}
		if p.Port > 0 && p.Port < 65536 && proto == "TCP" {
			cands = append(cands, p)
		}
	}
	for _, want := range []string{"agent", "totals", "http"} {
		for _, p := range cands {
			if p.Name == want {
				return p.Port
			}
		}
	}
	if len(cands) > 0 {
		return cands[0].Port
	}
	return 0
}

type targetRef struct {
	Name string `json:"name"`
}

// parseEndpoints: ready addresses only (subsets[].addresses).
func parseEndpoints(data []byte) ([]AgentRef, error) {
	var ep struct {
		Subsets []struct {
			Addresses []struct {
				IP        string     `json:"ip"`
				NodeName  string     `json:"nodeName"`
				TargetRef *targetRef `json:"targetRef"`
			} `json:"addresses"`
			Ports []discPort `json:"ports"`
		} `json:"subsets"`
	}
	if err := json.Unmarshal(data, &ep); err != nil {
		return nil, err
	}
	acc := newDiscAcc()
	for _, s := range ep.Subsets {
		port := pickPort(s.Ports)
		for _, a := range s.Addresses {
			tname := ""
			if a.TargetRef != nil {
				tname = a.TargetRef.Name
			}
			acc.add(a.IP, a.NodeName, tname, port)
		}
	}
	return acc.refs(), nil
}

type endpointSlice struct {
	Ports     []discPort `json:"ports"`
	Endpoints []struct {
		Addresses  []string   `json:"addresses"`
		NodeName   string     `json:"nodeName"`
		TargetRef  *targetRef `json:"targetRef"`
		Conditions *struct {
			Ready *bool `json:"ready"` // nil = unknown = included
		} `json:"conditions"`
	} `json:"endpoints"`
}

// parseEndpointSlices: single slice, EndpointSliceList, or List of
// slices. Ready=false excluded; ready true/null included.
func parseEndpointSlices(data []byte) ([]AgentRef, error) {
	var list struct {
		Items []endpointSlice `json:"items"`
	}
	var items []endpointSlice
	if err := json.Unmarshal(data, &list); err == nil && list.Items != nil {
		items = list.Items
	} else {
		var single endpointSlice
		if err := json.Unmarshal(data, &single); err != nil {
			return nil, err
		}
		items = []endpointSlice{single}
	}
	acc := newDiscAcc()
	for _, sl := range items {
		port := pickPort(sl.Ports)
		for _, ep := range sl.Endpoints {
			if ep.Conditions != nil && ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			tname := ""
			if ep.TargetRef != nil {
				tname = ep.TargetRef.Name
			}
			for _, ip := range ep.Addresses {
				acc.add(ip, ep.NodeName, tname, port)
			}
		}
	}
	return acc.refs(), nil
}

// parseDiscovery dispatches on kind, mirrors p84 parse_discovery.
// Returns refs + kind label ("slice"|"endpoints").
func parseDiscovery(data []byte) ([]AgentRef, string, error) {
	var head struct {
		Kind  string `json:"kind"`
		Items []struct {
			Kind string `json:"kind"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, "", err
	}
	switch head.Kind {
	case "EndpointSlice", "EndpointSliceList":
		refs, err := parseEndpointSlices(data)
		return refs, "slice", err
	case "List":
		if len(head.Items) > 0 {
			allSlices := true
			for _, i := range head.Items {
				if i.Kind != "EndpointSlice" {
					allSlices = false
				}
			}
			if allSlices {
				refs, err := parseEndpointSlices(data)
				return refs, "slice", err
			}
		}
	}
	refs, err := parseEndpoints(data)
	return refs, "endpoints", err
}
