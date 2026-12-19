package main

import "testing"

func TestParseEndpointSlicesReadyIdentityPortIPv6(t *testing.T) {
	data := []byte(`{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSliceList","items":[
	 {"kind":"EndpointSlice","ports":[{"name":"metrics","port":9090},{"name":"agent","port":8443,"protocol":"TCP"}],
	  "endpoints":[
	   {"addresses":["10.0.0.1","fd00::1"],"nodeName":"node-a","targetRef":{"name":"agent-x"},"conditions":{"ready":true}},
	   {"addresses":["10.0.0.2"],"nodeName":"node-b","conditions":{"ready":false,"serving":true}},
	   {"addresses":["10.0.0.3"],"targetRef":{"name":"node-c"},"conditions":{"ready":null}},
	   {"addresses":["10.0.0.4"],"nodeName":"node-d"}]},
	 {"kind":"EndpointSlice","ports":[{"port":8443}],
	  "endpoints":[
	   {"addresses":["10.0.0.1"],"nodeName":"node-a","conditions":{"ready":true}},
	   {"addresses":["10.0.0.5"],"nodeName":"node-e","conditions":{"ready":true}},
	   {"addresses":["10.0.0.5"],"nodeName":"node-z","conditions":{"ready":true}}]}
	]}`)
	refs, kind, err := parseDiscovery(data)
	if err != nil || kind != "slice" {
		t.Fatalf("kind=%s err=%v", kind, err)
	}
	byIP := map[string]AgentRef{}
	for _, r := range refs {
		byIP[r.IP] = r
	}
	if _, ok := byIP["10.0.0.2"]; ok {
		t.Fatal("ready=false must be excluded even if serving")
	}
	if byIP["10.0.0.1"].ServerName != "node-a" || byIP["10.0.0.1"].Port != 8443 {
		t.Fatalf("nodeName+slice port: %+v", byIP["10.0.0.1"])
	}
	if byIP["fd00::1"].ServerName != "node-a" || byIP["fd00::1"].Port != 8443 {
		t.Fatalf("IPv6 address kept with identity/port: %+v", byIP["fd00::1"])
	}
	if byIP["10.0.0.3"].ServerName != "node-c" {
		t.Fatalf("ready=null included, targetRef fallback: %+v", byIP["10.0.0.3"])
	}
	if byIP["10.0.0.4"].ServerName != "node-d" {
		t.Fatalf("no conditions included: %+v", byIP["10.0.0.4"])
	}
	if byIP["10.0.0.5"].ServerName != "" {
		t.Fatalf("conflicting nodeNames must drop pin: %+v", byIP["10.0.0.5"])
	}
	if len(refs) != 5 {
		t.Fatalf("dedupe across slices, want 5 refs got %+v", refs)
	}
}

func TestParseSlicePortConflictAndUDPIgnored(t *testing.T) {
	data := []byte(`{"kind":"EndpointSliceList","items":[
	 {"ports":[{"name":"agent","port":8443,"protocol":"UDP"},{"port":8080}],
	  "endpoints":[{"addresses":["10.0.0.1"],"nodeName":"node-a","conditions":{"ready":true}}]},
	 {"ports":[{"port":9999}],
	  "endpoints":[{"addresses":["10.0.0.1"],"nodeName":"node-a","conditions":{"ready":true}}]}
	]}`)
	refs, err := parseEndpointSlices(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].Port != 0 {
		t.Fatalf("port conflict must drop port (fallback), UDP ignored: %+v", refs)
	}
}

func TestParseDiscoveryEndpointsFallbackKind(t *testing.T) {
	refs, kind, err := parseDiscovery([]byte(
		`{"kind":"Endpoints","subsets":[{"addresses":[{"ip":"10.0.0.9","nodeName":"node-a"}],"ports":[{"name":"totals","port":8443}]}]}`))
	if err != nil || kind != "endpoints" || len(refs) != 1 ||
		refs[0].ServerName != "node-a" || refs[0].Port != 8443 {
		t.Fatalf("refs=%+v kind=%s err=%v", refs, kind, err)
	}
	// List of slices dispatch.
	refs, kind, err = parseDiscovery([]byte(
		`{"kind":"List","items":[{"kind":"EndpointSlice","ports":[{"port":8443}],"endpoints":[{"addresses":["10.0.0.1"],"nodeName":"node-a","conditions":{"ready":true}}]}]}`))
	if err != nil || kind != "slice" || len(refs) != 1 {
		t.Fatalf("list-of-slices refs=%+v kind=%s err=%v", refs, kind, err)
	}
}
