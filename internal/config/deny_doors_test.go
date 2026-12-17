package config

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDenyDoors_EnvSetsTheDoor(t *testing.T) {
	setEnvs(t, map[string]string{
		"IRON_DNS_PROXY_IP": "127.0.0.1",
		"IRON_TLS_CA_CERT":  "/ca.pem",
		"IRON_TLS_CA_KEY":   "/ca-key.pem",
	})
	t.Setenv("IRON_PROXY_UPSTREAM_DENY_DOORS", `[{"host":"03.H.us1.tangle.sh.","cidrs":["40.160.77.92/32"],"ports":[443]}]`)

	cfg, err := LoadConfig("")
	require.NoError(t, err)
	rules, err := CompileDenyDoors(cfg.Proxy.UpstreamDenyDoors)
	require.NoError(t, err)
	require.Equal(t, []DenyDoorRule{{
		Host:     "03.h.us1.tangle.sh",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("40.160.77.92/32")},
		Ports:    []uint16{443},
	}}, rules)
}

func TestDenyDoors_EnvRefusesUnknownFieldsAndWideDoors(t *testing.T) {
	setEnvs(t, map[string]string{
		"IRON_DNS_PROXY_IP": "127.0.0.1",
		"IRON_TLS_CA_CERT":  "/ca.pem",
		"IRON_TLS_CA_KEY":   "/ca-key.pem",
	})
	for _, raw := range []string{
		`[{"host":"03.h.us1.tangle.sh","cidrs":["40.160.77.92/32"],"ports":[443],"paths":["/"]}]`,
		`[{"host":"03.h.us1.tangle.sh","cidrs":["40.160.77.0/24"],"ports":[443]}]`,
		`{"host":"03.h.us1.tangle.sh","cidrs":["40.160.77.92/32"],"ports":[443]}`,
		`[] []`,
	} {
		t.Setenv("IRON_PROXY_UPSTREAM_DENY_DOORS", raw)
		_, err := LoadConfig("")
		require.ErrorContains(t, err, "IRON_PROXY_UPSTREAM_DENY_DOORS", raw)
	}
}

func TestDenyDoors_FileFieldIsValidated(t *testing.T) {
	doc := func(cidr string) string {
		return `
dns:
  proxy_ip: "10.0.0.1"
proxy:
  upstream_deny_doors:
    - host: "04.h.tangle.sh"
      cidrs: ["` + cidr + `"]
      ports: [443]
tls:
  ca_cert: "/tmp/ca.crt"
  ca_key: "/tmp/ca.key"
`
	}
	cfg, err := Load(strings.NewReader(doc("2.29.249.141/32")))
	require.NoError(t, err)
	require.Equal(t, []DenyDoor{{Host: "04.h.tangle.sh", CIDRs: []string{"2.29.249.141/32"}, Ports: []int{443}}}, cfg.Proxy.UpstreamDenyDoors)

	_, err = Load(strings.NewReader(doc("2.29.249.0/24")))
	require.ErrorContains(t, err, "proxy.upstream_deny_doors")
}

func TestCompileDenyDoors_RefusesAnythingBeyondOneNameAddressAndPort(t *testing.T) {
	address := []string{"40.160.77.92/32"}
	cases := []struct {
		name string
		door DenyDoor
	}{
		{"wildcard host", DenyDoor{Host: "*.h.us1.tangle.sh", CIDRs: address, Ports: []int{443}}},
		{"host with a port", DenyDoor{Host: "03.h.us1.tangle.sh:443", CIDRs: address, Ports: []int{443}}},
		{"address literal host", DenyDoor{Host: "40.160.77.92", CIDRs: address, Ports: []int{443}}},
		{"empty host", DenyDoor{CIDRs: address, Ports: []int{443}}},
		{"a network, not one address", DenyDoor{Host: "03.h.us1.tangle.sh", CIDRs: []string{"40.160.77.0/24"}, Ports: []int{443}}},
		{"an IPv4-mapped address", DenyDoor{Host: "03.h.us1.tangle.sh", CIDRs: []string{"::ffff:40.160.77.92/128"}, Ports: []int{443}}},
		{"no addresses", DenyDoor{Host: "03.h.us1.tangle.sh", Ports: []int{443}}},
		{"no ports", DenyDoor{Host: "03.h.us1.tangle.sh", CIDRs: address}},
		{"port zero", DenyDoor{Host: "03.h.us1.tangle.sh", CIDRs: address, Ports: []int{0}}},
		{"port past 65535", DenyDoor{Host: "03.h.us1.tangle.sh", CIDRs: address, Ports: []int{65536}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileDenyDoors([]DenyDoor{tc.door})
			require.Error(t, err)
		})
	}
}
