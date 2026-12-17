package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// DenyDoor re-admits addresses that upstream_deny_cidrs refuses, for one exact
// host name and only on the listed ports. A proxy on its host's network stack
// denies the host's own addresses so its sandbox cannot dial the host's raw
// ports; a door still lets it reach the host's public name on 443, and only
// there.
type DenyDoor struct {
	Host  string   `yaml:"host" json:"host"`
	CIDRs []string `yaml:"cidrs" json:"cidrs"`
	Ports []int    `yaml:"ports" json:"ports"`
}

// DenyDoorRule is a validated DenyDoor.
type DenyDoorRule struct {
	Host     string
	Prefixes []netip.Prefix
	Ports    []uint16
}

var doorHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// NormalizeDoorHost is the form a door's host and a request's host are
// compared in: lower case, without a trailing dot.
func NormalizeDoorHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// CompileDenyDoors validates doors. Each names one exact DNS name (no
// wildcard, port or address literal), single addresses (/32 or /128, never an
// IPv4-mapped form) and ports 1-65535; a door with no address or port opens
// nothing and is refused as a mistake.
func CompileDenyDoors(doors []DenyDoor) ([]DenyDoorRule, error) {
	rules := make([]DenyDoorRule, 0, len(doors))
	for i, door := range doors {
		host := NormalizeDoorHost(door.Host)
		if !doorHostPattern.MatchString(host) {
			return nil, fmt.Errorf("door %d: host %q must be one exact DNS name", i, door.Host)
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return nil, fmt.Errorf("door %d: host %q is an address, not a name", i, door.Host)
		}
		if len(door.CIDRs) == 0 || len(door.Ports) == 0 {
			return nil, fmt.Errorf("door %d (%s): needs at least one address and one port", i, host)
		}
		rule := DenyDoorRule{Host: host}
		for _, raw := range door.CIDRs {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil || prefix.Addr().Is4In6() || prefix.Bits() != prefix.Addr().BitLen() {
				return nil, fmt.Errorf("door %d (%s): %q must be one address as /32 or /128", i, host, raw)
			}
			rule.Prefixes = append(rule.Prefixes, prefix)
		}
		for _, port := range door.Ports {
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("door %d (%s): port %d is out of range", i, host, port)
			}
			rule.Ports = append(rule.Ports, uint16(port))
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// parseDenyDoorsEnv reads IRON_PROXY_UPSTREAM_DENY_DOORS: a JSON array of
// doors, unknown fields refused.
func parseDenyDoorsEnv(raw string) ([]DenyDoor, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var doors []DenyDoor
	if err := dec.Decode(&doors); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after the door list")
	}
	if _, err := CompileDenyDoors(doors); err != nil {
		return nil, err
	}
	return doors, nil
}
