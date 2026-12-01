// SPDX-License-Identifier: AGPL-3.0-or-later
package acl

import (
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const localDomainsFile = "extra-domains.txt"

type domainEndpoint struct {
	host string
	port uint16
}

// LocalDomains contains the operator's opt-in grants for domain requests.
// Its zero value grants nothing; it never adds to the server's IP ACL.
type LocalDomains struct {
	entries   map[domainEndpoint]struct{}
	campusWeb bool
}

// LoadLocalDomains reads the optional file from the local state directory.
func LoadLocalDomains(home string) (LocalDomains, error) {
	data, err := os.ReadFile(filepath.Join(home, localDomainsFile))
	if errors.Is(err, os.ErrNotExist) {
		return LocalDomains{}, nil
	}
	if err != nil {
		return LocalDomains{}, err
	}
	return parseLocalDomains(string(data))
}

func parseLocalDomains(text string) (LocalDomains, error) {
	var local LocalDomains
	n := 0
	for raw := range strings.Lines(strings.TrimPrefix(text, "\ufeff")) {
		n++
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "campus-web" {
			local.campusWeb = true
			continue
		}
		host, rawPort, hasPort := strings.Cut(line, ":")
		name, ok := CanonicalDomain(host)
		port, err := strconv.ParseUint(rawPort, 10, 16)
		if !hasPort || !ok || !strings.HasSuffix(name, ".xmu.edu.cn") || err != nil || port == 0 {
			return LocalDomains{}, fmt.Errorf("%s line %d: expected campus-web or an exact XMU hostname and TCP port (hostname:port)", localDomainsFile, n)
		}
		if local.entries == nil {
			local.entries = make(map[domainEndpoint]struct{})
		}
		local.entries[domainEndpoint{name, uint16(port)}] = struct{}{}
	}
	return local, nil
}

// CampusWeb reports whether the operator enabled campus-domain TCP 80/443.
func (d LocalDomains) CampusWeb() bool { return d.campusWeb }

// AllowsTCP reports whether the local policy grants the canonical hostname and port.
func (d LocalDomains) AllowsTCP(host string, port uint16) bool {
	if d.campusWeb && (port == 80 || port == 443) && (host == "xmu.edu.cn" || strings.HasSuffix(host, ".xmu.edu.cn")) {
		return true
	}
	_, ok := d.entries[domainEndpoint{host, port}]
	return ok
}

func (d LocalDomains) Entries() iter.Seq[Entry] {
	return func(yield func(Entry) bool) {
		for e := range d.entries {
			if !yield(Entry{Domain: e.host, Port: e.port}) {
				break
			}
		}
	}
}
