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
const campusSuffix = ".xmu.edu.cn"
const campusWildcard = "*" + campusSuffix
const defaultLocalDomains = campusWildcard + "\n"

type domainEndpoint struct {
	host string
	port uint16
}

// LocalDomains contains the local grants for domain requests.
// Its zero value grants nothing; it never adds to the server's IP ACL.
type LocalDomains struct {
	entries map[domainEndpoint]struct{}
}

// LoadLocalDomains reads the state directory file, initializing it with the
// campus web wildcard if it doesn't exist. An existing file is never overwritten.
func LoadLocalDomains(home string) (LocalDomains, error) {
	path := filepath.Join(home, localDomainsFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(home, 0700); err != nil {
			return LocalDomains{}, err
		}
		f, createErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr == nil {
			_, writeErr := f.WriteString(defaultLocalDomains)
			if err := errors.Join(writeErr, f.Close()); err != nil {
				return LocalDomains{}, err
			}
			return parseLocalDomains(defaultLocalDomains)
		}
		if !errors.Is(createErr, os.ErrExist) {
			return LocalDomains{}, createErr
		}
		data, err = os.ReadFile(path)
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
		if strings.EqualFold(strings.TrimSuffix(line, "."), campusWildcard) {
			local.add(campusWildcard, 80)
			local.add(campusWildcard, 443)
			continue
		}
		host, rawPort, hasPort := strings.Cut(line, ":")
		name, ok := CanonicalDomain(host)
		port, err := strconv.ParseUint(rawPort, 10, 16)
		if !hasPort || !ok || !strings.HasSuffix(name, campusSuffix) || err != nil || port == 0 {
			return LocalDomains{}, fmt.Errorf("%s line %d: expected %s or an exact XMU hostname and TCP port (hostname:port)", localDomainsFile, n, campusWildcard)
		}
		local.add(name, uint16(port))
	}
	return local, nil
}

func (d *LocalDomains) add(host string, port uint16) {
	if d.entries == nil {
		d.entries = make(map[domainEndpoint]struct{})
	}
	d.entries[domainEndpoint{host, port}] = struct{}{}
}

// AllowsTCP reports whether the local policy grants the canonical hostname and port.
func (d LocalDomains) AllowsTCP(host string, port uint16) bool {
	if _, ok := d.entries[domainEndpoint{host, port}]; ok {
		return true
	}
	if !strings.HasSuffix(host, campusSuffix) {
		return false
	}
	_, ok := d.entries[domainEndpoint{campusWildcard, port}]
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
