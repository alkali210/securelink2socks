package acl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalDomainFileFailsClosed(t *testing.T) {
	home := t.TempDir()
	for _, bad := range []string{
		"*.xmu.edu.cn:443", "192.0.2.1:443", "https://example.xmu.edu.cn:443", "outside.invalid:443",
		"xmu.edu.cn.outside.invalid:443", "example.xmu.edu.cn:0", "example.xmu.edu.cn:65536", "example.xmu.edu.cn",
		"campus-web", "*.outside.invalid", "*.department.xmu.edu.cn", "**.xmu.edu.cn",
	} {
		t.Run(bad, func(t *testing.T) {
			path := filepath.Join(home, localDomainsFile)
			if err := os.WriteFile(path, []byte("example.xmu.edu.cn:443\n"+bad+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			local, err := LoadLocalDomains(home)
			if err == nil || !strings.Contains(err.Error(), "line 2") || local.AllowsTCP("example.xmu.edu.cn", 443) {
				t.Fatalf("invalid file was not rejected entirely: error=%v", err)
			}
		})
	}
}

func TestLocalDomainFileAcceptsWindowsText(t *testing.T) {
	local, err := parseLocalDomains("\ufeff# local grants\r\n\r\nExAmPlE.XMU.EDU.CN.:443\r\nexample.xmu.edu.cn:8443\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if !local.AllowsTCP("example.xmu.edu.cn", 443) || !local.AllowsTCP("example.xmu.edu.cn", 8443) || local.AllowsTCP("example.xmu.edu.cn", 80) {
		t.Fatal("file did not grant exactly the configured ports")
	}
}

func TestLocalDomainFileDefaultsToCampusSubdomainWeb(t *testing.T) {
	home := filepath.Join(t.TempDir(), "state")
	local, err := LoadLocalDomains(home)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, localDomainsFile)
	if got, err := os.ReadFile(path); err != nil || string(got) != "*.xmu.edu.cn\n" {
		t.Fatalf("default file = %q, error=%v", got, err)
	}
	for _, tc := range []struct {
		host string
		port uint16
		want bool
	}{
		{"xmu.edu.cn", 80, false},
		{"unlisted.department.xmu.edu.cn", 80, true},
		{"unlisted.department.xmu.edu.cn", 443, true},
		{"unlisted.department.xmu.edu.cn", 8443, false},
		{"unlisted.department.xmu.edu.cn", 0, false},
		{"xmu.edu.cn.example.invalid", 443, false},
		{"notxmu.edu.cn", 443, false},
		{"192.0.2.10", 443, false},
	} {
		if got := local.AllowsTCP(tc.host, tc.port); got != tc.want {
			t.Errorf("%s:%d allowed=%v, want %v", tc.host, tc.port, got, tc.want)
		}
	}
}

func TestLocalDomainFileCanDisableCampusWildcard(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, localDomainsFile)
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"\ufeff# local grants\r\n*.XMU.EDU.CN.\r\n", true},
		{"# disabled\n", false},
		{"", false},
	} {
		if err := os.WriteFile(path, []byte(tc.text), 0600); err != nil {
			t.Fatal(err)
		}
		local, err := LoadLocalDomains(home)
		if err != nil {
			t.Fatal(err)
		}
		if got := local.AllowsTCP("department.xmu.edu.cn", 443); got != tc.want {
			t.Fatalf("policy from %q: allowed=%v, want %v", tc.text, got, tc.want)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != tc.text {
			t.Fatalf("existing file changed: got %q, want %q, error=%v", got, tc.text, err)
		}
	}
}
