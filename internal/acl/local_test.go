package acl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalDomainFileFailsClosed(t *testing.T) {
	home := t.TempDir()
	local, err := LoadLocalDomains(home)
	if err != nil || local.AllowsTCP("example.xmu.edu.cn", 443) {
		t.Fatalf("missing file: policy=%v, error=%v", local, err)
	}
	for _, bad := range []string{
		"*.xmu.edu.cn:443", "192.0.2.1:443", "https://example.xmu.edu.cn:443", "outside.invalid:443",
		"xmu.edu.cn.outside.invalid:443", "example.xmu.edu.cn:0", "example.xmu.edu.cn:65536", "example.xmu.edu.cn",
		"campus-web=true", "campus-web:443",
	} {
		t.Run(bad, func(t *testing.T) {
			path := filepath.Join(home, localDomainsFile)
			if err := os.WriteFile(path, []byte("example.xmu.edu.cn:443\n"+bad+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			local, err = LoadLocalDomains(home)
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

func TestCampusWebIsOptInAndPortScoped(t *testing.T) {
	local, err := parseLocalDomains("campus-web\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		port uint16
		want bool
	}{
		{"xmu.edu.cn", 80, true},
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
