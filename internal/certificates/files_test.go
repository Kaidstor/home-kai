package certificates

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeyPersistenceAndPermissions(t *testing.T) {
	name := filepath.Join(t.TempDir(), "key.pem")
	first, err := LoadKey(name)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadKey(name)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(second) {
		t.Fatal("key changed after reload")
	}
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key permissions: %v", info.Mode())
	}
	if err := os.WriteFile(name, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(name); err == nil {
		t.Fatal("corrupt key silently replaced")
	}
}

func TestRenewalWindow(t *testing.T) {
	now := time.Now()
	for _, days := range []int{6, 90} {
		cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)}
		if RenewalDue(cert, now) {
			t.Fatalf("new %d-day cert due", days)
		}
		if !RenewalDue(cert, cert.NotAfter.Add(-time.Hour)) {
			t.Fatalf("expiring %d-day cert not due", days)
		}
	}
}
