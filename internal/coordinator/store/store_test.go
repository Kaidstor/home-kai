package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestEnrollTokenLifecycle(t *testing.T) {
	s := openTest(t)
	now := time.Now()
	if err := s.CreateEnrollToken("hash1", "srv", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	hint, err := s.ConsumeEnrollToken("hash1", now)
	if err != nil || hint != "srv" {
		t.Fatalf("consume: hint=%q err=%v", hint, err)
	}
	// Second consume must fail: one-time token.
	if _, err := s.ConsumeEnrollToken("hash1", now); err != ErrNotFound {
		t.Fatalf("reuse must fail, got %v", err)
	}
	// Expired token must fail.
	_ = s.CreateEnrollToken("hash2", "", now.Add(-time.Minute))
	if _, err := s.ConsumeEnrollToken("hash2", now); err != ErrNotFound {
		t.Fatalf("expired must fail, got %v", err)
	}
	// Unknown token must fail.
	if _, err := s.ConsumeEnrollToken("nope", now); err != ErrNotFound {
		t.Fatalf("unknown must fail, got %v", err)
	}
}

func TestNodeCRUDAndVersion(t *testing.T) {
	s := openTest(t)
	v0, err := s.NetmapVersion()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	n := Node{ID: "n_1", Name: "srv", Role: "node", WGPubKey: "PK", OverlayIP: "100.87.0.2",
		AuthSecretHash: "AH", CreatedAt: now, LastSeen: now}
	if err := s.CreateNode(n); err != nil {
		t.Fatal(err)
	}
	got, err := s.NodeByAuthHash("AH")
	if err != nil || got.ID != "n_1" {
		t.Fatalf("by auth hash: %+v err=%v", got, err)
	}
	v1, err := s.BumpNetmapVersion()
	if err != nil || v1 != v0+1 {
		t.Fatalf("bump: %d -> %d err=%v", v0, v1, err)
	}
	ips, err := s.AllocatedIPs()
	if err != nil || !ips["100.87.0.2"] {
		t.Fatalf("allocated ips: %v err=%v", ips, err)
	}
	if err := s.DeleteNode("n_1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNode("n_1"); err != ErrNotFound {
		t.Fatalf("double delete must be ErrNotFound, got %v", err)
	}
}

func TestReplaceEndpointsBatchFreshness(t *testing.T) {
	s := openTest(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, n := range []Node{
		{ID: "n_1", Name: "hub", Role: "hub", WGPubKey: "PK1", OverlayIP: "100.87.0.1", AuthSecretHash: "AH1", CreatedAt: t0, LastSeen: t0},
		{ID: "n_2", Name: "spoke", Role: "node", WGPubKey: "PK2", OverlayIP: "100.87.0.2", AuthSecretHash: "AH2", CreatedAt: t0, LastSeen: t0},
	} {
		if err := s.CreateNode(n); err != nil {
			t.Fatal(err)
		}
	}

	const freshness = 15 * time.Minute
	batch := []EndpointUpdate{
		{NodeID: "n_1", Kind: "local", Addrs: []string{"192.168.1.1:51820"}},
		{NodeID: "n_2", Kind: "observed", Addrs: []string{"198.51.100.2:51820"}},
	}

	// Initial insert marks changed=true.
	changed, refreshed, err := s.ReplaceEndpointsBatch(batch, t0, freshness)
	if err != nil || !changed || refreshed {
		t.Fatalf("initial insert: changed=%v refreshed=%v err=%v", changed, refreshed, err)
	}

	// Within freshness/3 (4m < 5m): write is skipped, updated_at stays t0.
	tSkip := t0.Add(4 * time.Minute)
	changed, refreshed, err = s.ReplaceEndpointsBatch(batch, tSkip, freshness)
	if err != nil || changed || refreshed {
		t.Fatalf("within freshness/3: changed=%v refreshed=%v err=%v", changed, refreshed, err)
	}
	eps, err := s.EndpointsByNode()
	if err != nil {
		t.Fatal(err)
	}
	if !eps["n_2"][0].UpdatedAt.Equal(t0) {
		t.Fatalf("expected skipped write (updated_at=%v), got %v", t0, eps["n_2"][0].UpdatedAt)
	}

	// Between freshness/3 and freshness (6m): updated_at refreshed, changed=false, refreshed=true.
	tRefresh := t0.Add(6 * time.Minute)
	changed, refreshed, err = s.ReplaceEndpointsBatch(batch, tRefresh, freshness)
	if err != nil || changed || !refreshed {
		t.Fatalf("refresh window: changed=%v refreshed=%v err=%v", changed, refreshed, err)
	}
	eps, err = s.EndpointsByNode()
	if err != nil {
		t.Fatal(err)
	}
	if !eps["n_2"][0].UpdatedAt.Equal(tRefresh) {
		t.Fatalf("expected refreshed updated_at=%v, got %v", tRefresh, eps["n_2"][0].UpdatedAt)
	}

	// Past freshness (>=15m since tRefresh) with the exact same address string:
	// must refresh updated_at AND return changed=true so netmaps re-publish it.
	tExpired := tRefresh.Add(freshness)
	changed, refreshed, err = s.ReplaceEndpointsBatch(batch, tExpired, freshness)
	if err != nil || !changed || !refreshed {
		t.Fatalf("reappearance after expiry: changed=%v refreshed=%v err=%v", changed, refreshed, err)
	}
	eps, err = s.EndpointsByNode()
	if err != nil {
		t.Fatal(err)
	}
	if !eps["n_2"][0].UpdatedAt.Equal(tExpired) {
		t.Fatalf("expected reappeared updated_at=%v, got %v", tExpired, eps["n_2"][0].UpdatedAt)
	}
}

func TestApplyLockSigsAtomicRollback(t *testing.T) {
	s := openTest(t)
	now := time.Now().UTC()
	for _, n := range []Node{
		{ID: "n_1", Name: "hub", Role: "hub", WGPubKey: "PK1", OverlayIP: "100.87.0.1", AuthSecretHash: "AH1", CreatedAt: now, LastSeen: now},
		{ID: "n_2", Name: "spoke", Role: "node", WGPubKey: "PK2", OverlayIP: "100.87.0.2", AuthSecretHash: "AH2", CreatedAt: now, LastSeen: now},
	} {
		if err := s.CreateNode(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateStaticPeer(StaticPeer{
		ID: "sp_1", Name: "phone", WGPubKey: "PK3", WGPrivKey: "PRIV3", OverlayIP: "100.87.0.3", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.SetMeta("lock_pubkey", "LOCK_PUB_1"); err != nil {
		t.Fatal(err)
	}

	// Rotate n_2's key after the signature batch was built: whole batch must roll back.
	if err := s.SetNodeKey("n_2", "PK2_ROTATED"); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.ApplyLockSigs([]LockSigUpdate{
		{Kind: "node", ID: "n_1", WGPubKey: "PK1", OverlayIP: "100.87.0.1", Sig: "sig1"},
		{Kind: "static", ID: "sp_1", WGPubKey: "PK3", OverlayIP: "100.87.0.3", Sig: "sig3"},
		{Kind: "node", ID: "n_2", WGPubKey: "PK2", OverlayIP: "100.87.0.2", Sig: "sig2"},
	}, "lock_pubkey", "LOCK_PUB_1", "lock_active")
	if !errors.Is(err, ErrLockBindingChanged) {
		t.Fatalf("expected ErrLockBindingChanged on key mismatch, got %v", err)
	}
	if n1, _ := s.NodeByID("n_1"); n1.LockSig != "" {
		t.Fatalf("n_1 signature leaked after rollback: %q", n1.LockSig)
	}
	if sp1, _ := s.StaticPeerByID("sp_1"); sp1.LockSig != "" {
		t.Fatalf("sp_1 signature leaked after rollback: %q", sp1.LockSig)
	}
	if active, _ := s.GetMeta("lock_active"); active != "" {
		t.Fatalf("lock_active set despite rollback: %q", active)
	}

	// Mismatched overlay_ip on static peer also rolls back earlier node updates.
	_, _, err = s.ApplyLockSigs([]LockSigUpdate{
		{Kind: "node", ID: "n_1", WGPubKey: "PK1", OverlayIP: "100.87.0.1", Sig: "sig1"},
		{Kind: "node", ID: "n_2", WGPubKey: "PK2_ROTATED", OverlayIP: "100.87.0.2", Sig: "sig2"},
		{Kind: "static", ID: "sp_1", WGPubKey: "PK3", OverlayIP: "100.87.0.99", Sig: "sig3"},
	}, "lock_pubkey", "LOCK_PUB_1", "lock_active")
	if !errors.Is(err, ErrLockBindingChanged) {
		t.Fatalf("expected ErrLockBindingChanged on IP mismatch, got %v", err)
	}
	if n1, _ := s.NodeByID("n_1"); n1.LockSig != "" {
		t.Fatalf("n_1 signature leaked after IP mismatch rollback: %q", n1.LockSig)
	}

	// Changed or removed lock_pubkey must abort before writing any sigs or activating lock.
	validSigs := []LockSigUpdate{
		{Kind: "node", ID: "n_1", WGPubKey: "PK1", OverlayIP: "100.87.0.1", Sig: "sig1"},
		{Kind: "node", ID: "n_2", WGPubKey: "PK2_ROTATED", OverlayIP: "100.87.0.2", Sig: "sig2"},
		{Kind: "static", ID: "sp_1", WGPubKey: "PK3", OverlayIP: "100.87.0.3", Sig: "sig3"},
	}
	if err := s.SetMeta("lock_pubkey", "LOCK_PUB_2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ApplyLockSigs(validSigs, "lock_pubkey", "LOCK_PUB_1", "lock_active"); !errors.Is(err, ErrLockBindingChanged) {
		t.Fatalf("expected ErrLockBindingChanged on lock_pubkey rotation, got %v", err)
	}
	if err := s.DeleteMeta("lock_pubkey"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ApplyLockSigs(validSigs, "lock_pubkey", "LOCK_PUB_1", "lock_active"); !errors.Is(err, ErrLockBindingChanged) {
		t.Fatalf("expected ErrLockBindingChanged when lock disabled, got %v", err)
	}
	if n1, _ := s.NodeByID("n_1"); n1.LockSig != "" {
		t.Fatalf("n_1 signature persisted despite lock_pubkey mismatch: %q", n1.LockSig)
	}
	if active, _ := s.GetMeta("lock_active"); active != "" {
		t.Fatalf("lock_active set despite lock_pubkey mismatch: %q", active)
	}

	// Matching lock_pubkey and bindings commit atomically and activate the lock.
	if err := s.SetMeta("lock_pubkey", "LOCK_PUB_1"); err != nil {
		t.Fatal(err)
	}
	pending, activated, err := s.ApplyLockSigs(validSigs, "lock_pubkey", "LOCK_PUB_1", "lock_active")
	if err != nil || pending != 0 || !activated {
		t.Fatalf("apply all: pending=%d activated=%v err=%v", pending, activated, err)
	}
	if active, _ := s.GetMeta("lock_active"); active != "1" {
		t.Fatalf("lock_active = %q, want 1", active)
	}
}
