package webpublish

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const original = `http:
  routers:
    other:
      rule: Host("existing.example.org") # hand-written
      service: other
  middlewares:
    redirect:
      redirectScheme:
        scheme: https
  services:
    other:
      loadBalancer:
        servers:
        - url: http://192.0.2.5:80
`

func fixture(t *testing.T) Config {
	t.Helper()
	cfg := Config{File: filepath.Join(t.TempDir(), "dynamic.yml"), Domain: "play.example.org", EntryPoint: "websecure", Resolver: "le", Hosts: map[string]string{"old": "original.example.org"}}
	if err := os.WriteFile(cfg.File, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	return cfg
}
func read(t *testing.T, c Config) string {
	t.Helper()
	b, err := os.ReadFile(c.File)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
func available(context.Context, Route) error   { return nil }
func ready(context.Context, Route, bool) error { return nil }
func apply(t *testing.T, c Config, req Request) Result {
	t.Helper()
	res, err := c.apply(t.Context(), req, available, ready)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestLifecycle(t *testing.T) {
	c := fixture(t)
	f, err := os.Stat(c.File)
	if err != nil {
		t.Fatal(err)
	}
	if rows := apply(t, c, Request{Action: "list"}).Routes; rows == nil || len(rows) != 0 {
		t.Fatal(rows)
	}
	add := Request{Action: "create", Name: "game", Target: "100.87.0.2:3477"}
	first := apply(t, c, add)
	if !first.Changed || first.Routes[0].URL != "https://game.play.example.org" {
		t.Fatal(first)
	}
	state := read(t, c)
	for _, s := range []string{"# hand-written", "websecure", "certResolver: le", "http://100.87.0.2:3477", "X-Home-Kai-Route: game"} {
		if !strings.Contains(state, s) {
			t.Fatalf("missing %s: %s", s, state)
		}
	}
	if apply(t, c, add).Changed || read(t, c) != state {
		t.Fatal("not idempotent")
	}
	add.Target = "100.87.0.2:8080"
	if _, err := c.apply(t.Context(), add, available, ready); !errors.Is(err, ErrConflict) || read(t, c) != state {
		t.Fatal(err)
	}
	add.Name = "old"
	old := apply(t, c, add)
	if old.Routes[0].URL != "https://original.example.org" {
		t.Fatal(old)
	}
	if rows := apply(t, c, Request{Action: "list"}).Routes; len(rows) != 2 || rows[0] != first.Routes[0] || rows[1] != old.Routes[0] {
		t.Fatal(rows)
	}
	for _, name := range []string{"game", "old"} {
		if !apply(t, c, Request{Action: "remove", Name: name}).Changed {
			t.Fatal(name)
		}
	}
	g, err := os.Stat(c.File)
	if err != nil || !os.SameFile(f, g) || read(t, c) != original {
		t.Fatal("bind mount or original content changed")
	}
}

func TestInvalidNamesAndForeignRoutes(t *testing.T) {
	c := fixture(t)
	for _, name := range []string{"", "list", "remove", "Game", "g.a", "*.example.org", "a/../b", "-a", "a-", "a b", "a\n", strings.Repeat("x", 64)} {
		if ValidName(name) {
			t.Fatalf("accepted %q", name)
		}
	}
	for _, name := range []string{"x", "123", "x-2", strings.Repeat("a", 63)} {
		if !ValidName(name) {
			t.Fatal(name)
		}
	}
	for _, target := range []string{"localhost:80", "100.87.0.2:0", "100.87.0.2:8080/hello", "100.87.0.2:70000", "100.87.0.2:80\n"} {
		if _, err := c.route("test", target); err == nil {
			t.Fatal(target)
		}
	}
	c.Hosts["old"] = "existing.example.org"
	if _, err := c.apply(t.Context(), Request{Action: "create", Name: "old", Target: "100.87.0.2:80"}, available, ready); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err := c.apply(t.Context(), Request{Action: "remove", Name: "other"}, available, ready); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	if read(t, c) != original {
		t.Fatal("existing route changed")
	}
}

func TestRollbackAndDrift(t *testing.T) {
	c := fixture(t)
	create := Request{Action: "create", Name: "demo", Target: "100.87.0.2:3000"}
	unavailable := func(context.Context, Route, bool) error { return ErrUnavailable }
	if _, err := c.apply(t.Context(), create, func(context.Context, Route) error { return ErrUnavailable }, ready); !errors.Is(err, ErrUnavailable) || read(t, c) != original {
		t.Fatal(err)
	}
	if _, err := c.apply(t.Context(), create, available, unavailable); !errors.Is(err, ErrUnavailable) || read(t, c) != original {
		t.Fatal(err)
	}
	apply(t, c, create)
	saved := read(t, c)
	if _, err := c.apply(t.Context(), create, available, unavailable); !errors.Is(err, ErrUnavailable) || read(t, c) != saved {
		t.Fatal("existing route rolled back", err)
	}
	bad := strings.Replace(saved, "certResolver: le", "certResolver: changed", 1)
	if err := os.WriteFile(c.File, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.apply(t.Context(), Request{Action: "remove", Name: "demo"}, available, ready); !errors.Is(err, ErrConflict) || read(t, c) != bad {
		t.Fatal("manually edited route changed", err)
	}
}

func TestConcurrentPublications(t *testing.T) {
	c := fixture(t)
	var wg sync.WaitGroup
	for _, name := range []string{"one", "two", "three"} {
		wg.Go(func() {
			_, err := c.apply(t.Context(), Request{Action: "create", Name: name, Target: "100.87.0.2:3477"}, available, ready)
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if routes := apply(t, c, Request{Action: "list"}).Routes; len(routes) != 3 {
		t.Fatal(routes)
	}
}

func TestProbeDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "a.example.org" || r.Method != "HEAD" || r.URL.Path != "/" {
			t.Error("unexpected request", r.Host, r.Method, r.URL)
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer srv.Close()
	if err := probeBackend(t.Context(), Route{URL: "https://a.example.org", Target: strings.TrimPrefix(srv.URL, "http://")}); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveAfterReformatAndSimilarNames(t *testing.T) {
	c := fixture(t)
	for _, name := range []string{"my-game", "game"} {
		apply(t, c, Request{Action: "create", Name: name, Target: "100.87.0.2:3477"})
	}
	s := strings.ReplaceAll(read(t, c), "        certResolver: le", "      certResolver: le")
	if err := os.WriteFile(c.File, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
	apply(t, c, Request{Action: "remove", Name: "game"})
	rows := apply(t, c, Request{Action: "list"}).Routes
	if len(rows) != 1 || rows[0].Name != "my-game" {
		t.Fatal(rows)
	}
	apply(t, c, Request{Action: "remove", Name: "my-game"})
	if read(t, c) != original {
		t.Fatal("unrelated config changed")
	}
}
