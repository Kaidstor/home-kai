package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/exit"
	"github.com/kaidstor/home-kai/internal/output"
	"github.com/kaidstor/home-kai/internal/webpublish"
)

func TestPublishUsage(t *testing.T) {
	for _, args := range [][]string{
		nil, {"name"}, {"remove"}, {"list", "extra"}, {"remove", "name", "--port", "80"},
		{"--port", "3477", "a.b"}, {"hello world", "--port", "3477"}, {"demo", "--port", "0"},
		{"demo", "--port", "65536"}, {"demo", "--port", "0x50"}, {"demo", "--port=-1"},
	} {
		var buf bytes.Buffer
		p := output.New(true)
		p.Out = &buf
		code := cmdPublish(t.Context(), p, args)
		var e output.Envelope
		if code != exit.Tool || json.Unmarshal(buf.Bytes(), &e) != nil || code != e.Exit || e.Error == nil || e.Error.Kind != "usage" {
			t.Errorf("%v: %s", args, buf.String())
		}
	}
}

func TestPublishHubRequiresKnownPeer(t *testing.T) {
	st := api.LocalStatus{Role: api.RoleHub, Peers: []api.LocalPeer{{Role: api.RoleNode, OverlayIP: "100.87.0.2"}}}
	for _, addr := range []string{"127.0.0.1:8080", "100.87.0.2:0", "100.87.0.99:80", "host:80", "100.87.0.2:80/path"} {
		if publishPeer(st, addr) {
			t.Errorf("accepted %q", addr)
		}
	}
	if !publishPeer(st, "100.87.0.2:3477") {
		t.Fatal("known node")
	}
	st.Role = api.RoleNode
	if publishPeer(st, "100.87.0.2:3477") {
		t.Fatal("not a hub")
	}
}

func TestPublishSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME_KAI_CONFIG", filepath.Join(dir, "admin.json"))
	t.Setenv("KAI_PUBLISH_SSH", "")
	if _, err := publishSSH(); err == nil {
		t.Fatal("missing config")
	}
	if err := os.WriteFile(filepath.Join(dir, "publish.json"), []byte(`{"ssh":"work-hub"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if host, err := publishSSH(); err != nil || host != "work-hub" {
		t.Fatal(host, err)
	}
	t.Setenv("KAI_PUBLISH_SSH", "test-hub")
	if host, err := publishSSH(); err != nil || host != "test-hub" {
		t.Fatal(host, err)
	}
	t.Setenv("KAI_PUBLISH_SSH", "-invalid")
	if _, err := publishSSH(); err == nil {
		t.Fatal("accepted SSH option")
	}
}

func TestPublishSSH(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
[ "$8" = 'home-kai publish-hub --json' ] || exit 99
read -r request
case "$request" in
  '{"action":"create","name":"demo","target":"100.87.0.2:80"}')
    echo '{"v":1,"command":"publish-hub","exit":0,"data":{"routes":[{"name":"demo","url":"https://demo.play.example.org","target":"100.87.0.2:80"}],"changed":true}}' ;;
  '{"action":"list"}')
    echo '{"v":1,"command":"publish-hub","exit":0,"data":{"routes":[],"changed":false}}' ;;
  '{"action":"remove","name":"demo"}')
    echo '{"v":1,"command":"publish-hub","exit":3,"error":{"kind":"not_found","message":"нет маршрута"}}'
    exit 3 ;;
  *) exit 99 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("KAI_PUBLISH_SSH", "test-hub")
	var buf bytes.Buffer
	p := output.New(true)
	p.Out = &buf
	if code := cmdPublish(t.Context(), p, []string{"list"}); code != 0 || !strings.Contains(buf.String(), `"routes": []`) {
		t.Fatal(code, buf.String())
	}
	buf.Reset()
	if code := cmdPublish(t.Context(), p, []string{"remove", "demo"}); code != exit.NotFound || !strings.Contains(buf.String(), `"kind": "not_found"`) {
		t.Fatal(code, buf.String())
	}
	buf.Reset()
	p.JSON = false
	p.Err = &buf
	req := webpublish.Request{Action: "create", Name: "demo", Target: "100.87.0.2:80"}
	if code := publishOverSSH(t.Context(), p, "publish", "test-hub", req); code != 0 || !strings.Contains(buf.String(), "https://demo.play.example.org") {
		t.Fatal(code, buf.String())
	}
}
