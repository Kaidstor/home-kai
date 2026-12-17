package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/exit"
	"github.com/kaidstor/home-kai/internal/output"
	"github.com/kaidstor/home-kai/internal/webpublish"
)

func cmdPublish(ctx context.Context, p *output.Printer, args []string) int {
	const synopsis = "publish <имя> --port <порт> | publish list | publish remove <имя>"
	command := "publish"
	req := webpublish.Request{Action: "create"}
	if len(args) > 0 && (args[0] == "list" || args[0] == "remove") {
		req.Action = args[0]
		command += " " + args[0]
		args = args[1:]
	}
	fs := newFlagSet(command)
	var portArg string
	if req.Action == "create" {
		fs.StringVar(&portArg, "port", "", "")
	}
	count := 1
	if req.Action == "list" {
		count = 0
	}
	pos, code, ok := parse(p, command, synopsis, fs, args, count)
	if !ok {
		return code
	}
	if count == 1 {
		req.Name = pos[0]
		if !webpublish.ValidName(req.Name) {
			return p.Fail(command, exit.Tool, "usage", "укажи одно DNS-имя до 63 символов из a–z, 0–9 и внутренних дефисов, кроме list и remove")
		}
	}
	if req.Action == "create" {
		port, err := strconv.ParseUint(portArg, 10, 16)
		if err != nil || port == 0 {
			return p.Fail(command, exit.Tool, "usage", "нужен --port от 1 до 65535")
		}
		st, err := localStatus(ctx)
		if err != nil {
			return fail(p, command, err)
		}
		ip, err := netip.ParseAddr(st.OverlayIP)
		if err != nil || !ip.Is4() || st.Role != api.RoleNode {
			return p.Fail(command, exit.Tool, "config", "нужен подключённый узел home-kai с адресом IPv4")
		}
		req.Target = netip.AddrPortFrom(ip, uint16(port)).String()
	}
	host, err := publishSSH()
	if err != nil {
		return p.Fail(command, exit.Tool, "config", "%v", err)
	}
	return publishOverSSH(ctx, p, command, host, req)
}

func publishOverSSH(ctx context.Context, p *output.Printer, command, host string, req webpublish.Request) int {
	data, _ := json.Marshal(req)
	// Only the fixed command crosses the remote shell. User input travels over stdin.
	ssh := exec.CommandContext(ctx, "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "--", host, "home-kai publish-hub --json")
	ssh.Stdin = bytes.NewReader(data)
	raw, err := ssh.Output()
	if ctx.Err() != nil {
		return fail(p, command, ctx.Err())
	}
	var result webpublish.Result
	envelope := output.Envelope{Data: &result}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Command != "publish-hub" || envelope.V != output.SchemaVersion {
		if err != nil {
			return p.Fail(command, exit.Tool, "network", "нет ответа от %s (%v), проверь SSH и версию home-kai на хабе. Состояние маршрутов покажет home-kai publish list", host, err)
		}
		return p.Fail(command, exit.Tool, "config", "обнови home-kai на хабе %s", host)
	}
	if envelope.Error != nil {
		return p.Fail(command, envelope.Exit, envelope.Error.Kind, "%s", envelope.Error.Message)
	}
	if err != nil || envelope.Exit != exit.OK || result.Routes == nil || (req.Action != "list" && len(result.Routes) != 1) {
		return p.Fail(command, exit.Tool, "network", "неполный ответ хаба, сверь home-kai publish list")
	}
	return p.Result(command, exit.OK, result, func(w io.Writer) {
		if req.Action == "list" {
			if len(result.Routes) == 0 {
				fmt.Fprintln(w, "Публичных сервисов нет.")
				return
			}
			tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ИМЯ\tАДРЕС\tСЕРВИС")
			for _, r := range result.Routes {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Name, r.URL, r.Target)
			}
			tw.Flush()
			return
		}
		r := result.Routes[0]
		if req.Action == "remove" {
			fmt.Fprintf(w, "Публичный адрес %s закрыт.\n", r.URL)
			return
		}
		if !result.Changed {
			fmt.Fprint(w, "Уже опубликовано · ")
		}
		fmt.Fprintf(w, "%s → %s\n", r.URL, r.Target)
	})
}

func publishSSH() (string, error) {
	var cfg struct {
		SSH string `json:"ssh"`
	}
	cfg.SSH = strings.TrimSpace(os.Getenv("KAI_PUBLISH_SSH"))
	if cfg.SSH == "" {
		path := filepath.Join(filepath.Dir(adminConfigPath()), "publish.json")
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &cfg) != nil {
			return "", fmt.Errorf("укажи KAI_PUBLISH_SSH или поле ssh в %s", path)
		}
	}
	if cfg.SSH == "" || strings.HasPrefix(cfg.SSH, "-") || strings.ContainsAny(cfg.SSH, " \t\r\n\x00") {
		return "", errors.New("нужен SSH-адрес или псевдоним хаба")
	}
	return cfg.SSH, nil
}

func servePublish(ctx context.Context, p *output.Printer, input io.Reader) int {
	const cmd = "publish-hub"
	var req webpublish.Request
	if err := json.NewDecoder(io.LimitReader(input, 4096)).Decode(&req); err != nil {
		return p.Fail(cmd, exit.Tool, "usage", "некорректный запрос публикации")
	}
	var cfg webpublish.Config
	raw, err := os.ReadFile("/etc/kai/publish.json")
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		return p.Fail(cmd, exit.Tool, "config", "проверь /etc/kai/publish.json и права чтения на хабе")
	}
	if req.Action == "create" {
		st, err := localStatus(ctx)
		if err != nil {
			return fail(p, cmd, err)
		}
		if !publishPeer(st, req.Target) {
			return p.Fail(cmd, exit.NotFound, "not_found", "адрес %s не принадлежит узлу этого хаба", req.Target)
		}
	}
	result, err := cfg.Apply(ctx, req)
	if err != nil {
		switch {
		case errors.Is(err, webpublish.ErrMissing):
			return p.Fail(cmd, exit.NotFound, "not_found", "%v", err)
		case errors.Is(err, webpublish.ErrConflict):
			return p.Fail(cmd, exit.Tool, "conflict", "%v", err)
		case errors.Is(err, webpublish.ErrUnavailable):
			return p.Fail(cmd, exit.NotApplied, "unreachable", "%v", err)
		default:
			return p.Fail(cmd, exit.Tool, "config", "%v", err)
		}
	}
	return p.Result(cmd, exit.OK, result, nil)
}

func publishPeer(st api.LocalStatus, target string) bool {
	addr, err := netip.ParseAddrPort(target)
	if err != nil || addr.Port() == 0 || st.Role != api.RoleHub {
		return false
	}
	for _, peer := range st.Peers {
		if peer.OverlayIP == addr.Addr().String() && peer.Role == api.RoleNode {
			return true
		}
	}
	return false
}
