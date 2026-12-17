package webpublish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
)

var ErrUnavailable = errors.New("сервис недоступен")

type Request struct {
	Action string `json:"action"`
	Name   string `json:"name,omitempty"`
	Target string `json:"target,omitempty"`
}

type Result struct {
	Routes  []Route `json:"routes"`
	Changed bool    `json:"changed"`
}

func (c Config) Apply(ctx context.Context, req Request) (Result, error) {
	return c.apply(ctx, req, probeBackend, waitRoute)
}

func (c Config) apply(ctx context.Context, req Request, check func(context.Context, Route) error, wait func(context.Context, Route, bool) error) (Result, error) {
	var result Result
	if err := c.Validate(); err != nil {
		return result, err
	}
	mode, lock := os.O_RDWR, syscall.LOCK_EX
	if req.Action == "list" {
		mode, lock = os.O_RDONLY, syscall.LOCK_SH
	}
	f, err := os.OpenFile(c.File, mode, 0)
	if err != nil {
		return result, err
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), lock); err != nil {
		return result, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return result, err
	}
	var doc map[string]any
	if yaml.Unmarshal(raw, &doc) != nil || section(doc, "routers") == nil || section(doc, "services") == nil {
		return result, errors.New("не удалось прочитать конфигурацию HTTP Traefik")
	}
	routes, err := c.routes(doc)
	if err != nil {
		return result, err
	}
	if req.Action == "list" {
		return Result{Routes: routes}, nil
	}
	remove := req.Action == "remove"
	if (!remove && req.Action != "create") || !ValidName(req.Name) {
		return result, errors.New("неверная операция или имя публикации")
	}
	var route Route
	for _, item := range routes {
		if item.Name == req.Name {
			route = item
			break
		}
	}
	if remove {
		if route.Name == "" {
			return result, fmt.Errorf("%w: %s", ErrMissing, req.Name)
		}
	} else {
		want, err := c.route(req.Name, req.Target)
		if err != nil {
			return result, err
		}
		if route.Name != "" {
			if route != want {
				return result, fmt.Errorf("%w: %s уже указывает на %s", ErrConflict, route.URL, route.Target)
			}
			return Result{Routes: []Route{route}}, wait(ctx, route, false)
		}
		route = want
		host := strings.TrimPrefix(route.URL, "https://")
		hostRule := regexp.MustCompile("(?i)[`\"]" + regexp.QuoteMeta(host) + "[`\"]")
		for _, v := range section(doc, "routers") {
			router, _ := v.(map[string]any)
			rule, _ := router["rule"].(string)
			if hostRule.MatchString(rule) {
				return result, fmt.Errorf("%w: адрес %s уже используется", ErrConflict, host)
			}
		}
		if err := check(ctx, route); err != nil {
			return result, err
		}
	}
	next, err := c.edit(raw, doc, route, remove)
	if err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if err = replace(f, raw, next); err != nil {
		return result, err
	}
	if err = wait(ctx, route, remove); err != nil {
		if remove {
			return result, fmt.Errorf("правило удалено, закрытие %s не подтверждено: %w", route.URL, err)
		}
		if rollback := replace(f, next, raw); rollback != nil {
			return result, fmt.Errorf("%w, откат не выполнен (%v), проверь home-kai publish list", err, rollback)
		}
		return result, fmt.Errorf("новый маршрут отменён: %w", err)
	}
	return Result{Routes: []Route{route}, Changed: true}, nil
}

// A Docker single-file bind mount keeps the old inode after rename.
func replace(f *os.File, before, after []byte) error {
	fd, err := f.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat(f.Name())
	if err != nil || !os.SameFile(fd, current) {
		return fmt.Errorf("%w: файл заменён другим процессом", ErrConflict)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		return err
	}
	if !bytes.Equal(data, before) {
		return fmt.Errorf("%w: файл менялся параллельно", ErrConflict)
	}
	write := func(content []byte) error {
		// The watcher can read the file between WriteAt and Truncate.
		padded := content
		if int64(len(content)) < fd.Size() {
			padded = append(bytes.Clone(content), bytes.Repeat([]byte{' '}, int(fd.Size())-len(content))...)
		}
		if _, err := f.WriteAt(padded, 0); err != nil {
			return err
		}
		if err := f.Truncate(int64(len(content))); err != nil {
			return err
		}
		return f.Sync()
	}
	if err = write(after); err != nil {
		return errors.Join(err, write(before))
	}
	return nil
}

func head(ctx context.Context, address, host string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, address, nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	client := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err == nil {
		res.Body.Close()
	}
	return res, err
}

func probeBackend(ctx context.Context, r Route) error {
	res, err := head(ctx, "http://"+r.Target, strings.TrimPrefix(r.URL, "https://"))
	if err != nil {
		return fmt.Errorf("%w: с хаба нет HTTP-ответа от %s (%v), проверь привязку к адресу home-kai", ErrUnavailable, r.Target, err)
	}
	if res.StatusCode >= 500 {
		return fmt.Errorf("%w: %s вернул %s", ErrUnavailable, r.Target, res.Status)
	}
	return nil
}

func waitRoute(ctx context.Context, r Route, remove bool) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	var detail string
	for {
		res, err := head(ctx, r.URL, strings.TrimPrefix(r.URL, "https://"))
		if err == nil {
			active := res.Header.Get(routeHeader) == r.Name
			if (remove && !active && res.StatusCode == http.StatusNotFound) || (!remove && active && res.StatusCode < 500) {
				return nil
			}
			detail = res.Status
		} else {
			detail = err.Error()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: HTTPS %s (%s)", ErrUnavailable, r.URL, detail)
		case <-time.After(750 * time.Millisecond):
		}
	}
}
