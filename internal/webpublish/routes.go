// Package webpublish manages a reserved set of routes in Traefik's file provider.
package webpublish

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

const prefix = "home-kai-web-"
const routeHeader = "X-Home-Kai-Route"

var (
	label       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	identifier  = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	ErrConflict = errors.New("конфликт маршрутов")
	ErrMissing  = errors.New("публикация не найдена")
)

type Config struct {
	Domain     string            `json:"domain"`
	File       string            `json:"file"`
	Resolver   string            `json:"resolver"`
	EntryPoint string            `json:"entrypoint"`
	Hosts      map[string]string `json:"hosts,omitempty"`
}

type Route struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Target string `json:"target"`
}

func ValidName(name string) bool {
	return name != "list" && name != "remove" && label.MatchString(name)
}

func validDomain(domain string) bool {
	if len(domain) > 253 || !strings.Contains(domain, ".") {
		return false
	}
	for _, part := range strings.Split(domain, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func (c Config) Validate() error {
	if !validDomain(c.Domain) || !identifier.MatchString(c.EntryPoint) || !identifier.MatchString(c.Resolver) || !strings.HasPrefix(c.File, "/") {
		return errors.New("проверь domain, entrypoint, resolver и абсолютный путь file в настройках хаба")
	}
	seen := map[string]bool{}
	for name, host := range c.Hosts {
		if !ValidName(name) || !validDomain(host) || seen[host] || strings.HasSuffix(host, "."+c.Domain) {
			return fmt.Errorf("некорректное или повторное имя в hosts для %q", name)
		}
		seen[host] = true
	}
	return nil
}

func (c Config) route(name, target string) (Route, error) {
	host := c.Hosts[name]
	if host == "" {
		host = name + "." + c.Domain
	}
	addr, err := netip.ParseAddrPort(target)
	if !ValidName(name) || !validDomain(host) || err != nil || !addr.Addr().Is4() || addr.Port() == 0 {
		return Route{}, errors.New("некорректное имя или адрес публикации")
	}
	return Route{Name: name, URL: "https://" + host, Target: target}, nil
}

type entries map[string]map[string]any

func (c Config) blocks(r Route) entries {
	key := prefix + r.Name
	mark := "home-kai-header-" + r.Name
	host := strings.TrimPrefix(r.URL, "https://")
	return entries{
		"routers": {key: map[string]any{
			"rule": "Host(`" + host + "`)", "entryPoints": []any{c.EntryPoint}, "tls": map[string]any{"certResolver": c.Resolver},
			"service": key, "middlewares": []any{mark, key},
		}},
		"middlewares": {
			key:  map[string]any{"compress": map[string]any{}},
			mark: map[string]any{"headers": map[string]any{"customResponseHeaders": map[string]any{routeHeader: r.Name}}},
		},
		"services": {key: map[string]any{"loadBalancer": map[string]any{"servers": []any{map[string]any{"url": "http://" + r.Target}}}}},
	}
}

func section(doc map[string]any, name string) map[string]any {
	http, _ := doc["http"].(map[string]any)
	m, _ := http[name].(map[string]any)
	return m
}

func (c Config) routes(doc map[string]any) ([]Route, error) {
	routes := []Route{}
	for key, raw := range section(doc, "services") {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		name := strings.TrimPrefix(key, prefix)
		service, _ := raw.(map[string]any)
		lb, _ := service["loadBalancer"].(map[string]any)
		servers, _ := lb["servers"].([]any)
		if len(servers) != 1 {
			return nil, fmt.Errorf("%w: %s", ErrConflict, key)
		}
		server, _ := servers[0].(map[string]any)
		url, _ := server["url"].(string)
		r, err := c.route(name, strings.TrimPrefix(url, "http://"))
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrConflict, key)
		}
		for part, items := range c.blocks(r) {
			for k, want := range items {
				if !reflect.DeepEqual(section(doc, part)[k], want) {
					return nil, fmt.Errorf("%w: %s.%s изменён вручную", ErrConflict, part, k)
				}
			}
		}
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Name < routes[j].Name })
	return routes, nil
}

// Only splice managed keys. Re-encoding the shared file changes unrelated
// comments and anchors, and other tools can reformat our keys between calls.
func (c Config) edit(raw []byte, doc map[string]any, r Route, remove bool) ([]byte, error) {
	var tree struct {
		HTTP map[string]yaml.Node `yaml:"http"`
	}
	if yaml.Unmarshal(raw, &tree) != nil {
		return nil, errors.New("не удалось разобрать структуру HTTP Traefik")
	}
	lines := strings.SplitAfter(string(raw), "\n")
	for part, items := range c.blocks(r) {
		existing := section(doc, part)
		group := tree.HTTP[part]
		if existing == nil || group.Kind != yaml.MappingNode || group.Style&yaml.FlowStyle != 0 || len(group.Content) == 0 {
			return nil, fmt.Errorf("ожидался непустой YAML-блок http.%s", part)
		}
		indent := strings.Repeat(" ", group.Content[0].Column-1)
		if remove {
			for i := 0; i < len(group.Content); i += 2 {
				key := group.Content[i]
				if _, owned := items[key.Value]; !owned {
					continue
				}
				start := key.Line - 1
				lines[start] = ""
				for j := start + 1; j < len(lines) && strings.HasPrefix(lines[j], indent+" "); j++ {
					lines[j] = ""
				}
				delete(existing, key.Value)
			}
			continue
		}
		for k, v := range items {
			if _, found := existing[k]; found {
				return nil, fmt.Errorf("%w: %s.%s", ErrConflict, part, k)
			}
			existing[k] = v
		}
		b, err := yaml.Marshal(items)
		if err != nil {
			return nil, err
		}
		block := indent + strings.ReplaceAll(strings.TrimSuffix(string(b), "\n"), "\n", "\n"+indent) + "\n"
		pos := group.Content[0].Line - 1
		lines[pos] = block + lines[pos]
	}
	next := []byte(strings.Join(lines, ""))
	var check map[string]any
	if yaml.Unmarshal(next, &check) != nil || !reflect.DeepEqual(check, doc) {
		return nil, errors.New("проверка изменений Traefik не прошла")
	}
	return next, nil
}
