package coordinator

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
	"github.com/kaidstor/home-kai/internal/text"
	"github.com/kaidstor/home-kai/internal/wgkeys"
)

// Node lifecycle API: enroll, netmap long-poll, status heartbeat, rekey,
// enroll-token issuance and admin node management.

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	if tok == "" {
		writeErr(w, http.StatusUnauthorized, "missing enroll token")
		return
	}
	// The one-time token is consumed last, atomically with the node insert
	// (store.EnrollNode): a malformed request, a role conflict or a failed
	// write must not burn it.
	var req api.EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if req.Role == "" {
		req.Role = api.RoleNode
	}
	if req.Transport == "" && s.gateway != nil && req.Role == api.RoleNode {
		writeErr(w, http.StatusUpgradeRequired, "update kai-agent to enroll with KKTun IP; existing WireGuard registrations remain valid")
		return
	}
	isIP := req.Transport == "kktun"
	if !isIP && (req.KKTunPublicKey != "" || req.Transport != "" && req.Transport != "wireguard") {
		writeErr(w, http.StatusBadRequest, "invalid transport")
		return
	}
	if isIP {
		key, err := base64.StdEncoding.DecodeString(req.KKTunPublicKey)
		if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != req.KKTunPublicKey || req.Role != api.RoleNode || req.WGPublicKey != "" || req.WGListenPort != 0 {
			writeErr(w, 400, "invalid KKTun enrollment")
			return
		}
		if s.gateway == nil || !s.ipModeAllowed() {
			writeErr(w, 503, "KKTun IP unavailable")
			return
		}
		req.WGPublicKey = "kktun:" + req.KKTunPublicKey
	} else if _, err := wgkeys.ParsePublic(req.WGPublicKey); err != nil {
		writeErr(w, http.StatusBadRequest, "bad wg_public_key")
		return
	}
	if req.Role != api.RoleNode && req.Role != api.RoleHub {
		writeErr(w, http.StatusBadRequest, "role must be node or hub")
		return
	}
	if req.WGListenPort < 0 || req.WGListenPort > 65535 {
		writeErr(w, http.StatusBadRequest, "bad wg_listen_port")
		return
	}

	nodeID, err := randomHex(8)
	if err != nil {
		s.errInternal(w, err)
		return
	}
	authSecret, err := randomHex(32)
	if err != nil {
		s.errInternal(w, err)
		return
	}

	// The hub is trusted implicitly (it is the admin's own VPS); only spokes
	// wait for approval, and only when the mode is enabled.
	approved := !s.cfg.RequireApproval || req.Role == api.RoleHub
	var node store.Node
	if ok := func() bool {
		// Hold enrollMu only for hub check, IP allocation and atomic token+node write;
		// external DNS calls must run after the lock is released and the token is verified.
		s.enrollMu.Lock()
		defer s.enrollMu.Unlock()

		nodes, err := s.store.Nodes()
		if err != nil {
			s.errInternal(w, err)
			return false
		}

		var overlayIP netip.Addr
		if req.Role == api.RoleHub {
			for _, n := range nodes {
				if n.Role == string(api.RoleHub) {
					writeErr(w, http.StatusConflict, "a hub is already enrolled")
					return false
				}
			}
			overlayIP = HubIP(s.cfg.OverlayCIDR)
		} else {
			if isIP {
				overlayIP, err = s.allocateKKTunIP()
			} else {
				overlayIP, err = s.allocateIP()
			}
			if err != nil {
				s.errInternal(w, err)
				return false
			}
		}

		now := time.Now()
		enrolled, err := s.store.EnrollNode(sha256hex(tok), now, store.Node{
			ID: "n_" + nodeID, Name: req.Hostname, OS: req.OS, Arch: req.Arch, Role: string(req.Role),
			WGPubKey: req.WGPublicKey, WGListenPort: req.WGListenPort,
			OverlayIP:      overlayIP.String(),
			AuthSecretHash: sha256hex(authSecret), CreatedAt: now, LastSeen: now,
			Approved: approved,
		})
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "invalid, expired or already used enroll token")
			return false
		}
		if err != nil {
			s.errInternal(w, err)
			return false
		}
		node = enrolled
		return true
	}(); !ok {
		return
	}

	dnsName := s.ensureDNS(r.Context(), node.OverlayIP)
	if dnsName != "" {
		err := s.store.SetNodeDNSName(node.ID, dnsName)
		if errors.Is(err, store.ErrNotFound) {
			if delErr := s.dns.DeleteA(r.Context(), dnsName); delErr != nil {
				s.log.Warn("enroll: orphan dns cleanup failed", "id", node.ID, "fqdn", dnsName, "err", delErr)
			}
			cur, getErr := s.store.NodeByID(node.ID)
			if errors.Is(getErr, store.ErrNotFound) {
				writeErr(w, http.StatusConflict, "node was deleted during enrollment")
				return
			}
			if getErr != nil {
				s.errInternal(w, getErr)
				return
			}
			dnsName = cur.DNSName
		} else if err != nil {
			if delErr := s.dns.DeleteA(r.Context(), dnsName); delErr != nil {
				s.log.Warn("enroll: orphan dns cleanup failed", "id", node.ID, "fqdn", dnsName, "err", delErr)
			}
			s.log.Warn("enroll: save dns name failed", "id", node.ID, "fqdn", dnsName, "err", err)
			dnsName = ""
		}
	} else if s.cfg.Domain != "" {
		cur, getErr := s.store.NodeByID(node.ID)
		if errors.Is(getErr, store.ErrNotFound) {
			writeErr(w, http.StatusConflict, "node was deleted during enrollment")
			return
		}
		if getErr == nil && cur.DNSName != "" {
			dnsName = cur.DNSName
		}
	}

	name := node.Name
	version, err := s.bumpNetmap()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	s.log.Info("node enrolled", "id", node.ID, "name", name, "role", node.Role, "ip", node.OverlayIP, "dns", dnsName, "approved", approved)
	if approved {
		s.logEvent(evNodeEnroll, name, fmt.Sprintf("узел %s (%s) подключён с ролью %s", name, node.OverlayIP, node.Role))
	} else {
		s.logEvent(evNodePending, name, fmt.Sprintf("узел %s (%s) ожидает одобрения", name, node.OverlayIP))
	}

	writeJSON(w, http.StatusOK, api.EnrollResponse{
		Transport: node.Transport(), NodeID: node.ID, AuthSecret: authSecret,
		OverlayIP: node.OverlayIP, OverlayCIDR: s.cfg.OverlayCIDR.String(),
		DNSName: dnsName, MTU: s.cfg.MTU, NetmapVersion: version,
	})
}

// endpointFreshness caps how old an endpoint may be to serve as an M3
// candidate: agents refresh local endpoints and the hub refreshes observed
// ones every status interval, so anything older belongs to a gone node.
const endpointFreshness = 15 * time.Minute

func (s *Server) buildNetmapFor(node store.Node, version int64) (api.Netmap, error) {
	allNodes, err := s.store.Nodes()
	if err != nil {
		return api.Netmap{}, err
	}
	// Unapproved nodes are invisible to everyone (and to the netmap builder).
	nodes := make([]store.Node, 0, len(allNodes))
	for _, n := range allNodes {
		if n.Approved {
			nodes = append(nodes, n)
		}
	}
	statics, err := s.store.StaticPeers()
	if err != nil {
		return api.Netmap{}, err
	}
	eps, err := s.store.EndpointsByNode()
	if err != nil {
		return api.Netmap{}, err
	}
	var publishes []store.Publish
	if node.Role == string(api.RoleHub) {
		if publishes, err = s.store.Publishes(); err != nil {
			return api.Netmap{}, err
		}
	}
	lockPub, lockActive, err := s.lockState()
	if err != nil {
		return api.Netmap{}, err
	}
	if !lockActive {
		lockPub = "" // arming phase: nothing distributed until everything is signed
	}
	policies, err := s.store.Policies()
	if err != nil {
		return api.Netmap{}, err
	}
	anyEnabled := false
	for _, p := range policies {
		if p.Enabled {
			anyEnabled = true
			break
		}
	}
	now := time.Now()
	candidates := map[string][]string{}
	for id, list := range eps {
		var local, observed []string
		for _, e := range list {
			if now.Sub(e.UpdatedAt) > endpointFreshness {
				continue
			}
			if e.Kind == "local" {
				local = append(local, e.Addr)
			} else {
				observed = append(observed, e.Addr)
			}
		}
		// LAN candidates first: same-network pairs get the short path and
		// punching a reflexive address is the fallback.
		if all := append(local, observed...); len(all) > 0 {
			candidates[id] = all
		}
	}
	if anyEnabled {
		// Non-Linux agents cannot enforce the filter locally. While the ACL is
		// active they must not carry direct p2p paths that bypass it: withhold
		// their candidates (nobody probes them) and give them none to probe —
		// all their traffic then relays via the hub's forward filter.
		if !filterCapable(node) {
			candidates = nil
		} else {
			for _, n := range nodes {
				if !filterCapable(n) {
					delete(candidates, n.ID)
				}
			}
		}
	}
	nm, err := BuildNetmap(node, nodes, statics, candidates, publishes, lockPub, s.cfg.OverlayCIDR, s.cfg.HubEndpoint, s.cfg.MTU, version)
	if err != nil {
		return api.Netmap{}, err
	}
	// ACL: compile this node's allow-rules. The filter turns on only once at
	// least one *enabled* policy exists — otherwise the network stays open
	// (backward compatible). FilterRules guard the node's own inbound traffic
	// (INPUT); ForwardRules guard what it forwards for others (hub relay,
	// subnet router) so static peers, LAN subnets and non-Linux nodes are
	// covered too.
	if anyEnabled {
		nm.Self.FilterEnabled = true
		nm.FilterRules = computeFilterRules(node, nodes, statics, policies)
		nm.ForwardRules = computeForwardRules(node, nodes, statics, policies)
	}
	return nm, nil
}

// filterCapable reports whether a node's agent can enforce the ACL filter
// locally (iptables — Linux only).
func filterCapable(n store.Node) bool {
	return n.OS == "linux"
}

func (s *Server) handleNetmap(w http.ResponseWriter, r *http.Request, node store.Node) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	deadline := time.After(longPollTimeout)
	for {
		wake := s.wakeChan()
		// An unapproved node sees nothing until the admin lets it in. Approval
		// bumps the netmap, so waiting on the wake channel picks it up at once.
		if !node.Approved {
			select {
			case <-wake:
				if fresh, err := s.store.NodeByID(node.ID); err == nil {
					node = fresh
				}
				continue
			case <-deadline:
				w.WriteHeader(http.StatusNotModified)
				return
			case <-r.Context().Done():
				return
			}
		}
		version, err := s.store.NetmapVersion()
		if err != nil {
			s.errInternal(w, err)
			return
		}
		if version > since {
			nm, err := s.buildNetmapFor(node, version)
			if err != nil {
				s.errInternal(w, err)
				return
			}
			writeJSON(w, http.StatusOK, nm)
			return
		}
		select {
		case <-wake:
		case <-deadline:
			w.WriteHeader(http.StatusNotModified)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// maxReportedEndpoints bounds how many LAN endpoints one node may publish as
// p2p candidates per status report.
const maxReportedEndpoints = 8

// sanitizeEndpoints keeps only literal ip:port addresses other peers could
// sensibly dial. Endpoints come from nodes and are redistributed as dial
// targets to everyone else — a compromised node must not be able to point
// peers at loopback, multicast, link-local or in-overlay addresses, or flood
// the endpoint table. Invalid entries are dropped, not fatal.
func sanitizeEndpoints(addrs []string, overlay netip.Prefix, max int) []string {
	var out []string
	for _, a := range addrs {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || ap.Port() == 0 {
			continue
		}
		ip := ap.Addr().Unmap()
		if ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || overlay.Contains(ip) {
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, ap.Port()).String())
		if len(out) == max {
			break
		}
	}
	return out
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, node store.Node) {
	var rep api.StatusReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if node.IsKKTun() {
		if len(rep.AdvertisedRoutes)+len(rep.EndpointsLocal)+len(rep.PeersObserved) > 0 {
			writeErr(w, 400, "KKTun does not advertise routes or WG endpoints")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	routes, err := normalizeRoutes(rep.AdvertisedRoutes, s.cfg.OverlayCIDR)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	now := time.Now()
	eps := sanitizeEndpoints(rep.EndpointsLocal, s.cfg.OverlayCIDR, maxReportedEndpoints)
	if len(eps) != len(rep.EndpointsLocal) {
		s.log.Warn("status: dropped invalid local endpoints", "node", node.Name,
			"reported", len(rep.EndpointsLocal), "kept", len(eps))
	}

	updates := make([]store.EndpointUpdate, 0, 1+len(rep.PeersObserved))
	updates = append(updates, store.EndpointUpdate{NodeID: node.ID, Kind: "local", Addrs: eps})

	// Observed endpoints come only from the hub (it terminates every tunnel).
	if node.Role == string(api.RoleHub) && len(rep.PeersObserved) > 0 {
		nodes, err := s.store.Nodes()
		if err != nil {
			s.errInternal(w, err)
			return
		}
		byKey := make(map[string]string, len(nodes))
		for _, n := range nodes {
			byKey[n.WGPubKey] = n.ID
		}
		for _, po := range rep.PeersObserved {
			id, ok := byKey[po.WGPublicKey]
			if !ok {
				continue
			}
			obs := sanitizeEndpoints([]string{po.Endpoint}, s.cfg.OverlayCIDR, 1)
			if len(obs) == 0 {
				continue
			}
			updates = append(updates, store.EndpointUpdate{NodeID: id, Kind: "observed", Addrs: obs})
		}
	}

	epChanged, err := s.store.ReplaceEndpointsBatch(updates, now, endpointFreshness)
	if err != nil {
		s.errInternal(w, err)
		return
	}

	// Subnet router announcements. Advertising is remembered as-is; only the
	// admin-enabled subset reaches netmaps, so a change here bumps the netmap
	// only when it retracts a previously enabled route.
	advChanged, enabledChanged, err := s.store.SetAdvertisedRoutes(node.ID, routes)
	if err != nil {
		s.errInternal(w, err)
		return
	}
	if advChanged {
		s.log.Info("advertised routes updated", "node", node.Name, "routes", routes)
	}

	// Endpoint/route changes alter M3 candidates or subnet routing — wake the
	// long-polls. Unchanged heartbeats (the common case) bump nothing.
	if epChanged || enabledChanged {
		if _, err := s.bumpNetmap(); err != nil {
			s.errInternal(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRekey(w http.ResponseWriter, r *http.Request, node store.Node) {
	if node.IsKKTun() {
		writeErr(w, 400, "not a WireGuard node")
		return
	}
	var req api.RekeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if _, err := wgkeys.ParsePublic(req.WGPublicKey); err != nil {
		writeErr(w, http.StatusBadRequest, "bad wg_public_key")
		return
	}
	if req.WGPublicKey == node.WGPubKey {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.store.SetNodeKey(node.ID, req.WGPublicKey); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			writeErr(w, http.StatusConflict, "key already in use")
			return
		}
		s.errInternal(w, err)
		return
	}
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}
	s.log.Info("node key rotated", "node", node.Name)
	s.logEvent(evNodeRekey, node.Name, fmt.Sprintf("узел %s сменил WireGuard-ключ", node.Name))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	var req api.TokenCreateRequest
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	// Clamp: an enroll token is a bearer credential, "practically eternal"
	// must not be one typo away.
	const maxTokenTTL = 7 * 24 * time.Hour
	ttl := time.Hour
	if req.TTLSec > 0 {
		ttl = min(time.Duration(req.TTLSec)*time.Second, maxTokenTTL)
	}
	token, err := randomHex(24)
	if err != nil {
		s.errInternal(w, err)
		return
	}
	expires := time.Now().Add(ttl)
	if err := s.store.CreateEnrollToken(sha256hex(token), req.NameHint, expires); err != nil {
		s.errInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.TokenCreateResponse{
		Token:       token,
		ExpiresAt:   expires,
		Fingerprint: s.cfg.Fingerprint,
		JoinCommand: fmt.Sprintf("sudo kai-agent up --coordinator %s --token %s --fingerprint %s",
			s.cfg.PublicURL, token, s.cfg.Fingerprint),
	})
}

func (s *Server) handleNodeList(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.Nodes()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	now := time.Now()
	out := make([]api.NodeInfo, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, toAPINode(n, now))
	}
	writeJSON(w, http.StatusOK, out)
}

// handleNodeRoutes enables a subset of a node's advertised routes. A route may
// be served by only one node at a time (identical prefixes on two peers would
// silently fight over cryptokey routing).
func (s *Server) handleNodeRoutes(w http.ResponseWriter, r *http.Request) {
	node, ok := s.nodeOr404(w, r)
	if !ok {
		return
	}
	var req api.NodeRoutesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	enabled, err := normalizeRoutes(req.Enabled, s.cfg.OverlayCIDR)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	advertised := map[string]bool{}
	for _, a := range node.RoutesAdvertised {
		advertised[a] = true
	}
	for _, e := range enabled {
		if !advertised[e] {
			writeErr(w, http.StatusConflict, fmt.Sprintf("route %s is not advertised by %s", e, node.Name))
			return
		}
	}
	nodes, err := s.store.Nodes()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	for _, other := range nodes {
		if other.ID == node.ID {
			continue
		}
		for _, oe := range other.RoutesEnabled {
			for _, e := range enabled {
				if oe == e {
					writeErr(w, http.StatusConflict,
						fmt.Sprintf("route %s is already served by %s", e, other.Name))
					return
				}
			}
		}
	}
	if err := s.store.SetEnabledRoutes(node.ID, enabled); err != nil {
		s.errInternal(w, err)
		return
	}
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}
	s.log.Info("routes enabled", "node", node.Name, "routes", enabled)
	s.logEvent(evNodeRoutes, "admin", fmt.Sprintf("для узла %s включены подсети: %s", node.Name, text.JoinCSV(enabled)))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleNodeApprove(w http.ResponseWriter, r *http.Request) {
	node, ok := s.nodeOr404(w, r)
	if !ok {
		return
	}
	if node.Approved {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.store.SetNodeApproved(node.ID, true); err != nil {
		s.errInternal(w, err)
		return
	}
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}
	s.log.Info("node approved", "name", node.Name)
	s.logEvent(evNodeApprove, "admin", fmt.Sprintf("узел %s одобрен", node.Name))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleNodeTags(w http.ResponseWriter, r *http.Request) {
	node, ok := s.nodeOr404(w, r)
	if !ok {
		return
	}
	var req api.TagsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	tags := normalizeTags(req.Tags)
	if err := s.store.SetNodeTags(node.ID, tags); err != nil {
		s.errInternal(w, err)
		return
	}
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}
	s.logEvent(evNodeTags, "admin", fmt.Sprintf("узлу %s заданы теги: %s", node.Name, text.JoinCSV(tags)))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	node, ok := s.nodeOr404(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteNode(node.ID); err != nil {
		s.errInternal(w, err)
		return
	}
	// Bump before external DNS cleanup so agents and KKTun sessions revoke
	// immediately instead of waiting on DNS provider latency.
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}
	if node.DNSName != "" {
		if err := s.dns.DeleteA(r.Context(), node.DNSName); err != nil {
			s.log.Warn("dns record deletion failed", "fqdn", node.DNSName, "err", err)
		}
	}
	s.log.Info("node deleted", "id", node.ID, "name", node.Name)
	s.logEvent(evNodeDelete, "admin", fmt.Sprintf("узел %s удалён", node.Name))
	w.WriteHeader(http.StatusNoContent)
}
