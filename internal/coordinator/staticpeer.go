package coordinator

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/kaidstor/home-kai/internal/api"
	"github.com/kaidstor/home-kai/internal/coordinator/store"
	"github.com/kaidstor/home-kai/internal/text"
	"github.com/kaidstor/home-kai/internal/wgkeys"
)

// Static-peer (WireGuard-app device) admin API and config rendering.

func (s *Server) handleStaticPeerCreate(w http.ResponseWriter, r *http.Request) {
	var req api.StaticPeerCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	pair, err := wgkeys.Generate()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	id, err := randomHex(8)
	if err != nil {
		s.errInternal(w, err)
		return
	}

	var hub *store.Node
	var sp store.StaticPeer
	if ok := func() bool {
		// Hold enrollMu across IP allocation and insert so static peers cannot
		// collide on overlay IPs with concurrent node enrollments; DNS runs after unlock.
		s.enrollMu.Lock()
		defer s.enrollMu.Unlock()

		var err error
		hub, err = s.hubNode()
		if err != nil {
			s.errInternal(w, err)
			return false
		}
		if hub == nil {
			writeErr(w, http.StatusConflict, "enroll the hub before creating static peers")
			return false
		}
		ip, err := s.allocateIP()
		if err != nil {
			s.errInternal(w, err)
			return false
		}
		sp = store.StaticPeer{
			ID: "sp_" + id, Name: req.Name,
			WGPubKey: pair.Public.String(), WGPrivKey: pair.Private.String(),
			OverlayIP: ip.String(), CreatedAt: time.Now(),
		}
		if err := s.store.CreateStaticPeer(sp); err != nil {
			s.errInternal(w, err)
			return false
		}
		return true
	}(); !ok {
		return
	}

	dnsName := s.ensureDNS(r.Context(), sp.OverlayIP)
	if dnsName != "" {
		err := s.store.SetStaticPeerDNSName(sp.ID, dnsName)
		if errors.Is(err, store.ErrNotFound) {
			if delErr := s.dns.DeleteA(r.Context(), dnsName); delErr != nil {
				s.log.Warn("static peer: orphan dns cleanup failed", "id", sp.ID, "fqdn", dnsName, "err", delErr)
			}
			cur, getErr := s.store.StaticPeerByID(sp.ID)
			if errors.Is(getErr, store.ErrNotFound) {
				writeErr(w, http.StatusConflict, "static peer was deleted during creation")
				return
			}
			if getErr != nil {
				s.errInternal(w, getErr)
				return
			}
			dnsName = cur.DNSName
		} else if err != nil {
			if delErr := s.dns.DeleteA(r.Context(), dnsName); delErr != nil {
				s.log.Warn("static peer: orphan dns cleanup failed", "id", sp.ID, "fqdn", dnsName, "err", delErr)
			}
			s.log.Warn("static peer: save dns name failed", "id", sp.ID, "fqdn", dnsName, "err", err)
			dnsName = ""
		}
	} else if s.cfg.Domain != "" {
		cur, getErr := s.store.StaticPeerByID(sp.ID)
		if errors.Is(getErr, store.ErrNotFound) {
			writeErr(w, http.StatusConflict, "static peer was deleted during creation")
			return
		}
		if getErr == nil && cur.DNSName != "" {
			dnsName = cur.DNSName
		}
	}
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}

	conf := renderStaticPeerConf(pair.Private.String(), sp.OverlayIP, hub, s.cfg.HubEndpoint,
		s.cfg.OverlayCIDR.Masked().String(), req.Full)
	s.log.Info("static peer created", "name", sp.Name, "ip", sp.OverlayIP, "dns", dnsName, "full", req.Full)
	s.logEvent(evStaticPeerCreate, "admin", fmt.Sprintf("static peer %s (%s) создан", sp.Name, sp.OverlayIP))
	writeJSON(w, http.StatusOK, api.StaticPeerCreateResponse{
		ID: sp.ID, Name: sp.Name, OverlayIP: sp.OverlayIP, DNSName: dnsName, ConfINI: conf,
	})
}

func (s *Server) handleStaticPeerList(w http.ResponseWriter, r *http.Request) {
	peers, err := s.store.StaticPeers()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	out := make([]api.StaticPeerInfo, 0, len(peers))
	for _, p := range peers {
		out = append(out, toAPIStaticPeer(p))
	}
	writeJSON(w, http.StatusOK, out)
}

// handleStaticPeerTags mirrors handleNodeTags: tags group devices for ACL
// policies, and static peers (phones) participate as sources/destinations.
func (s *Server) handleStaticPeerTags(w http.ResponseWriter, r *http.Request) {
	sp, ok := s.staticPeerOr404(w, r)
	if !ok {
		return
	}
	var req api.TagsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	tags := normalizeTags(req.Tags)
	if err := s.store.SetStaticPeerTags(sp.ID, tags); err != nil {
		s.errInternal(w, err)
		return
	}
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}
	s.logEvent(evStaticPeerTags, "admin", fmt.Sprintf("static peer %s: заданы теги: %s", sp.Name, text.JoinCSV(tags)))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleStaticPeerConfig(w http.ResponseWriter, r *http.Request) {
	sp, ok := s.staticPeerOr404(w, r)
	if !ok {
		return
	}
	hub, err := s.hubNode()
	if err != nil {
		s.errInternal(w, err)
		return
	}
	if hub == nil {
		writeErr(w, http.StatusConflict, "no hub enrolled")
		return
	}
	full := r.URL.Query().Get("full") == "1"
	conf := renderStaticPeerConf(sp.WGPrivKey, sp.OverlayIP, hub, s.cfg.HubEndpoint,
		s.cfg.OverlayCIDR.Masked().String(), full)
	png, err := qrcode.Encode(conf, qrcode.Medium, 320)
	if err != nil {
		s.errInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.StaticPeerConfigResponse{
		ID: sp.ID, Name: sp.Name, OverlayIP: sp.OverlayIP, DNSName: sp.DNSName,
		ConfINI: conf, QRPNGBase64: base64.StdEncoding.EncodeToString(png),
	})
}

func (s *Server) handleStaticPeerDelete(w http.ResponseWriter, r *http.Request) {
	sp, ok := s.staticPeerOr404(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteStaticPeer(sp.ID); err != nil {
		s.errInternal(w, err)
		return
	}
	if _, err := s.bumpNetmap(); err != nil {
		s.errInternal(w, err)
		return
	}
	if sp.DNSName != "" {
		if err := s.dns.DeleteA(r.Context(), sp.DNSName); err != nil {
			s.log.Warn("dns record deletion failed", "fqdn", sp.DNSName, "err", err)
		}
	}
	s.log.Info("static peer deleted", "id", sp.ID, "name", sp.Name)
	s.logEvent(evStaticPeerDelete, "admin", fmt.Sprintf("static peer %s удалён", sp.Name))
	w.WriteHeader(http.StatusNoContent)
}

// hubNode returns the enrolled hub or nil if there is none yet.
func (s *Server) hubNode() (*store.Node, error) {
	nodes, err := s.store.Nodes()
	if err != nil {
		return nil, err
	}
	for i := range nodes {
		if nodes[i].Role == string(api.RoleHub) {
			return &nodes[i], nil
		}
	}
	return nil, nil
}

// renderStaticPeerConf renders the WireGuard app config. full=true turns the
// hub into an exit node for this device: all IPv4 traffic enters the tunnel
// and the hub masquerades it out. IPv6 stays outside the tunnel on purpose —
// the overlay is v4-only and blackholing ::/0 would slow every dual-stack
// site down instead of failing over.
//
// DNS points at the hub's overlay address: the hub agent answers *.kai names
// from the netmap and forwards everything else upstream, so phones reach
// devices by name (`nas.kai`, or bare `nas` via the search domain).
func renderStaticPeerConf(privKey, addr string, hub *store.Node, hubEndpoint, overlayCIDR string, full bool) string {
	allowed := overlayCIDR
	if full {
		allowed = "0.0.0.0/0"
	}
	// Non-IP entries in the DNS line are search domains (wg-quick semantics,
	// supported by the iOS/Android apps).
	dns := fmt.Sprintf("DNS = %s, %s\n", hub.OverlayIP, strings.TrimPrefix(api.HostsSuffix, "."))
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
%s
[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s
PersistentKeepalive = %d
`, privKey, addr, dns, hub.WGPubKey, hubEndpoint, allowed, KeepaliveSec)
}
