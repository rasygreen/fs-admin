package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	interconnectConfigFile      = "fs-admin-peers.json"
	outboundDialplanDirRel      = "dialplan/fs_admin_outbound"
	outboundCrossServerFileRel  = "dialplan/fs_admin_outbound/00_fs_admin_cross_server.xml"
	trunkInboundFileRel         = "dialplan/from_peer_trunk.xml"
	publicFederationFileRel     = "dialplan/public/00_fs_admin_federation.xml"
	defaultLocalExtRegex        = `^(.+)$`
	defaultGatewayDestRegex     = `^(\d+)$`
	defaultFederationDestRegex  = `^([a-zA-Z0-9_.+-]+)$`
)

var (
	reDomainChars    = regexp.MustCompile(`^[a-zA-Z0-9.-]{1,253}$`)
	reSanitizeExt    = regexp.MustCompile(`[^a-zA-Z0-9_]+`)
	reDefaultContext = regexp.MustCompile(`(<context\s+name="default"\s*>)`)
	reCloseProfile   = regexp.MustCompile(`(</profile\s*>)`)
	reForceRegDomain = regexp.MustCompile(`name="force-register-domain"\s+value="([^"]+)"`)
)

type InterconnectConfig struct {
	LocalDomain     string           `json:"local_domain"`
	LocalExtRegex   string           `json:"local_ext_regex"`
	GatewayRoutes   []GatewayRoute   `json:"gateway_routes"`
	FederationPeers []FederationPeer `json:"federation_peers"`
}

type GatewayRoute struct {
	GatewayName  string `json:"gateway_name"`
	Profile      string `json:"profile"`
	RemoteDomain string `json:"remote_domain"`
	DestRegex    string `json:"dest_regex"`
	P2PMux       bool   `json:"p2p_mux"`
	Enabled      bool   `json:"enabled"`
	Note         string `json:"note"`
}

type FederationPeer struct {
	Domain          string `json:"domain"`
	OutboundProfile string `json:"outbound_profile"`
	DestRegex       string `json:"dest_regex"`
	AllowOutbound   bool   `json:"allow_outbound"`
	AllowInbound    bool   `json:"allow_inbound"`
	Enabled         bool   `json:"enabled"`
	Note            string `json:"note"`
}

type InterconnectHookStatus struct {
	DefaultOutboundHook bool            `json:"default_outbound_hook"`
	PublicIncludeHook   bool            `json:"public_include_hook"`
	ProfileGatewayHooks map[string]bool `json:"profile_gateway_hooks"`
	OutboundFileExists  bool            `json:"outbound_file_exists"`
	TrunkFileExists     bool            `json:"trunk_file_exists"`
	FederationFileExist bool            `json:"federation_file_exists"`
}

type SyncResult struct {
	FilesWritten []string `json:"files_written"`
	HooksUpdated []string `json:"hooks_updated"`
}

func defaultInterconnectConfig() InterconnectConfig {
	return InterconnectConfig{
		LocalDomain:     "",
		LocalExtRegex:   defaultLocalExtRegex,
		GatewayRoutes:   []GatewayRoute{},
		FederationPeers: []FederationPeer{},
	}
}

func validateDomain(d string) error {
	d = strings.TrimSpace(d)
	if !reDomainChars.MatchString(d) {
		return fmt.Errorf("invalid domain %q", d)
	}
	if !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") ||
		strings.HasPrefix(d, "-") || strings.HasSuffix(d, "-") || strings.Contains(d, "..") {
		return fmt.Errorf("invalid domain %q", d)
	}
	return nil
}

func validateRegex(expr, label string) error {
	if strings.TrimSpace(expr) == "" {
		return fmt.Errorf("%s cannot be empty", label)
	}
	if _, err := regexp.Compile(expr); err != nil {
		return fmt.Errorf("invalid %s regex: %w", label, err)
	}
	return nil
}

func xmlAttr(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func safeExtName(s string) string {
	out := reSanitizeExt.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "_")
	out = strings.Trim(out, "_")
	if out == "" {
		return "peer"
	}
	return out
}

func (s *ConfigStore) DetectDomainFromProfiles() string {
	for _, p := range []string{"internal-ipv6.xml", "internal.xml"} {
		data, err := os.ReadFile(filepath.Join(s.root, "sip_profiles", p))
		if err != nil {
			continue
		}
		if m := reForceRegDomain.FindSubmatch(data); len(m) == 2 {
			val := strings.TrimSpace(string(m[1]))
			if val != "" && !strings.Contains(val, "$") {
				return val
			}
		}
	}
	return ""
}

func (s *ConfigStore) LoadInterconnectConfig() (InterconnectConfig, error) {
	cfg := defaultInterconnectConfig()
	_, abs, err := s.safePath(interconnectConfigFile)
	if err != nil {
		return cfg, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return defaultInterconnectConfig(), fmt.Errorf("parse %s: %w", interconnectConfigFile, err)
	}
	if strings.TrimSpace(cfg.LocalExtRegex) == "" {
		cfg.LocalExtRegex = defaultLocalExtRegex
	}
	if cfg.GatewayRoutes == nil {
		cfg.GatewayRoutes = []GatewayRoute{}
	}
	if cfg.FederationPeers == nil {
		cfg.FederationPeers = []FederationPeer{}
	}
	return cfg, nil
}

func (s *ConfigStore) SaveInterconnectConfig(cfg InterconnectConfig) error {
	if cfg.LocalDomain != "" {
		cfg.LocalDomain = strings.ToLower(strings.TrimSpace(cfg.LocalDomain))
		if err := validateDomain(cfg.LocalDomain); err != nil {
			return err
		}
	}
	cfg.LocalExtRegex = strings.TrimSpace(cfg.LocalExtRegex)
	if cfg.LocalExtRegex == "" {
		cfg.LocalExtRegex = defaultLocalExtRegex
	}
	if err := validateRegex(cfg.LocalExtRegex, "local_ext_regex"); err != nil {
		return err
	}
	if cfg.GatewayRoutes == nil {
		cfg.GatewayRoutes = []GatewayRoute{}
	}
	if cfg.FederationPeers == nil {
		cfg.FederationPeers = []FederationPeer{}
	}
	sort.Slice(cfg.GatewayRoutes, func(i, j int) bool {
		return cfg.GatewayRoutes[i].GatewayName < cfg.GatewayRoutes[j].GatewayName
	})
	sort.Slice(cfg.FederationPeers, func(i, j int) bool {
		return cfg.FederationPeers[i].Domain < cfg.FederationPeers[j].Domain
	})

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	cleanRel, abs, err := s.safePath(interconnectConfigFile)
	if err != nil {
		return err
	}
	return s.atomicWriteFile(cleanRel, abs, data, 0o640)
}

func fileExists(abs string) bool {
	st, err := os.Stat(abs)
	return err == nil && !st.IsDir()
}

func (s *ConfigStore) GetHookStatus() InterconnectHookStatus {
	st := InterconnectHookStatus{
		ProfileGatewayHooks: map[string]bool{
			"internal":      false,
			"internal-ipv6": false,
		},
	}
	if data, err := os.ReadFile(filepath.Join(s.root, "dialplan/default.xml")); err == nil {
		st.DefaultOutboundHook = strings.Contains(string(data), "fs_admin_outbound/*.xml")
	}
	if data, err := os.ReadFile(filepath.Join(s.root, "dialplan/public.xml")); err == nil {
		st.PublicIncludeHook = strings.Contains(string(data), "public/*.xml")
	}
	for _, prof := range []string{"internal", "internal-ipv6"} {
		if data, err := os.ReadFile(filepath.Join(s.root, "sip_profiles", prof+".xml")); err == nil {
			st.ProfileGatewayHooks[prof] = strings.Contains(string(data), prof+"/*.xml")
		}
	}
	st.OutboundFileExists = fileExists(filepath.Join(s.root, filepath.FromSlash(outboundCrossServerFileRel)))
	st.TrunkFileExists = fileExists(filepath.Join(s.root, filepath.FromSlash(trunkInboundFileRel)))
	st.FederationFileExist = fileExists(filepath.Join(s.root, filepath.FromSlash(publicFederationFileRel)))
	return st
}

func (s *ConfigStore) EnsureProfileGatewaysInclude(profile string) (bool, error) {
	profile = strings.TrimSpace(profile)
	if !reSafeProfile.MatchString(profile) {
		return false, errors.New("invalid profile name")
	}
	rel := fmt.Sprintf("sip_profiles/%s.xml", profile)
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return false, err
	}
	gwDir := filepath.Join(s.root, "sip_profiles", profile)
	if err := os.MkdirAll(gwDir, 0o750); err != nil {
		return false, err
	}
	preserveParentGroup(filepath.Join(s.root, "sip_profiles"), gwDir)

	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	content := string(data)
	needle := profile + "/*.xml"
	if strings.Contains(content, needle) {
		return false, nil
	}
	if !reCloseProfile.MatchString(content) {
		return false, fmt.Errorf("cannot find </profile> in %s", rel)
	}
	snippet := fmt.Sprintf("  <gateways>\n    <X-PRE-PROCESS cmd=\"include\" data=\"%s/*.xml\"/>\n  </gateways>\n$1", profile)
	updated := reCloseProfile.ReplaceAllString(content, snippet)
	if err := validateXML([]byte(updated)); err != nil {
		return false, err
	}
	if err := s.atomicWriteFile(cleanRel, abs, []byte(updated), 0o640); err != nil {
		return false, err
	}
	return true, nil
}

func (s *ConfigStore) EnsureOutboundDialplanInclude() (bool, error) {
	outDir := filepath.Join(s.root, filepath.FromSlash(outboundDialplanDirRel))
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return false, err
	}
	preserveParentGroup(filepath.Join(s.root, "dialplan"), outDir)

	rel := "dialplan/default.xml"
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	content := string(data)
	if strings.Contains(content, "fs_admin_outbound/*.xml") {
		return false, nil
	}
	if !reDefaultContext.MatchString(content) {
		return false, errors.New(`cannot find <context name="default"> in dialplan/default.xml`)
	}
	loc := reDefaultContext.FindStringIndex(content)
	insert := "\n    <!-- Managed by fs-admin: cross-server outbound routes (evaluated before local extensions) -->\n    <X-PRE-PROCESS cmd=\"include\" data=\"fs_admin_outbound/*.xml\"/>\n"
	updated := content[:loc[1]] + insert + content[loc[1]:]
	if err := validateXML([]byte(updated)); err != nil {
		return false, err
	}
	if err := s.atomicWriteFile(cleanRel, abs, []byte(updated), 0o640); err != nil {
		return false, err
	}
	return true, nil
}

func renderOutboundCrossServerXML(cfg InterconnectConfig, effectiveDomain string) []byte {
	var b strings.Builder
	b.WriteString("<!-- Managed by fs-admin. Do not edit manually; changes may be overwritten. -->\n")
	b.WriteString("<include>\n")

	for _, r := range cfg.GatewayRoutes {
		if !r.Enabled {
			continue
		}
		dest := strings.TrimSpace(r.DestRegex)
		if dest == "" {
			dest = defaultGatewayDestRegex
		}
		domExpr := "^" + regexp.QuoteMeta(strings.TrimSpace(r.RemoteDomain)) + "$"
		b.WriteString(fmt.Sprintf("  <extension name=\"fs_admin_gw_%s\">\n", xmlAttr(safeExtName(r.GatewayName))))
		b.WriteString(fmt.Sprintf("    <condition field=\"${sip_req_host}\" expression=\"%s\" break=\"on-false\"/>\n", xmlAttr(domExpr)))
		b.WriteString(fmt.Sprintf("    <condition field=\"destination_number\" expression=\"%s\">\n", xmlAttr(dest)))
		b.WriteString("      <action application=\"set\" data=\"hangup_after_bridge=true\"/>\n")
		b.WriteString("      <action application=\"set\" data=\"proxy_media=true\"/>\n")
		b.WriteString("      <action application=\"export\" data=\"proxy_media_raw=true\"/>\n")
		if effectiveDomain != "" {
			b.WriteString(fmt.Sprintf("      <action application=\"export\" data=\"nolocal:sip_h_X-Origin-Domain=%s\"/>\n", xmlAttr(effectiveDomain)))
		}
		if r.P2PMux {
			b.WriteString("      <action application=\"set\" data=\"p2p_mux_no_sdp_rewrite=true\"/>\n")
			b.WriteString("      <action application=\"set\" data=\"p2p_mux_token=${regex(${uuid}|^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-|%1%2%3)}\" inline=\"true\"/>\n")
			b.WriteString("      <action application=\"export\" data=\"nolocal:sip_h_X-P2P-Token=${p2p_mux_token}\"/>\n")
			b.WriteString("      <action application=\"export\" data=\"nolocal:p2p_mux_token=${p2p_mux_token}\"/>\n")
			b.WriteString("      <action application=\"export\" data=\"nolocal:p2p_mux_no_sdp_rewrite=true\"/>\n")
		}
		b.WriteString(fmt.Sprintf("      <action application=\"bridge\" data=\"sofia/gateway/%s/$1\"/>\n", xmlAttr(r.GatewayName)))
		b.WriteString("    </condition>\n")
		b.WriteString("  </extension>\n")
	}

	for _, f := range cfg.FederationPeers {
		if !f.Enabled || !f.AllowOutbound {
			continue
		}
		prof := strings.TrimSpace(f.OutboundProfile)
		if prof == "" {
			prof = "internal"
		}
		dest := strings.TrimSpace(f.DestRegex)
		if dest == "" {
			dest = defaultFederationDestRegex
		}
		domExpr := "^" + regexp.QuoteMeta(strings.TrimSpace(f.Domain)) + "$"
		b.WriteString(fmt.Sprintf("  <extension name=\"fs_admin_fed_%s\">\n", xmlAttr(safeExtName(f.Domain))))
		b.WriteString(fmt.Sprintf("    <condition field=\"${sip_req_host}\" expression=\"%s\" break=\"on-false\"/>\n", xmlAttr(domExpr)))
		b.WriteString(fmt.Sprintf("    <condition field=\"destination_number\" expression=\"%s\">\n", xmlAttr(dest)))
		b.WriteString("      <action application=\"set\" data=\"hangup_after_bridge=true\"/>\n")
		b.WriteString("      <action application=\"set\" data=\"proxy_media=true\"/>\n")
		b.WriteString("      <action application=\"export\" data=\"proxy_media_raw=true\"/>\n")
		if effectiveDomain != "" {
			b.WriteString(fmt.Sprintf("      <action application=\"export\" data=\"nolocal:sip_h_X-Origin-Domain=%s\"/>\n", xmlAttr(effectiveDomain)))
		}
		b.WriteString(fmt.Sprintf("      <action application=\"bridge\" data=\"sofia/%s/sip:$1@${sip_req_host};transport=tls\"/>\n", xmlAttr(prof)))
		b.WriteString("    </condition>\n")
		b.WriteString("  </extension>\n")
	}

	b.WriteString("</include>\n")
	return []byte(b.String())
}

func renderFromPeerTrunkXML(cfg InterconnectConfig, effectiveDomain string) []byte {
	extExpr := strings.TrimSpace(cfg.LocalExtRegex)
	if extExpr == "" {
		extExpr = defaultLocalExtRegex
	}
	targetUser := "user/$1"
	contactTarget := "$1"
	if effectiveDomain != "" {
		targetUser = "user/$1@" + effectiveDomain
		contactTarget = "$1@" + effectiveDomain
	}

	var b strings.Builder
	b.WriteString("<!-- Managed by fs-admin. Authenticated Gateway trunk inbound context. -->\n")
	b.WriteString("<include>\n")
	b.WriteString("  <context name=\"from_peer_trunk\">\n")
	b.WriteString("    <extension name=\"trunk_adopt_p2p_token\" continue=\"true\">\n")
	b.WriteString("      <condition field=\"${sip_h_X-P2P-Token}\" expression=\"^([0-9a-fA-F]{16})$\">\n")
	b.WriteString("        <action application=\"set\" data=\"p2p_mux_token=$1\" inline=\"true\"/>\n")
	b.WriteString("        <action application=\"set\" data=\"p2p_mux_no_sdp_rewrite=true\"/>\n")
	b.WriteString("      </condition>\n")
	b.WriteString("    </extension>\n")
	b.WriteString("    <extension name=\"trunk_lookup_target\" continue=\"true\">\n")
	if effectiveDomain != "" {
		b.WriteString(fmt.Sprintf("      <condition field=\"${user_exists(id ${destination_number} %s)}\" expression=\"^true$\"/>\n", xmlAttr(effectiveDomain)))
	}
	b.WriteString(fmt.Sprintf("      <condition field=\"destination_number\" expression=\"%s\">\n", xmlAttr(extExpr)))
	b.WriteString(fmt.Sprintf("        <action application=\"set\" data=\"target_contact=${sofia_contact(*/%s)}\" inline=\"true\"/>\n", xmlAttr(contactTarget)))
	b.WriteString("      </condition>\n")
	b.WriteString("    </extension>\n")
	b.WriteString("    <extension name=\"trunk_to_local_user_p2p\">\n")
	b.WriteString("      <condition field=\"${p2p_mux_token}\" expression=\"^([0-9a-fA-F]{16})$\"/>\n")
	b.WriteString("      <condition field=\"${target_contact}\" expression=\"p2pmux=([0-9]+)\"/>\n")
	if effectiveDomain != "" {
		b.WriteString(fmt.Sprintf("      <condition field=\"${user_exists(id ${destination_number} %s)}\" expression=\"^true$\"/>\n", xmlAttr(effectiveDomain)))
	}
	b.WriteString(fmt.Sprintf("      <condition field=\"destination_number\" expression=\"%s\">\n", xmlAttr(extExpr)))
	b.WriteString("        <action application=\"set\" data=\"hangup_after_bridge=true\"/>\n")
	b.WriteString("        <action application=\"set\" data=\"proxy_media=true\"/>\n")
	b.WriteString("        <action application=\"export\" data=\"proxy_media_raw=true\"/>\n")
	b.WriteString("        <action application=\"export\" data=\"nolocal:sip_h_X-Origin-Domain=${sip_h_X-Origin-Domain}\"/>\n")
	b.WriteString(fmt.Sprintf("        <action application=\"bridge\" data=\"{p2p_mux_token=${p2p_mux_token},p2p_mux_local_port=${regex(${target_contact}|p2pmux=([0-9]+)|%%1)}}%s\"/>\n", xmlAttr(targetUser)))
	b.WriteString("      </condition>\n")
	b.WriteString("    </extension>\n")
	b.WriteString("    <extension name=\"trunk_to_local_user_relay\">\n")
	if effectiveDomain != "" {
		b.WriteString(fmt.Sprintf("      <condition field=\"${user_exists(id ${destination_number} %s)}\" expression=\"^true$\"/>\n", xmlAttr(effectiveDomain)))
	}
	b.WriteString(fmt.Sprintf("      <condition field=\"destination_number\" expression=\"%s\">\n", xmlAttr(extExpr)))
	b.WriteString("        <action application=\"set\" data=\"hangup_after_bridge=true\"/>\n")
	b.WriteString("        <action application=\"set\" data=\"proxy_media=true\"/>\n")
	b.WriteString("        <action application=\"export\" data=\"proxy_media_raw=true\"/>\n")
	b.WriteString("        <action application=\"export\" data=\"nolocal:sip_h_X-Origin-Domain=${sip_h_X-Origin-Domain}\"/>\n")
	b.WriteString(fmt.Sprintf("        <action application=\"bridge\" data=\"%s\"/>\n", xmlAttr(targetUser)))
	b.WriteString("      </condition>\n")
	b.WriteString("    </extension>\n")
	b.WriteString("  </context>\n")
	b.WriteString("</include>\n")
	return []byte(b.String())
}

func renderPublicFederationXML(cfg InterconnectConfig, effectiveDomain string) []byte {
	domains := make([]string, 0)
	for _, f := range cfg.FederationPeers {
		if f.Enabled && f.AllowInbound && strings.TrimSpace(f.Domain) != "" {
			domains = append(domains, regexp.QuoteMeta(strings.TrimSpace(f.Domain)))
		}
	}
	var b strings.Builder
	b.WriteString("<!-- Managed by fs-admin. Federation inbound domain whitelist. -->\n")
	b.WriteString("<include>\n")
	if len(domains) > 0 {
		extExpr := strings.TrimSpace(cfg.LocalExtRegex)
		if extExpr == "" {
			extExpr = defaultLocalExtRegex
		}
		targetUser := "user/$1"
		if effectiveDomain != "" {
			targetUser = "user/$1@" + effectiveDomain
		}
		expr := "^(" + strings.Join(domains, "|") + ")$"
		b.WriteString("  <extension name=\"fs_admin_inbound_federation_whitelist\">\n")
		b.WriteString(fmt.Sprintf("    <condition field=\"${sip_from_host}\" expression=\"%s\" break=\"on-false\"/>\n", xmlAttr(expr)))
		if effectiveDomain != "" {
			b.WriteString(fmt.Sprintf("    <condition field=\"${user_exists(id ${destination_number} %s)}\" expression=\"^true$\"/>\n", xmlAttr(effectiveDomain)))
		}
		b.WriteString(fmt.Sprintf("    <condition field=\"destination_number\" expression=\"%s\">\n", xmlAttr(extExpr)))
		b.WriteString("      <action application=\"set\" data=\"hangup_after_bridge=true\"/>\n")
		b.WriteString("      <action application=\"set\" data=\"proxy_media=true\"/>\n")
		b.WriteString("      <action application=\"export\" data=\"proxy_media_raw=true\"/>\n")
		b.WriteString("      <action application=\"export\" data=\"nolocal:sip_h_X-Origin-Domain=${sip_from_host}\"/>\n")
		b.WriteString(fmt.Sprintf("      <action application=\"bridge\" data=\"%s\"/>\n", xmlAttr(targetUser)))
		b.WriteString("    </condition>\n")
		b.WriteString("  </extension>\n")
	}
	b.WriteString("</include>\n")
	return []byte(b.String())
}

func (s *ConfigStore) SyncInterconnectXML(effectiveDomain string) (SyncResult, error) {
	res := SyncResult{
		FilesWritten: []string{},
		HooksUpdated: []string{},
	}
	cfg, err := s.LoadInterconnectConfig()
	if err != nil {
		return res, err
	}
	if strings.TrimSpace(cfg.LocalDomain) != "" {
		effectiveDomain = strings.TrimSpace(cfg.LocalDomain)
	}
	if effectiveDomain == "" {
		effectiveDomain = s.DetectDefaultDomain()
	}
	if effectiveDomain == "" {
		effectiveDomain = s.DetectDomainFromProfiles()
	}

	hasEnabledOutbound := false
	for _, r := range cfg.GatewayRoutes {
		if r.Enabled {
			hasEnabledOutbound = true
			break
		}
	}
	for _, f := range cfg.FederationPeers {
		if f.Enabled && f.AllowOutbound {
			hasEnabledOutbound = true
			break
		}
	}

	// Outbound dialplan managed file
	outExists := fileExists(filepath.Join(s.root, filepath.FromSlash(outboundCrossServerFileRel)))
	if hasEnabledOutbound || outExists {
		if hasEnabledOutbound {
			changed, err := s.EnsureOutboundDialplanInclude()
			if err != nil {
				return res, err
			}
			if changed {
				res.HooksUpdated = append(res.HooksUpdated, "dialplan/default.xml")
			}
		}
		xmlBytes := renderOutboundCrossServerXML(cfg, effectiveDomain)
		if err := validateXML(xmlBytes); err != nil {
			return res, err
		}
		cleanRel, abs, err := s.safePath(outboundCrossServerFileRel)
		if err != nil {
			return res, err
		}
		if err := s.atomicWriteFile(cleanRel, abs, xmlBytes, 0o640); err != nil {
			return res, err
		}
		res.FilesWritten = append(res.FilesWritten, cleanRel)
	}

	// Gateway inbound trunk context
	trunkExists := fileExists(filepath.Join(s.root, filepath.FromSlash(trunkInboundFileRel)))
	if len(cfg.GatewayRoutes) > 0 || trunkExists {
		xmlBytes := renderFromPeerTrunkXML(cfg, effectiveDomain)
		if err := validateXML(xmlBytes); err != nil {
			return res, err
		}
		cleanRel, abs, err := s.safePath(trunkInboundFileRel)
		if err != nil {
			return res, err
		}
		if err := s.atomicWriteFile(cleanRel, abs, xmlBytes, 0o640); err != nil {
			return res, err
		}
		res.FilesWritten = append(res.FilesWritten, cleanRel)
	}

	// Federation inbound whitelist
	hasInboundFed := false
	for _, f := range cfg.FederationPeers {
		if f.Enabled && f.AllowInbound {
			hasInboundFed = true
			break
		}
	}
	fedExists := fileExists(filepath.Join(s.root, filepath.FromSlash(publicFederationFileRel)))
	if hasInboundFed || fedExists {
		xmlBytes := renderPublicFederationXML(cfg, effectiveDomain)
		if err := validateXML(xmlBytes); err != nil {
			return res, err
		}
		cleanRel, abs, err := s.safePath(publicFederationFileRel)
		if err != nil {
			return res, err
		}
		if err := s.atomicWriteFile(cleanRel, abs, xmlBytes, 0o640); err != nil {
			return res, err
		}
		res.FilesWritten = append(res.FilesWritten, cleanRel)
	}

	return res, nil
}
