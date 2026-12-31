package main

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var (
	reSafeID      = regexp.MustCompile(`^[a-zA-Z0-9._\-]{1,64}$`)
	reSafeProfile = regexp.MustCompile(`^[a-zA-Z0-9_\-]{1,64}$`)
	reVarsDomain  = regexp.MustCompile(`data="domain=([^"]+)"`)
)

const backupDirName = ".fs-admin-backups"

type ConfigStore struct {
	root string
}

func NewConfigStore(root string) *ConfigStore {
	return &ConfigStore{root: filepath.Clean(root)}
}

func (s *ConfigStore) Root() string {
	return s.root
}

func (s *ConfigStore) safePath(rel string) (string, string, error) {
	if strings.ContainsRune(rel, 0) {
		return "", "", errors.New("invalid path")
	}
	rel = strings.TrimSpace(rel)
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		return "", "", errors.New("empty path")
	}
	cleanRel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if cleanRel == "." || strings.HasPrefix(cleanRel, "../") || strings.Contains(cleanRel, "/../") || cleanRel == ".." {
		return "", "", errors.New("path traversal denied")
	}
	abs := filepath.Join(s.root, filepath.FromSlash(cleanRel))
	absClean := filepath.Clean(abs)
	rootWithSep := s.root + string(os.PathSeparator)
	if absClean != s.root && !strings.HasPrefix(absClean, rootWithSep) {
		return "", "", errors.New("path escapes config root")
	}
	return cleanRel, absClean, nil
}

func validateXML(data []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	rootCount := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid XML: %w", err)
		}
		if _, ok := tok.(xml.StartElement); ok {
			rootCount++
		}
	}
	if rootCount == 0 {
		return errors.New("invalid XML: empty document")
	}
	return nil
}

func (s *ConfigStore) backupExisting(rel, abs string) error {
	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	stamp := time.Now().Format("20060102-150405.000")
	safeName := strings.ReplaceAll(rel, "/", "__")
	bdir := filepath.Join(s.root, backupDirName)
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		return err
	}
	bpath := filepath.Join(bdir, fmt.Sprintf("%s.%s.bak", safeName, stamp))
	return os.WriteFile(bpath, data, 0o640)
}

func preserveParentGroup(dir, target string) {
	fi, err := os.Stat(dir)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		// Best effort: ignore EPERM when running unprivileged (e.g., unit tests).
		_ = os.Chown(target, -1, int(st.Gid))
	}
}

func (s *ConfigStore) atomicWriteFile(rel, abs string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	preserveParentGroup(filepath.Dir(dir), dir)
	if err := s.backupExisting(rel, abs); err != nil {
		return fmt.Errorf("backup failed: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".fs-admin-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	preserveParentGroup(dir, tmpPath)
	if err := os.Rename(tmpPath, abs); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// --- Domain detection ---

func (s *ConfigStore) DetectDefaultDomain() string {
	data, err := os.ReadFile(filepath.Join(s.root, "vars.xml"))
	if err != nil {
		return ""
	}
	if m := reVarsDomain.FindSubmatch(data); len(m) == 2 {
		val := strings.TrimSpace(string(m[1]))
		if !strings.Contains(val, "$") {
			return val
		}
	}
	return ""
}

// --- User directory CRUD ---

type UserSummary struct {
	ID             string `json:"id"`
	File           string `json:"file"`
	HasPassword    bool   `json:"has_password"`
	AuthType       string `json:"auth_type"`
	VMEnabled      bool   `json:"vm_enabled"`
	UserContext    string `json:"user_context"`
	TollAllow      string `json:"toll_allow"`
	AccountCode    string `json:"accountcode"`
	CallerIDName   string `json:"caller_id_name"`
	CallerIDNumber string `json:"caller_id_number"`
	// Portal modern auth fields (populated by API handler)
	AuthEnabled  bool   `json:"auth_enabled"`
	TOTPEnabled  bool   `json:"totp_enabled"`
	AuthDisabled bool   `json:"auth_disabled"`
	SIPRotatedAt string `json:"sip_rotated_at,omitempty"`
}

func ComputeA1Hash(user, domain, secret string) string {
	sum := md5.Sum([]byte(user + ":" + domain + ":" + secret))
	return hex.EncodeToString(sum[:])
}

func GenerateSIPSecret() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, 32)
	for i, b := range raw {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

type UserRequest struct {
	ID             string `json:"id"`
	Password       string `json:"password"`
	VMEnabled      bool   `json:"vm_enabled"`
	UserContext    string `json:"user_context"`
	TollAllow      string `json:"toll_allow"`
	AccountCode    string `json:"accountcode"`
	CallerIDName   string `json:"caller_id_name"`
	CallerIDNumber string `json:"caller_id_number"`
	FlushReg       bool   `json:"flush_reg"`
}

type xmlIncludeUser struct {
	XMLName xml.Name `xml:"include"`
	User    xmlUser  `xml:"user"`
}

type xmlUser struct {
	ID        string      `xml:"id,attr"`
	Params    []xmlParam  `xml:"params>param"`
	Variables []xmlVar    `xml:"variables>variable"`
}

type xmlParam struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type xmlVar struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

func (s *ConfigStore) userDir() string {
	return filepath.Join(s.root, "directory", "default")
}

func parseUserFileWithAuth(absPath string) (UserSummary, string, bool, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return UserSummary{}, "", false, err
	}
	var inc xmlIncludeUser
	if err := xml.Unmarshal(data, &inc); err != nil {
		return UserSummary{}, "", false, err
	}
	u := UserSummary{
		ID:       inc.User.ID,
		File:     filepath.Base(absPath),
		AuthType: "none",
	}
	secret := ""
	isA1Hash := false
	for _, p := range inc.User.Params {
		switch p.Name {
		case "a1-hash":
			if p.Value != "" {
				secret = p.Value
				isA1Hash = true
				u.HasPassword = true
				u.AuthType = "a1-hash"
			}
		case "password":
			if !isA1Hash && p.Value != "" {
				secret = p.Value
				u.HasPassword = true
				u.AuthType = "plaintext"
			}
		case "vm-enabled":
			u.VMEnabled = strings.EqualFold(p.Value, "true")
		}
	}
	for _, v := range inc.User.Variables {
		switch v.Name {
		case "user_context":
			u.UserContext = v.Value
		case "toll_allow":
			u.TollAllow = v.Value
		case "accountcode":
			u.AccountCode = v.Value
		case "effective_caller_id_name":
			u.CallerIDName = v.Value
		case "effective_caller_id_number":
			u.CallerIDNumber = v.Value
		}
	}
	return u, secret, isA1Hash, nil
}

func parseUserFile(absPath string) (UserSummary, string, error) {
	u, secret, _, err := parseUserFileWithAuth(absPath)
	return u, secret, err
}

func (s *ConfigStore) ListUsers() ([]UserSummary, error) {
	dir := s.userDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []UserSummary{}, nil
		}
		return nil, err
	}
	users := make([]UserSummary, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".xml") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		u, _, err := parseUserFile(filepath.Join(dir, e.Name()))
		if err != nil || u.ID == "" {
			continue
		}
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	return users, nil
}

func renderUserXML(req UserRequest, authParamName, authParamValue string) ([]byte, error) {
	vm := "false"
	if req.VMEnabled {
		vm = "true"
	}
	userCtx := strings.TrimSpace(req.UserContext)
	if userCtx == "" {
		userCtx = "default"
	}
	account := strings.TrimSpace(req.AccountCode)
	if account == "" {
		account = req.ID
	}
	cidName := strings.TrimSpace(req.CallerIDName)
	if cidName == "" {
		cidName = "User " + req.ID
	}
	cidNum := strings.TrimSpace(req.CallerIDNumber)
	if cidNum == "" {
		cidNum = req.ID
	}
	if authParamName == "" {
		authParamName = "password"
	}
	inc := xmlIncludeUser{
		User: xmlUser{
			ID: req.ID,
			Params: []xmlParam{
				{Name: authParamName, Value: authParamValue},
				{Name: "vm-enabled", Value: vm},
			},
			Variables: []xmlVar{
				{Name: "toll_allow", Value: strings.TrimSpace(req.TollAllow)},
				{Name: "accountcode", Value: account},
				{Name: "user_context", Value: userCtx},
				{Name: "effective_caller_id_name", Value: cidName},
				{Name: "effective_caller_id_number", Value: cidNum},
			},
		},
	}
	out, err := xml.MarshalIndent(inc, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	if err := validateXML(out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *ConfigStore) UpsertUser(req UserRequest, domains ...string) (UserSummary, bool, error) {
	req.ID = strings.TrimSpace(req.ID)
	if !reSafeID.MatchString(req.ID) {
		return UserSummary{}, false, errors.New("invalid user id (allowed: letters, digits, ., _, -)")
	}
	rel := "directory/default/" + req.ID + ".xml"
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return UserSummary{}, false, err
	}

	domain := ""
	if len(domains) > 0 {
		domain = strings.TrimSpace(domains[0])
	}
	if domain == "" {
		domain = s.DetectDefaultDomain()
	}
	if domain == "" {
		domain = s.DetectDomainFromProfiles()
	}

	existed := false
	existingSecret := ""
	existingIsA1 := false
	if _, statErr := os.Stat(abs); statErr == nil {
		existed = true
		_, existingSecret, existingIsA1, _ = parseUserFileWithAuth(abs)
	}

	authParamName := "password"
	authParamValue := ""
	if req.Password != "" {
		if domain != "" {
			authParamName = "a1-hash"
			authParamValue = ComputeA1Hash(req.ID, domain, req.Password)
		} else {
			authParamName = "password"
			authParamValue = req.Password
		}
	} else if existed && existingSecret != "" {
		if existingIsA1 {
			authParamName = "a1-hash"
			authParamValue = existingSecret
		} else if domain != "" {
			// Seamless upgrade from legacy plaintext to a1-hash on edit
			authParamName = "a1-hash"
			authParamValue = ComputeA1Hash(req.ID, domain, existingSecret)
		} else {
			authParamName = "password"
			authParamValue = existingSecret
		}
	} else {
		return UserSummary{}, false, errors.New("password is required when creating a new user")
	}

	data, err := renderUserXML(req, authParamName, authParamValue)
	if err != nil {
		return UserSummary{}, false, err
	}
	if err := s.atomicWriteFile(cleanRel, abs, data, 0o640); err != nil {
		return UserSummary{}, false, err
	}
	summary, _, _, err := parseUserFileWithAuth(abs)
	return summary, existed, err
}

func (s *ConfigStore) RotateUserSIPSecret(id, domain string) (string, error) {
	id = strings.TrimSpace(id)
	domain = strings.TrimSpace(domain)
	if !reSafeID.MatchString(id) {
		return "", errors.New("invalid user id")
	}
	if domain == "" {
		return "", errors.New("SIP domain is required for a1-hash")
	}
	rel := "directory/default/" + id + ".xml"
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return "", err
	}
	existing, _, _, err := parseUserFileWithAuth(abs)
	if err != nil {
		return "", err
	}
	secret, err := GenerateSIPSecret()
	if err != nil {
		return "", err
	}
	req := UserRequest{
		ID:             id,
		VMEnabled:      existing.VMEnabled,
		UserContext:    existing.UserContext,
		TollAllow:      existing.TollAllow,
		AccountCode:    existing.AccountCode,
		CallerIDName:   existing.CallerIDName,
		CallerIDNumber: existing.CallerIDNumber,
	}
	data, err := renderUserXML(req, "a1-hash", ComputeA1Hash(id, domain, secret))
	if err != nil {
		return "", err
	}
	if err := s.atomicWriteFile(cleanRel, abs, data, 0o640); err != nil {
		return "", err
	}
	return secret, nil
}

func (s *ConfigStore) DeleteUser(id string) error {
	id = strings.TrimSpace(id)
	if !reSafeID.MatchString(id) {
		return errors.New("invalid user id")
	}
	rel := "directory/default/" + id + ".xml"
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return err
	}
	if _, err := os.Stat(abs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.ErrNotExist
		}
		return err
	}
	if err := s.backupExisting(cleanRel, abs); err != nil {
		return fmt.Errorf("backup failed: %w", err)
	}
	return os.Remove(abs)
}

// --- Gateway CRUD ---

type GatewaySummary struct {
	Profile           string `json:"profile"`
	Name              string `json:"name"`
	File              string `json:"file"`
	Realm             string `json:"realm"`
	Proxy             string `json:"proxy"`
	Username          string `json:"username"`
	HasPassword       bool   `json:"has_password"`
	Register          bool   `json:"register"`
	RegisterTransport string `json:"register_transport"`
	ExpireSeconds     string `json:"expire_seconds"`
	Ping              string `json:"ping"`
	CallerIDInFrom    bool   `json:"caller_id_in_from"`
	Context           string `json:"context"`
	LiveState         string `json:"live_state,omitempty"`
	LiveData          string `json:"live_data,omitempty"`
}

type GatewayRequest struct {
	Profile           string `json:"profile"`
	Name              string `json:"name"`
	Realm             string `json:"realm"`
	Proxy             string `json:"proxy"`
	Username          string `json:"username"`
	Password          string `json:"password"`
	Register          bool   `json:"register"`
	RegisterTransport string `json:"register_transport"`
	ExpireSeconds     string `json:"expire_seconds"`
	Ping              string `json:"ping"`
	CallerIDInFrom    bool   `json:"caller_id_in_from"`
	Context           string `json:"context"`
	AutoRoute         bool   `json:"auto_route"`
	P2PMux            bool   `json:"p2p_mux"`
}

type xmlIncludeGateway struct {
	XMLName xml.Name   `xml:"include"`
	Gateway xmlGateway `xml:"gateway"`
}

type xmlGateway struct {
	Name   string     `xml:"name,attr"`
	Params []xmlParam `xml:"param"`
}

func parseGatewayFile(profile, absPath string) (GatewaySummary, string, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return GatewaySummary{}, "", err
	}
	var inc xmlIncludeGateway
	if err := xml.Unmarshal(data, &inc); err != nil {
		return GatewaySummary{}, "", err
	}
	gw := GatewaySummary{
		Profile: profile,
		Name:    inc.Gateway.Name,
		File:    filepath.Base(absPath),
	}
	password := ""
	for _, p := range inc.Gateway.Params {
		switch p.Name {
		case "realm":
			gw.Realm = p.Value
		case "proxy":
			gw.Proxy = p.Value
		case "username":
			gw.Username = p.Value
		case "password":
			password = p.Value
			gw.HasPassword = p.Value != ""
		case "register":
			gw.Register = strings.EqualFold(p.Value, "true")
		case "register-transport":
			gw.RegisterTransport = p.Value
		case "expire-seconds":
			gw.ExpireSeconds = p.Value
		case "ping":
			gw.Ping = p.Value
		case "caller-id-in-from":
			gw.CallerIDInFrom = strings.EqualFold(p.Value, "true")
		case "context":
			gw.Context = p.Value
		}
	}
	return gw, password, nil
}

func (s *ConfigStore) ListGateways() ([]GatewaySummary, error) {
	profiles := []string{"internal", "internal-ipv6"}
	// Also include any other subdirectory under sip_profiles/.
	seen := map[string]bool{"internal": true, "internal-ipv6": true}
	if entries, err := os.ReadDir(filepath.Join(s.root, "sip_profiles")); err == nil {
		for _, e := range entries {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !seen[e.Name()] {
				profiles = append(profiles, e.Name())
				seen[e.Name()] = true
			}
		}
	}
	out := []GatewaySummary{}
	for _, prof := range profiles {
		dir := filepath.Join(s.root, "sip_profiles", prof)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".xml") || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			gw, _, err := parseGatewayFile(prof, filepath.Join(dir, e.Name()))
			if err != nil || gw.Name == "" {
				continue
			}
			out = append(out, gw)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Profile != out[j].Profile {
			return out[i].Profile < out[j].Profile
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func (s *ConfigStore) UpsertGateway(req GatewayRequest) (GatewaySummary, bool, error) {
	req.Profile = strings.TrimSpace(req.Profile)
	req.Name = strings.TrimSpace(req.Name)
	if !reSafeProfile.MatchString(req.Profile) {
		return GatewaySummary{}, false, errors.New("invalid profile name")
	}
	if !reSafeID.MatchString(req.Name) {
		return GatewaySummary{}, false, errors.New("invalid gateway name")
	}
	if strings.TrimSpace(req.Realm) == "" {
		return GatewaySummary{}, false, errors.New("realm is required")
	}
	proxy := strings.TrimSpace(req.Proxy)
	if proxy == "" {
		proxy = strings.TrimSpace(req.Realm)
	}
	transport := strings.TrimSpace(req.RegisterTransport)
	if transport == "" {
		transport = "tls"
	}
	expire := strings.TrimSpace(req.ExpireSeconds)
	if expire == "" {
		expire = "300"
	}
	ping := strings.TrimSpace(req.Ping)
	if ping == "" {
		ping = "30"
	}
	ctxName := strings.TrimSpace(req.Context)
	if ctxName == "" {
		ctxName = "from_peer_trunk"
	}

	rel := fmt.Sprintf("sip_profiles/%s/%s.xml", req.Profile, req.Name)
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return GatewaySummary{}, false, err
	}

	existed := false
	existingPassword := ""
	if _, statErr := os.Stat(abs); statErr == nil {
		existed = true
		_, existingPassword, _ = parseGatewayFile(req.Profile, abs)
	}
	password := req.Password
	if password == "" && existed {
		password = existingPassword
	}
	if req.Register && password == "" {
		return GatewaySummary{}, false, errors.New("password is required when register=true")
	}

	params := []xmlParam{
		{Name: "realm", Value: strings.TrimSpace(req.Realm)},
		{Name: "proxy", Value: proxy},
		{Name: "username", Value: strings.TrimSpace(req.Username)},
		{Name: "password", Value: password},
		{Name: "register", Value: boolStr(req.Register)},
		{Name: "register-transport", Value: transport},
		{Name: "expire-seconds", Value: expire},
		{Name: "ping", Value: ping},
		{Name: "caller-id-in-from", Value: boolStr(req.CallerIDInFrom)},
		{Name: "context", Value: ctxName},
	}
	inc := xmlIncludeGateway{
		Gateway: xmlGateway{
			Name:   req.Name,
			Params: params,
		},
	}
	data, err := xml.MarshalIndent(inc, "", "  ")
	if err != nil {
		return GatewaySummary{}, false, err
	}
	data = append(data, '\n')
	if err := validateXML(data); err != nil {
		return GatewaySummary{}, false, err
	}
	if err := s.atomicWriteFile(cleanRel, abs, data, 0o640); err != nil {
		return GatewaySummary{}, false, err
	}
	gw, _, err := parseGatewayFile(req.Profile, abs)
	return gw, existed, err
}

func (s *ConfigStore) DeleteGateway(profile, name string) error {
	profile = strings.TrimSpace(profile)
	name = strings.TrimSpace(name)
	if !reSafeProfile.MatchString(profile) || !reSafeID.MatchString(name) {
		return errors.New("invalid profile or gateway name")
	}
	rel := fmt.Sprintf("sip_profiles/%s/%s.xml", profile, name)
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return err
	}
	if _, err := os.Stat(abs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.ErrNotExist
		}
		return err
	}
	if err := s.backupExisting(cleanRel, abs); err != nil {
		return fmt.Errorf("backup failed: %w", err)
	}
	return os.Remove(abs)
}

// --- Allowlisted XML Config Editor ---

func isAllowedConfigRel(rel string) bool {
	if !strings.HasSuffix(rel, ".xml") {
		return false
	}
	if rel == "vars.xml" || rel == "autoload_configs/acl.conf.xml" {
		return true
	}
	if strings.HasPrefix(rel, "dialplan/") || strings.HasPrefix(rel, "sip_profiles/") {
		// Limit depth to avoid wandering into unrelated deep directories.
		parts := strings.Split(rel, "/")
		return len(parts) <= 3
	}
	return false
}

type ConfigFileEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

func (s *ConfigStore) ListConfigs() ([]ConfigFileEntry, error) {
	items := []ConfigFileEntry{}
	addFile := func(rel string) {
		_, abs, err := s.safePath(rel)
		if err != nil {
			return
		}
		st, err := os.Stat(abs)
		if err != nil || st.IsDir() {
			return
		}
		items = append(items, ConfigFileEntry{
			Path:    rel,
			Size:    st.Size(),
			ModTime: st.ModTime().Format(time.RFC3339),
		})
	}

	addFile("vars.xml")
	addFile("autoload_configs/acl.conf.xml")

	for _, top := range []string{"dialplan", "sip_profiles"} {
		topAbs := filepath.Join(s.root, top)
		_ = filepath.WalkDir(topAbs, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && path != topAbs {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".xml") || strings.HasPrefix(d.Name(), ".") {
				return nil
			}
			rel, err := filepath.Rel(s.root, path)
			if err != nil {
				return nil
			}
			relSlash := filepath.ToSlash(rel)
			if isAllowedConfigRel(relSlash) {
				addFile(relSlash)
			}
			return nil
		})
	}

	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	return items, nil
}

func (s *ConfigStore) ReadConfig(rel string) (string, ConfigFileEntry, error) {
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return "", ConfigFileEntry{}, err
	}
	if !isAllowedConfigRel(cleanRel) {
		return "", ConfigFileEntry{}, errors.New("file is not in editable allowlist")
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", ConfigFileEntry{}, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", ConfigFileEntry{}, err
	}
	return string(data), ConfigFileEntry{
		Path:    cleanRel,
		Size:    st.Size(),
		ModTime: st.ModTime().Format(time.RFC3339),
	}, nil
}

func (s *ConfigStore) WriteConfig(rel string, content []byte) error {
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return err
	}
	if !isAllowedConfigRel(cleanRel) {
		return errors.New("file is not in editable allowlist")
	}
	if err := validateXML(content); err != nil {
		return err
	}
	return s.atomicWriteFile(cleanRel, abs, content, 0o640)
}

type BackupEntry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

func (s *ConfigStore) ListBackups(rel string) ([]BackupEntry, error) {
	cleanRel, _, err := s.safePath(rel)
	if err != nil {
		return nil, err
	}
	if !isAllowedConfigRel(cleanRel) {
		return nil, errors.New("file is not in editable allowlist")
	}
	bdir := filepath.Join(s.root, backupDirName)
	entries, err := os.ReadDir(bdir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []BackupEntry{}, nil
		}
		return nil, err
	}
	prefix := strings.ReplaceAll(cleanRel, "/", "__") + "."
	out := []BackupEntry{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".bak") {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, BackupEntry{
			Name:    e.Name(),
			Size:    st.Size(),
			ModTime: st.ModTime().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

func (s *ConfigStore) RestoreBackup(rel, backupName string) error {
	cleanRel, abs, err := s.safePath(rel)
	if err != nil {
		return err
	}
	if !isAllowedConfigRel(cleanRel) {
		return errors.New("file is not in editable allowlist")
	}
	backupName = filepath.Base(strings.TrimSpace(backupName))
	prefix := strings.ReplaceAll(cleanRel, "/", "__") + "."
	if !strings.HasPrefix(backupName, prefix) || !strings.HasSuffix(backupName, ".bak") {
		return errors.New("backup name does not match target file")
	}
	bpath := filepath.Join(s.root, backupDirName, backupName)
	data, err := os.ReadFile(bpath)
	if err != nil {
		return err
	}
	if err := validateXML(data); err != nil {
		return err
	}
	return s.atomicWriteFile(cleanRel, abs, data, 0o640)
}
