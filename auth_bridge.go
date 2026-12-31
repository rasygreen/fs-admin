package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemoryKB = 32 * 1024
	argonTime     = 2
	argonThreads  = 2
	argonKeyLen   = 32
	argonSaltLen  = 16
	totpPeriodSec = 30
)

func HashPasswordArgon2id(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemoryKB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum),
	), nil
}

func VerifyPasswordArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) < 16 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", strconv.Itoa(totpPeriodSec))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func computeTOTPCode(secret string, step int64) (string, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return "", err
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]&0xff) << 16) |
		(int(sum[offset+2]&0xff) << 8) |
		int(sum[offset+3]&0xff)
	return fmt.Sprintf("%06d", bin%1000000), nil
}

func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (bool, int64) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false, 0
	}
	curStep := now.Unix() / totpPeriodSec
	for _, delta := range []int64{0, -1, 1} {
		step := curStep + delta
		if step <= lastStep {
			continue
		}
		want, err := computeTOTPCode(secret, step)
		if err != nil {
			return false, 0
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true, step
		}
	}
	return false, 0
}

type PortalUser struct {
	ID                string `json:"id"`
	PasswordHash      string `json:"password_hash,omitempty"`
	TOTPEnabled       bool   `json:"totp_enabled"`
	TOTPSecret        string `json:"totp_secret,omitempty"`
	PendingTOTPSecret string `json:"pending_totp_secret,omitempty"`
	LastTOTPStep      int64  `json:"last_totp_step,omitempty"`
	SIPRotatedAt      string `json:"sip_rotated_at,omitempty"`
	UpdatedAt         string `json:"updated_at,omitempty"`
	Disabled          bool   `json:"disabled"`
}

type PortalUserStatus struct {
	ID           string `json:"id"`
	AuthEnabled  bool   `json:"auth_enabled"`
	TOTPEnabled  bool   `json:"totp_enabled"`
	Disabled     bool   `json:"disabled"`
	SIPRotatedAt string `json:"sip_rotated_at,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

var (
	ErrAuthInvalid    = errors.New("invalid username or password")
	ErrAuthDisabled   = errors.New("account disabled")
	ErrTOTPRequired   = errors.New("totp required")
	ErrTOTPInvalid    = errors.New("invalid totp code")
	ErrAuthNotEnabled = errors.New("modern auth password not configured")
)

type AuthStore struct {
	mu    sync.Mutex
	path  string
	users map[string]*PortalUser
	now   func() time.Time
}

func NewAuthStore(path string) *AuthStore {
	s := &AuthStore{
		path:  filepath.Clean(path),
		users: make(map[string]*PortalUser),
		now:   time.Now,
	}
	_ = s.loadLocked()
	return s
}

func (s *AuthStore) loadLocked() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var payload struct {
		Users map[string]*PortalUser `json:"users"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return err
	}
	if payload.Users != nil {
		s.users = payload.Users
	}
	return nil
}

func (s *AuthStore) saveLocked() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(map[string]any{"users": s.users}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".portal-users-*.tmp")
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
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *AuthStore) StatusMap() map[string]PortalUserStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]PortalUserStatus, len(s.users))
	for id, u := range s.users {
		out[id] = PortalUserStatus{
			ID:           id,
			AuthEnabled:  u.PasswordHash != "",
			TOTPEnabled:  u.TOTPEnabled,
			Disabled:     u.Disabled,
			SIPRotatedAt: u.SIPRotatedAt,
			UpdatedAt:    u.UpdatedAt,
		}
	}
	return out
}

func (s *AuthStore) ensureLocked(id string) *PortalUser {
	u, ok := s.users[id]
	if !ok {
		u = &PortalUser{ID: id}
		s.users[id] = u
	}
	return u
}

func (s *AuthStore) SetPassword(id, plainPassword string) error {
	if !reSafeID.MatchString(id) {
		return errors.New("invalid user id")
	}
	hash, err := HashPasswordArgon2id(plainPassword)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.ensureLocked(id)
	u.PasswordHash = hash
	u.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

func (s *AuthStore) SetDisabled(id string, disabled bool) error {
	if !reSafeID.MatchString(id) {
		return errors.New("invalid user id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.ensureLocked(id)
	u.Disabled = disabled
	u.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

func (s *AuthStore) ResetTOTP(id string) error {
	if !reSafeID.MatchString(id) {
		return errors.New("invalid user id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return nil
	}
	u.TOTPEnabled = false
	u.TOTPSecret = ""
	u.PendingTOTPSecret = ""
	u.LastTOTPStep = 0
	u.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

func (s *AuthStore) MarkSIPRotated(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.ensureLocked(id)
	ts := s.now().UTC().Format(time.RFC3339)
	u.SIPRotatedAt = ts
	u.UpdatedAt = ts
	_ = s.saveLocked()
}

func (s *AuthStore) verifyLocked(id, password, totp string, requireTOTP bool) (*PortalUser, error) {
	u, ok := s.users[id]
	if !ok || u.PasswordHash == "" {
		return nil, ErrAuthNotEnabled
	}
	if u.Disabled {
		return nil, ErrAuthDisabled
	}
	if !VerifyPasswordArgon2id(password, u.PasswordHash) {
		return nil, ErrAuthInvalid
	}
	if requireTOTP && u.TOTPEnabled {
		if strings.TrimSpace(totp) == "" {
			return nil, ErrTOTPRequired
		}
		ok, step := VerifyTOTP(u.TOTPSecret, totp, s.now(), u.LastTOTPStep)
		if !ok {
			return nil, ErrTOTPInvalid
		}
		u.LastTOTPStep = step
		_ = s.saveLocked()
	}
	return u, nil
}

func (s *AuthStore) Authenticate(id, password, totp string) (PortalUserStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.verifyLocked(id, password, totp, true)
	if err != nil {
		return PortalUserStatus{}, err
	}
	return PortalUserStatus{
		ID:           u.ID,
		AuthEnabled:  u.PasswordHash != "",
		TOTPEnabled:  u.TOTPEnabled,
		Disabled:     u.Disabled,
		SIPRotatedAt: u.SIPRotatedAt,
		UpdatedAt:    u.UpdatedAt,
	}, nil
}

func (s *AuthStore) ChangePassword(id, oldPassword, newPassword, totp string) error {
	if len(newPassword) < 8 {
		return errors.New("new password must be at least 8 characters")
	}
	newHash, err := HashPasswordArgon2id(newPassword)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.verifyLocked(id, oldPassword, totp, true)
	if err != nil {
		return err
	}
	u.PasswordHash = newHash
	u.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

func (s *AuthStore) BeginTOTPSetup(id, issuer, password string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.verifyLocked(id, password, "", false)
	if err != nil {
		return "", "", err
	}
	if u.TOTPEnabled {
		return "", "", errors.New("2FA already enabled")
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return "", "", err
	}
	u.PendingTOTPSecret = secret
	u.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	if err := s.saveLocked(); err != nil {
		return "", "", err
	}
	if issuer == "" {
		issuer = "SIP"
	}
	return secret, BuildOTPAuthURI(issuer, id, secret), nil
}

func (s *AuthStore) ConfirmTOTPSetup(id, password, totp string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.verifyLocked(id, password, "", false)
	if err != nil {
		return err
	}
	if u.PendingTOTPSecret == "" {
		return errors.New("no pending 2FA setup")
	}
	ok, step := VerifyTOTP(u.PendingTOTPSecret, totp, s.now(), 0)
	if !ok {
		return ErrTOTPInvalid
	}
	u.TOTPSecret = u.PendingTOTPSecret
	u.PendingTOTPSecret = ""
	u.TOTPEnabled = true
	u.LastTOTPStep = step
	u.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

func (s *AuthStore) DisableTOTP(id, password, totp string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.verifyLocked(id, password, totp, true)
	if err != nil {
		return err
	}
	u.TOTPEnabled = false
	u.TOTPSecret = ""
	u.PendingTOTPSecret = ""
	u.LastTOTPStep = 0
	u.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

// --- Unix Socket Auth Bridge ---

func chgrpBestEffort(path, groupName string) {
	g, err := user.LookupGroup(groupName)
	if err != nil {
		return
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return
	}
	_ = os.Chown(path, -1, gid)
}

func StartAuthBridgeSocket(sockPath string, handler http.Handler) (*http.Server, net.Listener, error) {
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, nil, err
	}
	chgrpBestEffort(dir, "freeswitch")
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(sockPath, 0o660); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	chgrpBestEffort(sockPath, "freeswitch")

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	go func() {
		log.Printf("fs-admin SIP auth bridge listening on unix:%s", sockPath)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("auth bridge server error: %v", err)
		}
	}()
	return srv, ln, nil
}

func (a *App) newAuthBridgeHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/sip-auth", a.handleSIPAuthBridge)
	return mux
}

func (a *App) userExistsInDirectory(id string) bool {
	if !reSafeID.MatchString(id) {
		return false
	}
	_, abs, err := a.store.safePath("directory/default/" + id + ".xml")
	if err != nil {
		return false
	}
	_, err = os.Stat(abs)
	return err == nil
}

func (a *App) writeAuthBridgeErr(w http.ResponseWriter, code int, msg string, extra map[string]any) {
	resp := map[string]any{"ok": false, "error": msg}
	for k, v := range extra {
		resp[k] = v
	}
	writeJSON(w, code, resp)
}

func (a *App) handleSIPAuthBridge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action      string `json:"action"`
		User        string `json:"user"`
		Password    string `json:"password"`
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
		TOTP        string `json:"totp"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		a.writeAuthBridgeErr(w, http.StatusBadRequest, "invalid json payload", nil)
		return
	}

	req.Action = strings.TrimSpace(req.Action)
	req.User = strings.TrimSpace(req.User)
	if !reSafeID.MatchString(req.User) {
		a.writeAuthBridgeErr(w, http.StatusBadRequest, "invalid user", nil)
		return
	}

	clientIP := strings.TrimSpace(r.Header.Get("X-Client-IP"))
	ipKey := "ip:" + clientIP
	userKey := "user:" + req.User
	if a.sipLimiter != nil {
		if clientIP != "" {
			if blocked, retry := a.sipLimiter.Check(ipKey); blocked {
				a.writeAuthBridgeErr(w, http.StatusTooManyRequests, "尝试次数过多，请稍后重试", map[string]any{"retry_after": retry})
				return
			}
		}
		if blocked, retry := a.sipLimiter.Check(userKey); blocked {
			a.writeAuthBridgeErr(w, http.StatusTooManyRequests, "账号已临时锁定，请稍后重试", map[string]any{"retry_after": retry})
			return
		}
	}

	if !a.userExistsInDirectory(req.User) {
		a.recordSIPAuthFail(ipKey, userKey)
		a.writeAuthBridgeErr(w, http.StatusForbidden, "用户名或密码错误", nil)
		return
	}

	domain := strings.TrimSpace(r.Header.Get("X-SIP-Domain"))
	if cfg, err := a.store.LoadInterconnectConfig(); err == nil {
		if d := a.effectiveInterconnectDomain(cfg); d != "" {
			domain = d
		}
	}
	if domain == "" {
		domain = a.defaultDomainWithFallback(nil)
	}

	handleErr := func(err error) {
		switch {
		case errors.Is(err, ErrTOTPRequired):
			a.writeAuthBridgeErr(w, http.StatusUnauthorized, "请输入 6 位两步验证码", map[string]any{"totp_required": true})
		case errors.Is(err, ErrAuthInvalid), errors.Is(err, ErrTOTPInvalid), errors.Is(err, ErrAuthDisabled), errors.Is(err, ErrAuthNotEnabled):
			if locked, retry := a.recordSIPAuthFail(ipKey, userKey); locked {
				a.writeAuthBridgeErr(w, http.StatusTooManyRequests, "尝试次数过多，请稍后重试", map[string]any{"retry_after": retry})
				return
			}
			msg := "用户名或密码错误"
			if errors.Is(err, ErrTOTPInvalid) {
				msg = "两步验证码错误"
			} else if errors.Is(err, ErrAuthDisabled) {
				msg = "账号已被停用"
			} else if errors.Is(err, ErrAuthNotEnabled) {
				msg = "该分机尚未设置现代登录密码，请联系管理员在管理台设置"
			}
			a.writeAuthBridgeErr(w, http.StatusForbidden, msg, nil)
		default:
			a.writeAuthBridgeErr(w, http.StatusBadRequest, err.Error(), nil)
		}
	}

	rotateAndRespond := func(totpEnabled bool) {
		if domain == "" {
			a.writeAuthBridgeErr(w, http.StatusInternalServerError, "server SIP domain not configured", nil)
			return
		}
		secret, err := a.store.RotateUserSIPSecret(req.User, domain)
		if err != nil {
			a.writeAuthBridgeErr(w, http.StatusInternalServerError, "failed to rotate SIP secret", nil)
			return
		}
		a.auth.MarkSIPRotated(req.User)
		_, _ = a.fs.ReloadXML(r.Context())
		_ = a.flushUserAcrossProfiles(r, req.User)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"sip_user":     req.User,
			"sip_domain":   domain,
			"sip_secret":   secret,
			"totp_enabled": totpEnabled,
		})
	}

	switch req.Action {
	case "login":
		st, err := a.auth.Authenticate(req.User, req.Password, req.TOTP)
		if err != nil {
			handleErr(err)
			return
		}
		a.resetSIPAuthFail(ipKey, userKey)
		rotateAndRespond(st.TOTPEnabled)

	case "account_info":
		st, err := a.auth.Authenticate(req.User, req.Password, req.TOTP)
		if err != nil {
			handleErr(err)
			return
		}
		a.resetSIPAuthFail(ipKey, userKey)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"user":           st.ID,
			"totp_enabled":   st.TOTPEnabled,
			"sip_rotated_at": st.SIPRotatedAt,
		})

	case "change_password":
		if err := a.auth.ChangePassword(req.User, req.OldPassword, req.NewPassword, req.TOTP); err != nil {
			handleErr(err)
			return
		}
		a.resetSIPAuthFail(ipKey, userKey)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case "rotate_sip_key":
		st, err := a.auth.Authenticate(req.User, req.Password, req.TOTP)
		if err != nil {
			handleErr(err)
			return
		}
		a.resetSIPAuthFail(ipKey, userKey)
		rotateAndRespond(st.TOTPEnabled)

	case "totp_setup":
		secret, uri, err := a.auth.BeginTOTPSetup(req.User, domain, req.Password)
		if err != nil {
			handleErr(err)
			return
		}
		a.resetSIPAuthFail(ipKey, userKey)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"secret":      secret,
			"otpauth_uri": uri,
		})

	case "totp_confirm":
		if err := a.auth.ConfirmTOTPSetup(req.User, req.Password, req.TOTP); err != nil {
			handleErr(err)
			return
		}
		a.resetSIPAuthFail(ipKey, userKey)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": true})

	case "totp_disable":
		if err := a.auth.DisableTOTP(req.User, req.Password, req.TOTP); err != nil {
			handleErr(err)
			return
		}
		a.resetSIPAuthFail(ipKey, userKey)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": false})

	default:
		a.writeAuthBridgeErr(w, http.StatusBadRequest, "unknown action", nil)
	}
}

func (a *App) recordSIPAuthFail(ipKey, userKey string) (bool, int) {
	if a.sipLimiter == nil {
		return false, 0
	}
	locked := false
	retry := 0
	if ipKey != "ip:" {
		if l, r := a.sipLimiter.RecordFailure(ipKey); l {
			locked = true
			retry = r
		}
	}
	if l, r := a.sipLimiter.RecordFailure(userKey); l && r > retry {
		locked = true
		retry = r
	}
	return locked, retry
}

func (a *App) resetSIPAuthFail(ipKey, userKey string) {
	if a.sipLimiter == nil {
		return
	}
	if ipKey != "ip:" {
		a.sipLimiter.Reset(ipKey)
	}
	a.sipLimiter.Reset(userKey)
}

func shutdownServerQuietly(srv *http.Server) {
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
