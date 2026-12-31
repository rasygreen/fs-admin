package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type App struct {
	fs          *FSClient
	store       *ConfigStore
	logPath     string
	listenAddr  string
	authEnabled bool
	services    []string
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func readJSONBodyLenient(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	return dec.Decode(dst)
}

func (a *App) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/overview", a.handleOverview)

	mux.HandleFunc("POST /api/actions/reloadxml", a.handleReloadXML)
	mux.HandleFunc("POST /api/actions/reloadacl", a.handleReloadACL)
	mux.HandleFunc("POST /api/actions/flush-reg", a.handleFlushReg)
	mux.HandleFunc("POST /api/actions/rescan", a.handleRescan)
	mux.HandleFunc("POST /api/actions/hangup", a.handleHangup)
	mux.HandleFunc("POST /api/actions/siptrace", a.handleSipTrace)
	mux.HandleFunc("POST /api/actions/fscli", a.handleFSCLI)

	mux.HandleFunc("GET /api/users", a.handleListUsers)
	mux.HandleFunc("POST /api/users", a.handleUpsertUser)
	mux.HandleFunc("DELETE /api/users/{id}", a.handleDeleteUser)

	mux.HandleFunc("GET /api/gateways", a.handleListGateways)
	mux.HandleFunc("POST /api/gateways", a.handleUpsertGateway)
	mux.HandleFunc("DELETE /api/gateways/{profile}/{name}", a.handleDeleteGateway)

	mux.HandleFunc("GET /api/configs", a.handleListConfigs)
	mux.HandleFunc("GET /api/configs/file", a.handleReadConfig)
	mux.HandleFunc("PUT /api/configs/file", a.handleWriteConfig)
	mux.HandleFunc("GET /api/configs/backups", a.handleListBackups)
	mux.HandleFunc("POST /api/configs/restore", a.handleRestoreBackup)

	mux.HandleFunc("GET /api/logs", a.handleLogs)
}

func (a *App) loadLiveSofia(r *http.Request) (FSStatus, []SofiaProfile, []SofiaGatewayState, []SofiaRegistration, []ChannelInfo, []string) {
	ctx := r.Context()
	warnings := []string{}

	var fsStatus FSStatus
	if raw, err := a.fs.Exec(ctx, "status"); err == nil {
		fsStatus = ParseFSStatus(raw)
	} else {
		warnings = append(warnings, "status: "+err.Error())
	}

	profiles := []SofiaProfile{}
	gateways := []SofiaGatewayState{}
	if raw, err := a.fs.Exec(ctx, "sofia status"); err == nil {
		profiles, gateways = ParseSofiaStatus(raw)
	} else {
		warnings = append(warnings, "sofia status: "+err.Error())
	}

	regs := []SofiaRegistration{}
	for _, p := range profiles {
		raw, err := a.fs.Exec(ctx, "sofia status profile "+p.Name+" reg")
		if err != nil {
			warnings = append(warnings, "reg "+p.Name+": "+err.Error())
			continue
		}
		regs = append(regs, ParseSofiaRegistrations(p.Name, raw)...)
	}

	channels, err := a.fs.GetChannels(ctx)
	if err != nil {
		warnings = append(warnings, "channels: "+err.Error())
		channels = []ChannelInfo{}
	}

	return fsStatus, profiles, gateways, regs, channels, warnings
}

func (a *App) defaultDomainWithFallback(regs []SofiaRegistration) string {
	if d := a.store.DetectDefaultDomain(); d != "" {
		return d
	}
	for _, r := range regs {
		if r.AuthRealm != "" {
			return r.AuthRealm
		}
		if _, domain, ok := strings.Cut(r.User, "@"); ok && domain != "" {
			return domain
		}
	}
	return ""
}

func (a *App) handleOverview(w http.ResponseWriter, r *http.Request) {
	fsStatus, profiles, gateways, regs, channels, warnings := a.loadLiveSofia(r)
	services := GetSystemdServices(r.Context(), a.services)
	tlsInfo := GetTLSCertInfo(filepath.Join(a.store.Root(), "tls"))
	defaultDomain := a.defaultDomainWithFallback(regs)

	writeJSON(w, http.StatusOK, map[string]any{
		"server_time":    time.Now().Format(time.RFC3339),
		"listen_addr":    a.listenAddr,
		"auth_enabled":   a.authEnabled,
		"default_domain": defaultDomain,
		"status":         fsStatus,
		"services":       services,
		"tls":            tlsInfo,
		"profiles":       profiles,
		"gateways":       gateways,
		"registrations":  regs,
		"channels":       channels,
		"warnings":       warnings,
	})
}

func (a *App) handleReloadXML(w http.ResponseWriter, r *http.Request) {
	out, err := a.fs.ReloadXML(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (a *App) handleReloadACL(w http.ResponseWriter, r *http.Request) {
	out, err := a.fs.ReloadACL(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (a *App) handleFlushReg(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Profile    string `json:"profile"`
		UserDomain string `json:"user_domain"`
	}
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	out, err := a.fs.FlushInboundReg(r.Context(), req.Profile, req.UserDomain)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (a *App) handleRescan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Profile string `json:"profile"`
	}
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	out, err := a.fs.RescanProfile(r.Context(), req.Profile)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (a *App) handleHangup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UUID string `json:"uuid"`
	}
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	out, err := a.fs.HangupChannel(r.Context(), req.UUID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (a *App) handleSipTrace(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	out, err := a.fs.SetSipTrace(r.Context(), req.Enabled)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled, "output": strings.TrimSpace(out)})
}

func (a *App) handleFSCLI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Command string `json:"command"`
	}
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	out, err := a.fs.RunSafeCommand(r.Context(), req.Command)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (a *App) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.store.ListUsers()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (a *App) flushUserAcrossProfiles(r *http.Request, id string) []string {
	msgs := []string{}
	raw, err := a.fs.Exec(r.Context(), "sofia status")
	if err != nil {
		return msgs
	}
	profiles, _ := ParseSofiaStatus(raw)
	regs := []SofiaRegistration{}
	for _, p := range profiles {
		if rr, err := a.fs.Exec(r.Context(), "sofia status profile "+p.Name+" reg"); err == nil {
			regs = append(regs, ParseSofiaRegistrations(p.Name, rr)...)
		}
	}
	domain := a.defaultDomainWithFallback(regs)
	for _, reg := range regs {
		u, d, _ := strings.Cut(reg.User, "@")
		if u == id {
			target := reg.User
			if d == "" && domain != "" {
				target = id + "@" + domain
			}
			if out, err := a.fs.FlushInboundReg(r.Context(), reg.Profile, target); err == nil {
				msgs = append(msgs, fmt.Sprintf("flushed %s on %s: %s", target, reg.Profile, strings.TrimSpace(out)))
			}
		}
	}
	return msgs
}

func (a *App) handleUpsertUser(w http.ResponseWriter, r *http.Request) {
	var req UserRequest
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	user, existed, err := a.store.UpsertUser(req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	notes := []string{}
	if out, err := a.fs.ReloadXML(r.Context()); err != nil {
		notes = append(notes, "reloadxml warning: "+err.Error())
	} else {
		notes = append(notes, "reloadxml: "+strings.TrimSpace(out))
	}
	if req.FlushReg {
		notes = append(notes, a.flushUserAcrossProfiles(r, user.ID)...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"user":    user,
		"updated": existed,
		"notes":   notes,
	})
}

func (a *App) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.store.DeleteUser(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	notes := []string{}
	if out, err := a.fs.ReloadXML(r.Context()); err != nil {
		notes = append(notes, "reloadxml warning: "+err.Error())
	} else {
		notes = append(notes, "reloadxml: "+strings.TrimSpace(out))
	}
	if r.URL.Query().Get("flush_reg") == "1" {
		notes = append(notes, a.flushUserAcrossProfiles(r, id)...)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id, "notes": notes})
}

func (a *App) handleListGateways(w http.ResponseWriter, r *http.Request) {
	gws, err := a.store.ListGateways()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	liveMap := map[string]SofiaGatewayState{}
	if raw, err := a.fs.Exec(r.Context(), "sofia status"); err == nil {
		_, live := ParseSofiaStatus(raw)
		for _, g := range live {
			liveMap[g.Profile+"::"+g.Name] = g
		}
	}
	for i := range gws {
		if lv, ok := liveMap[gws[i].Profile+"::"+gws[i].Name]; ok {
			gws[i].LiveState = lv.State
			gws[i].LiveData = lv.Data
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"gateways": gws})
}

func (a *App) handleUpsertGateway(w http.ResponseWriter, r *http.Request) {
	var req GatewayRequest
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	gw, existed, err := a.store.UpsertGateway(req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	notes := []string{}
	if existed {
		if out, err := a.fs.KillGateway(r.Context(), gw.Profile, gw.Name); err != nil {
			notes = append(notes, "killgw warning: "+err.Error())
		} else {
			notes = append(notes, "killgw: "+strings.TrimSpace(out))
		}
	}
	if out, err := a.fs.ReloadXML(r.Context()); err != nil {
		notes = append(notes, "reloadxml warning: "+err.Error())
	} else {
		notes = append(notes, "reloadxml: "+strings.TrimSpace(out))
	}
	if out, err := a.fs.RescanProfile(r.Context(), gw.Profile); err != nil {
		notes = append(notes, "rescan warning: "+err.Error())
	} else {
		notes = append(notes, "rescan: "+strings.TrimSpace(out))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "gateway": gw, "updated": existed, "notes": notes})
}

func (a *App) handleDeleteGateway(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	name := r.PathValue("name")
	notes := []string{}
	if out, err := a.fs.KillGateway(r.Context(), profile, name); err == nil {
		notes = append(notes, "killgw: "+strings.TrimSpace(out))
	}
	if err := a.store.DeleteGateway(profile, name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "gateway not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if out, err := a.fs.ReloadXML(r.Context()); err != nil {
		notes = append(notes, "reloadxml warning: "+err.Error())
	} else {
		notes = append(notes, "reloadxml: "+strings.TrimSpace(out))
	}
	if out, err := a.fs.RescanProfile(r.Context(), profile); err != nil {
		notes = append(notes, "rescan warning: "+err.Error())
	} else {
		notes = append(notes, "rescan: "+strings.TrimSpace(out))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": profile + "::" + name, "notes": notes})
}

func (a *App) handleListConfigs(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.ListConfigs()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": items})
}

func (a *App) handleReadConfig(w http.ResponseWriter, r *http.Request) {
	rel := r.URL.Query().Get("path")
	content, meta, err := a.store.ReadConfig(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "config file not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"meta": meta, "content": content})
}

func (a *App) handleWriteConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Content   string `json:"content"`
		ReloadXML bool   `json:"reload_xml"`
		ReloadACL bool   `json:"reload_acl"`
	}
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := a.store.WriteConfig(req.Path, []byte(req.Content)); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	notes := []string{}
	if req.ReloadXML {
		if out, err := a.fs.ReloadXML(r.Context()); err != nil {
			notes = append(notes, "reloadxml warning: "+err.Error())
		} else {
			notes = append(notes, "reloadxml: "+strings.TrimSpace(out))
		}
	}
	if req.ReloadACL {
		if out, err := a.fs.ReloadACL(r.Context()); err != nil {
			notes = append(notes, "reloadacl warning: "+err.Error())
		} else {
			notes = append(notes, "reloadacl: "+strings.TrimSpace(out))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": req.Path, "notes": notes})
}

func (a *App) handleListBackups(w http.ResponseWriter, r *http.Request) {
	rel := r.URL.Query().Get("path")
	items, err := a.store.ListBackups(rel)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": items})
}

func (a *App) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Backup    string `json:"backup"`
		ReloadXML bool   `json:"reload_xml"`
	}
	if err := readJSONBodyLenient(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := a.store.RestoreBackup(req.Path, req.Backup); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	notes := []string{}
	if req.ReloadXML {
		if out, err := a.fs.ReloadXML(r.Context()); err != nil {
			notes = append(notes, "reloadxml warning: "+err.Error())
		} else {
			notes = append(notes, "reloadxml: "+strings.TrimSpace(out))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": req.Path, "restored": req.Backup, "notes": notes})
}

func (a *App) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines := 200
	if n, err := strconv.Atoi(r.URL.Query().Get("lines")); err == nil && n > 0 {
		lines = n
	}
	q := r.URL.Query().Get("q")
	res, err := ReadLogTail(a.logPath, lines, q)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
