package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reSafeToken = regexp.MustCompile(`^[a-zA-Z0-9._@:+\-]+$`)
	reSafeUUID  = regexp.MustCompile(`^[a-fA-F0-9\-]{8,64}$`)
	reP2PMux    = regexp.MustCompile(`p2pmux=(\d+)`)
	reExpSecs   = regexp.MustCompile(`EXPSECS\((\d+)\)`)
	reIntFirst  = regexp.MustCompile(`(\d+)`)
)

type FSClient struct {
	cliPath string
	timeout time.Duration
}

func NewFSClient(cliPath string) *FSClient {
	return &FSClient{
		cliPath: cliPath,
		timeout: 8 * time.Second,
	}
}

func (c *FSClient) Exec(ctx context.Context, cmd string) (string, error) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return "", errors.New("empty fs_cli command")
	}
	if strings.ContainsAny(cmd, "\r\n") {
		return "", errors.New("command must be single line")
	}
	cctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	ecmd := exec.CommandContext(cctx, c.cliPath, "-x", cmd)
	var stdout, stderr bytes.Buffer
	ecmd.Stdout = &stdout
	ecmd.Stderr = &stderr
	err := ecmd.Run()
	out := strings.TrimSpace(stdout.String())
	if err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = out
		}
		if errMsg == "" {
			errMsg = err.Error()
		}
		return out, fmt.Errorf("fs_cli failed: %s", errMsg)
	}
	return stdout.String(), nil
}

type FSStatus struct {
	Uptime              string `json:"uptime"`
	Version             string `json:"version"`
	SessionsSinceStart  string `json:"sessions_since_start"`
	ActiveSessions      string `json:"active_sessions"`
	PeakSessions        string `json:"peak_sessions"`
	IdleCPU             string `json:"idle_cpu"`
	Raw                 string `json:"raw"`
}

func ParseFSStatus(raw string) FSStatus {
	st := FSStatus{Raw: strings.TrimSpace(raw)}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		l := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(l, "UP "):
			st.Uptime = strings.TrimSpace(strings.TrimPrefix(l, "UP "))
		case strings.HasPrefix(l, "FreeSWITCH ("):
			st.Version = l
		case strings.Contains(l, "session(s) since startup"):
			st.SessionsSinceStart = l
		case strings.Contains(l, "session(s) - peak"):
			parts := strings.SplitN(l, " - ", 2)
			if len(parts) == 2 {
				st.ActiveSessions = strings.TrimSpace(parts[0])
				st.PeakSessions = strings.TrimSpace(parts[1])
			} else {
				st.ActiveSessions = l
			}
		case strings.HasPrefix(l, "min idle cpu "):
			st.IdleCPU = strings.TrimSpace(strings.TrimPrefix(l, "min idle cpu "))
		}
	}
	return st
}

type SofiaProfile struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Data  string `json:"data"`
	State string `json:"state"`
}

type SofiaGatewayState struct {
	FullName string `json:"full_name"`
	Profile  string `json:"profile"`
	Name     string `json:"name"`
	Data     string `json:"data"`
	State    string `json:"state"`
}

func ParseSofiaStatus(raw string) ([]SofiaProfile, []SofiaGatewayState) {
	profiles := []SofiaProfile{}
	gateways := []SofiaGatewayState{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "=") || strings.HasPrefix(l, "Name") || strings.Contains(l, "profiles ") {
			continue
		}
		fields := strings.Split(l, "\t")
		cleaned := make([]string, 0, len(fields))
		for _, f := range fields {
			f = strings.TrimSpace(f)
			if f != "" {
				cleaned = append(cleaned, f)
			}
		}
		if len(cleaned) < 4 {
			continue
		}
		name, typ, data, state := cleaned[0], cleaned[1], cleaned[2], strings.Join(cleaned[3:], " ")
		if typ == "profile" {
			profiles = append(profiles, SofiaProfile{
				Name:  name,
				Type:  typ,
				Data:  data,
				State: state,
			})
		} else if typ == "gateway" {
			prof := ""
			gwName := name
			if idx := strings.Index(name, "::"); idx >= 0 {
				prof = name[:idx]
				gwName = name[idx+2:]
			}
			gateways = append(gateways, SofiaGatewayState{
				FullName: name,
				Profile:  prof,
				Name:     gwName,
				Data:     data,
				State:    state,
			})
		}
	}
	return profiles, gateways
}

type SofiaRegistration struct {
	Profile    string `json:"profile"`
	CallID     string `json:"call_id"`
	User       string `json:"user"`
	Contact    string `json:"contact"`
	Agent      string `json:"agent"`
	Status     string `json:"status"`
	ExpSecs    int    `json:"exp_secs"`
	PingStatus string `json:"ping_status"`
	PingTime   string `json:"ping_time"`
	IP         string `json:"ip"`
	Port       string `json:"port"`
	P2PMuxPort string `json:"p2pmux_port"`
	AuthUser   string `json:"auth_user"`
	AuthRealm  string `json:"auth_realm"`
}

func ParseSofiaRegistrations(profile, raw string) []SofiaRegistration {
	regs := []SofiaRegistration{}
	var cur *SofiaRegistration
	flush := func() {
		if cur != nil && (cur.User != "" || cur.CallID != "") {
			if m := reP2PMux.FindStringSubmatch(cur.Contact); len(m) == 2 {
				cur.P2PMuxPort = m[1]
			}
			if m := reExpSecs.FindStringSubmatch(cur.Status); len(m) == 2 {
				if n, err := strconv.Atoi(m[1]); err == nil {
					cur.ExpSecs = n
				}
			}
			cur.Profile = profile
			regs = append(regs, *cur)
		}
		cur = nil
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		l := strings.TrimSpace(line)
		if l == "" {
			flush()
			continue
		}
		if strings.HasPrefix(l, "=") || strings.HasPrefix(l, "Registrations:") || strings.HasPrefix(l, "Total items returned:") {
			continue
		}
		idx := strings.Index(l, ":")
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(l[:idx])
		val := strings.TrimSpace(l[idx+1:])
		if key == "Call-ID" {
			flush()
			cur = &SofiaRegistration{}
		}
		if cur == nil {
			continue
		}
		switch key {
		case "Call-ID":
			cur.CallID = val
		case "User":
			cur.User = val
		case "Contact":
			cur.Contact = val
		case "Agent":
			cur.Agent = val
		case "Status":
			cur.Status = val
		case "Ping-Status":
			cur.PingStatus = val
		case "Ping-Time":
			cur.PingTime = val
		case "IP":
			cur.IP = val
		case "Port":
			cur.Port = val
		case "Auth-User":
			cur.AuthUser = val
		case "Auth-Realm":
			cur.AuthRealm = val
		}
	}
	flush()
	return regs
}

type ChannelInfo struct {
	UUID        string `json:"uuid"`
	Direction   string `json:"direction"`
	Created     string `json:"created"`
	Name        string `json:"name"`
	State       string `json:"state"`
	CIDName     string `json:"cid_name"`
	CIDNum      string `json:"cid_num"`
	IPAddr      string `json:"ip_addr"`
	Dest        string `json:"dest"`
	Application string `json:"application"`
	ReadCodec   string `json:"read_codec"`
	WriteCodec  string `json:"write_codec"`
	CallState   string `json:"callstate"`
}

func (c *FSClient) GetChannels(ctx context.Context) ([]ChannelInfo, error) {
	raw, err := c.Exec(ctx, "show channels as json")
	if err != nil {
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []ChannelInfo{}, nil
	}
	var payload struct {
		RowCount int           `json:"row_count"`
		Rows     []ChannelInfo `json:"rows"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, fmt.Errorf("parse channels json: %w", err)
	}
	if payload.Rows == nil {
		return []ChannelInfo{}, nil
	}
	return payload.Rows, nil
}

func (c *FSClient) ReloadXML(ctx context.Context) (string, error) {
	return c.Exec(ctx, "reloadxml")
}

func (c *FSClient) ReloadACL(ctx context.Context) (string, error) {
	return c.Exec(ctx, "reloadacl")
}

func (c *FSClient) FlushInboundReg(ctx context.Context, profile, userAtDomain string) (string, error) {
	profile = strings.TrimSpace(profile)
	userAtDomain = strings.TrimSpace(userAtDomain)
	if !reSafeProfile.MatchString(profile) {
		return "", errors.New("invalid profile name")
	}
	if !reSafeToken.MatchString(userAtDomain) {
		return "", errors.New("invalid user@domain")
	}
	return c.Exec(ctx, fmt.Sprintf("sofia profile %s flush_inbound_reg %s", profile, userAtDomain))
}

func (c *FSClient) RescanProfile(ctx context.Context, profile string) (string, error) {
	profile = strings.TrimSpace(profile)
	if !reSafeProfile.MatchString(profile) {
		return "", errors.New("invalid profile name")
	}
	return c.Exec(ctx, fmt.Sprintf("sofia profile %s rescan", profile))
}

func (c *FSClient) KillGateway(ctx context.Context, profile, gwName string) (string, error) {
	profile = strings.TrimSpace(profile)
	gwName = strings.TrimSpace(gwName)
	if !reSafeProfile.MatchString(profile) {
		return "", errors.New("invalid profile name")
	}
	if !reSafeID.MatchString(gwName) {
		return "", errors.New("invalid gateway name")
	}
	return c.Exec(ctx, fmt.Sprintf("sofia profile %s killgw %s", profile, gwName))
}

func (c *FSClient) HangupChannel(ctx context.Context, uuid string) (string, error) {
	uuid = strings.TrimSpace(uuid)
	if !reSafeUUID.MatchString(uuid) {
		return "", errors.New("invalid channel uuid")
	}
	return c.Exec(ctx, fmt.Sprintf("uuid_kill %s", uuid))
}

func (c *FSClient) SetSipTrace(ctx context.Context, enabled bool) (string, error) {
	mode := "off"
	if enabled {
		mode = "on"
	}
	return c.Exec(ctx, fmt.Sprintf("sofia global siptrace %s", mode))
}

func (c *FSClient) RunSafeCommand(ctx context.Context, cmd string) (string, error) {
	trimmed := strings.TrimSpace(cmd)
	lower := strings.ToLower(trimmed)
	if lower == "shutdown" || strings.HasPrefix(lower, "fsctl shutdown") || strings.HasPrefix(lower, "fsctl crash") {
		return "", errors.New("destructive shutdown/crash commands are blocked in web console")
	}
	return c.Exec(ctx, trimmed)
}

type ServiceStatus struct {
	Name        string `json:"name"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Since       string `json:"since"`
}

func GetSystemdServices(ctx context.Context, names []string) []ServiceStatus {
	out := make([]ServiceStatus, 0, len(names))
	for _, name := range names {
		st := ServiceStatus{Name: name, ActiveState: "unknown", SubState: "unknown"}
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		cmd := exec.CommandContext(cctx, "systemctl", "show", name, "--property=ActiveState,SubState,ActiveEnterTimestamp", "--no-pager")
		raw, err := cmd.Output()
		cancel()
		if err != nil {
			out = append(out, st)
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "ActiveState":
				st.ActiveState = v
			case "SubState":
				st.SubState = v
			case "ActiveEnterTimestamp":
				st.Since = v
			}
		}
		out = append(out, st)
	}
	return out
}

type TLSCertInfo struct {
	Path      string   `json:"path"`
	Subject   string   `json:"subject"`
	DNSNames  []string `json:"dns_names"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	DaysLeft  int      `json:"days_left"`
	Error     string   `json:"error,omitempty"`
}

func GetTLSCertInfo(tlsDir string) TLSCertInfo {
	certPath := filepath.Join(tlsDir, "agent.pem")
	info := TLSCertInfo{Path: certPath, DNSNames: []string{}}
	data, err := os.ReadFile(certPath)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			info.Error = err.Error()
			return info
		}
		info.Subject = cert.Subject.CommonName
		if cert.DNSNames != nil {
			info.DNSNames = cert.DNSNames
		}
		info.NotBefore = cert.NotBefore.Format(time.RFC3339)
		info.NotAfter = cert.NotAfter.Format(time.RFC3339)
		info.DaysLeft = int(math.Floor(time.Until(cert.NotAfter).Hours() / 24))
		return info
	}
	info.Error = "no certificate block found in agent.pem"
	return info
}

type LogTailResult struct {
	Path       string   `json:"path"`
	Lines      []string `json:"lines"`
	TotalBytes int64    `json:"total_bytes"`
	ModTime    string   `json:"mod_time"`
	Truncated  bool     `json:"truncated"`
}

func ReadLogTail(logPath string, maxLines int, query string) (LogTailResult, error) {
	if maxLines <= 0 {
		maxLines = 200
	}
	if maxLines > 1000 {
		maxLines = 1000
	}
	res := LogTailResult{Path: logPath, Lines: []string{}}
	f, err := os.Open(logPath)
	if err != nil {
		return res, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return res, err
	}
	res.TotalBytes = st.Size()
	res.ModTime = st.ModTime().Format(time.RFC3339)

	const maxReadBytes = int64(512 * 1024)
	offset := int64(0)
	if st.Size() > maxReadBytes {
		offset = st.Size() - maxReadBytes
		res.Truncated = true
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return res, err
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxReadBytes))
	if err != nil {
		return res, err
	}
	text := strings.ReplaceAll(string(buf), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if offset > 0 && len(lines) > 1 {
		// Drop partial first line when we seeked mid-file.
		lines = lines[1:]
	}
	q := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(line), q) {
			continue
		}
		filtered = append(filtered, line)
	}
	if len(filtered) > maxLines {
		filtered = filtered[len(filtered)-maxLines:]
	}
	res.Lines = filtered
	return res, nil
}
