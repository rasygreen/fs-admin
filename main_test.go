package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsRFC1918OrLoopbackIPv4(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.5", true},
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"192.168.1.10", true},
		{"172.15.0.1", false},
		{"172.32.0.1", false},
		{"8.8.8.8", false},
		{"2001:db8::10", false},
		{"::1", false},
	}
	for _, tc := range cases {
		got := isRFC1918OrLoopbackIPv4(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("isRFC1918OrLoopbackIPv4(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestResolveListenAddrRejectsWildcard(t *testing.T) {
	if _, _, err := resolveListenAddr(":8132", "eth0", 8132); err == nil {
		t.Fatal("expected error for wildcard :8132")
	}
	netw, addr, err := resolveListenAddr("192.168.1.10:8132", "eth0", 8132)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if netw != "tcp4" || addr != "192.168.1.10:8132" {
		t.Fatalf("got (%s, %s), want (tcp4, 192.168.1.10:8132)", netw, addr)
	}
	t.Setenv("FS_ADMIN_PORT", "")
	if got := envOrDefaultInt("FS_ADMIN_PORT", 8132); got != 8132 {
		t.Fatalf("envOrDefaultInt default = %d, want 8132", got)
	}
}

func TestParseFSStatus(t *testing.T) {
	raw := `UP 0 years, 0 days, 22 hours, 59 minutes, 32 seconds, 599 milliseconds, 758 microseconds
FreeSWITCH (Version 1.11.5-release git 4bd5e80 2026-12-08 21:18:40Z 64bit) is ready
14 session(s) since startup
0 session(s) - peak 2, last 5min 0
0 session(s) per Sec out of max 30, peak 2, last 5min 0
1000 session(s) max
min idle cpu 0.00/91.27`
	st := ParseFSStatus(raw)
	if !strings.HasPrefix(st.Uptime, "0 years, 0 days, 22 hours") {
		t.Errorf("unexpected uptime: %q", st.Uptime)
	}
	if !strings.Contains(st.Version, "1.11.5-release") {
		t.Errorf("unexpected version: %q", st.Version)
	}
	if st.SessionsSinceStart != "14 session(s) since startup" {
		t.Errorf("unexpected sessions: %q", st.SessionsSinceStart)
	}
	if st.ActiveSessions != "0 session(s)" || st.PeakSessions != "peak 2, last 5min 0" {
		t.Errorf("unexpected active/peak: %q / %q", st.ActiveSessions, st.PeakSessions)
	}
	if st.IdleCPU != "0.00/91.27" {
		t.Errorf("unexpected idle cpu: %q", st.IdleCPU)
	}
}

func TestParseSofiaStatusAndRegistrations(t *testing.T) {
	statusRaw := `                     Name	   Type	                                      Data	State
=================================================================================================
            internal-ipv6	profile	  sip:mod_sofia@[2001:db8::10]:5061	RUNNING (0) (TLS)
                 internal	profile	        sip:mod_sofia@198.51.100.10:1177	RUNNING (0) (TLS)
         internal::peer_b	gateway	              sip:trunk@sip.b.example.com	REGED
=================================================================================================
2 profiles 0 aliases`
	profs, gws := ParseSofiaStatus(statusRaw)
	if len(profs) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(profs))
	}
	if profs[0].Name != "internal-ipv6" || profs[1].Name != "internal" {
		t.Errorf("unexpected profiles: %+v", profs)
	}
	if len(gws) != 1 || gws[0].Profile != "internal" || gws[0].Name != "peer_b" || gws[0].State != "REGED" {
		t.Errorf("unexpected gateways: %+v", gws)
	}

	regRaw := `
Registrations:
=================================================================================================
Call-ID:    	T8kZfZWh2~
User:       	1002@sip.example.com
Contact:    	"" <sip:1002@[2001:db8::2]:38596;p2pmux=49180;transport=tls>
Agent:      	LinphoneAndroid/6.2.12 (Z2121) LinphoneSDK/5.5.53
Status:     	Registered(TLS-NAT)(unknown) EXP(2026-12-31 22:19:50) EXPSECS(2072)
Ping-Status:	Reachable
Ping-Time:	329.37
Host:       	sip-server
IP:         	2001:db8::2
Port:       	38596
Auth-User:  	1002
Auth-Realm: 	sip.example.com
MWI-Account:	1002@sip.example.com

Call-ID:    	t3PwnBJdXH
User:       	1001@sip.example.com
Contact:    	"" <sip:1001@[2001:db8::3]:51312;p2pmux=49180;transport=tls>
Agent:      	LinphoneAndroid/6.2.12 (Redmi K50) LinphoneSDK/5.5.53
Status:     	Registered(TLS-NAT)(unknown) EXP(2026-12-31 22:28:17) EXPSECS(2579)
Ping-Status:	Reachable
Ping-Time:	413.13
IP:         	2001:db8::3
Port:       	51312
Auth-User:  	1001
Auth-Realm: 	sip.example.com
MWI-Account:	1001@sip.example.com

Total items returned: 2
=================================================================================================`
	regs := ParseSofiaRegistrations("internal-ipv6", regRaw)
	if len(regs) != 2 {
		t.Fatalf("expected 2 regs, got %d", len(regs))
	}
	if regs[0].User != "1002@sip.example.com" || regs[0].P2PMuxPort != "49180" || regs[0].ExpSecs != 2072 {
		t.Errorf("unexpected reg[0]: %+v", regs[0])
	}
	if regs[1].User != "1001@sip.example.com" || regs[1].PingTime != "413.13" {
		t.Errorf("unexpected reg[1]: %+v", regs[1])
	}
}

func TestConfigStoreUsersGatewaysAndBackups(t *testing.T) {
	tmp := t.TempDir()
	store := NewConfigStore(tmp)

	// Write vars.xml
	if err := store.WriteConfig("vars.xml", []byte(`<include><X-PRE-PROCESS cmd="set" data="domain=sip.example.com"/></include>`)); err != nil {
		t.Fatalf("WriteConfig vars.xml: %v", err)
	}
	if got := store.DetectDefaultDomain(); got != "sip.example.com" {
		t.Fatalf("DetectDefaultDomain = %q, want sip.example.com", got)
	}

	// Reject traversal & invalid XML
	if err := store.WriteConfig("../evil.xml", []byte(`<x/>`)); err == nil {
		t.Fatal("expected traversal rejection")
	}
	if err := store.WriteConfig("vars.xml", []byte(`<broken`)); err == nil {
		t.Fatal("expected invalid XML rejection")
	}

	// Create user
	u, existed, err := store.UpsertUser(UserRequest{
		ID:             "1001",
		Password:       "s3cr3t-pass",
		CallerIDName:   "Alice",
		CallerIDNumber: "1001",
		UserContext:    "default",
	})
	if err != nil || existed || !u.HasPassword {
		t.Fatalf("UpsertUser create failed: u=%+v existed=%v err=%v", u, existed, err)
	}

	// Edit user with empty password -> retain existing password
	u2, existed2, err := store.UpsertUser(UserRequest{
		ID:           "1001",
		Password:     "",
		CallerIDName: "Alice Updated",
	})
	if err != nil || !existed2 || !u2.HasPassword || u2.CallerIDName != "Alice Updated" {
		t.Fatalf("UpsertUser update failed: u=%+v existed=%v err=%v", u2, existed2, err)
	}
	_, keptPw, err := parseUserFile(filepath.Join(tmp, "directory/default/1001.xml"))
	if err != nil || keptPw != "s3cr3t-pass" {
		t.Fatalf("expected retained password, got %q err=%v", keptPw, err)
	}

	// Gateway CRUD
	gw, existedGW, err := store.UpsertGateway(GatewayRequest{
		Profile:           "internal",
		Name:              "peer_b",
		Realm:             "sip.b.example.com",
		Username:          "trunk_from_a",
		Password:          "gw-pass",
		Register:          true,
		RegisterTransport: "tls",
		Context:           "from_peer_trunk",
	})
	if err != nil || existedGW || !gw.HasPassword {
		t.Fatalf("UpsertGateway failed: gw=%+v err=%v", gw, err)
	}
	gws, err := store.ListGateways()
	if err != nil || len(gws) != 1 {
		t.Fatalf("ListGateways got %d err=%v", len(gws), err)
	}
	if err := store.DeleteGateway("internal", "peer_b"); err != nil {
		t.Fatalf("DeleteGateway: %v", err)
	}

	// Config backup & restore
	if err := store.WriteConfig("vars.xml", []byte(`<include><X-PRE-PROCESS cmd="set" data="domain=changed.example.com"/></include>`)); err != nil {
		t.Fatalf("WriteConfig overwrite: %v", err)
	}
	bks, err := store.ListBackups("vars.xml")
	if err != nil || len(bks) != 1 {
		t.Fatalf("expected 1 backup, got %d err=%v", len(bks), err)
	}
	if err := store.RestoreBackup("vars.xml", bks[0].Name); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if got := store.DetectDefaultDomain(); got != "sip.example.com" {
		t.Fatalf("after restore domain = %q, want sip.example.com", got)
	}
}

func TestHTTPAPIAndSecurityMiddleware(t *testing.T) {
	tmp := t.TempDir()
	// Create a dummy fs_cli that returns simple OK
	fakeCLI := filepath.Join(tmp, "fs_cli")
	if err := os.WriteFile(fakeCLI, []byte("#!/bin/sh\necho '+OK'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	app := &App{
		fs:          NewFSClient(fakeCLI),
		store:       NewConfigStore(tmp),
		logPath:     filepath.Join(tmp, "freeswitch.log"),
		listenAddr:  "127.0.0.1:8088",
		authEnabled: true,
		services:    []string{},
	}
	handler, err := newAppHandler(app, false, "secret-token")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Public IP blocked
	req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	req.RemoteAddr = "8.8.8.8:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public IP, got %d", rec.Code)
	}

	// 2. Missing token -> 401
	req = httptest.NewRequest(http.MethodGet, "/api/users", nil)
	req.RemoteAddr = "192.168.1.50:54321"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 3. Index HTML served
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.1.50:54321"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "FreeSWITCH") {
		t.Fatalf("expected index HTML 200, got %d", rec.Code)
	}

	// 4. Create user via API with valid token
	body, _ := json.Marshal(UserRequest{ID: "1003", Password: "pw", CallerIDName: "Bob"})
	req = httptest.NewRequest(http.MethodPost, "/api/users", bytes.NewReader(body))
	req.RemoteAddr = "192.168.1.50:54321"
	req.Header.Set("X-Admin-Token", "secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating user, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. List users does not leak password
	req = httptest.NewRequest(http.MethodGet, "/api/users", nil)
	req.RemoteAddr = "192.168.1.50:54321"
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"pw"`) {
		t.Fatalf("unexpected list response: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAuthRateLimiting(t *testing.T) {
	tmp := t.TempDir()
	app := &App{
		fs:          NewFSClient(filepath.Join(tmp, "fs_cli")),
		store:       NewConfigStore(tmp),
		logPath:     filepath.Join(tmp, "freeswitch.log"),
		listenAddr:  "127.0.0.1:8132",
		authEnabled: true,
		services:    []string{},
	}
	handler, err := newAppHandler(app, false, "real-secret")
	if err != nil {
		t.Fatal(err)
	}

	// Empty token should return 401 repeatedly without triggering 429.
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
		req.RemoteAddr = "192.168.1.60:11111"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("empty token attempt %d: got %d, want 401", i+1, rec.Code)
		}
	}

	// 3 wrong tokens followed by valid token resets counter.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
		req.RemoteAddr = "192.168.1.61:11111"
		req.Header.Set("X-Admin-Token", "wrong")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("reset test wrong %d: got %d, want 401", i+1, rec.Code)
		}
	}
	reqOK := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	reqOK.RemoteAddr = "192.168.1.61:11111"
	reqOK.Header.Set("X-Admin-Token", "real-secret")
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid token should reset counter: got %d", recOK.Code)
	}

	// 5 wrong tokens from same IP trigger 429 on 5th attempt and subsequent requests.
	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
		req.RemoteAddr = "192.168.1.62:22222"
		req.Header.Set("X-Admin-Token", "guess")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		want := http.StatusUnauthorized
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("attempt %d: got %d, want %d", i, rec.Code, want)
		}
		if i == 5 && rec.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429")
		}
	}

	// Different LAN IP with valid token is unaffected.
	reqOther := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	reqOther.RemoteAddr = "192.168.1.63:33333"
	reqOther.Header.Set("X-Admin-Token", "real-secret")
	recOther := httptest.NewRecorder()
	handler.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("other LAN IP got %d, want 200", recOther.Code)
	}
}

func TestInterconnectHooksAndXMLGeneration(t *testing.T) {
	tmp := t.TempDir()
	store := NewConfigStore(tmp)

	// Seed minimal dialplan/default.xml, dialplan/public.xml, sip_profiles/internal.xml
	if err := store.WriteConfig("dialplan/default.xml", []byte("<include>\n  <context name=\"default\">\n    <extension name=\"local\"><condition field=\"destination_number\" expression=\"^1001$\"/></extension>\n  </context>\n</include>\n")); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteConfig("dialplan/public.xml", []byte("<include><context name=\"public\"><X-PRE-PROCESS cmd=\"include\" data=\"public/*.xml\"/></context></include>\n")); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteConfig("sip_profiles/internal.xml", []byte("<profile name=\"internal\">\n  <settings>\n    <param name=\"force-register-domain\" value=\"sip.a.example.com\"/>\n  </settings>\n</profile>\n")); err != nil {
		t.Fatal(err)
	}

	// EnsureProfileGatewaysInclude is idempotent
	changed, err := store.EnsureProfileGatewaysInclude("internal")
	if err != nil || !changed {
		t.Fatalf("expected changed=true on first EnsureProfileGatewaysInclude, got %v err=%v", changed, err)
	}
	changed2, err := store.EnsureProfileGatewaysInclude("internal")
	if err != nil || changed2 {
		t.Fatalf("expected idempotent EnsureProfileGatewaysInclude, got %v err=%v", changed2, err)
	}

	cfg := InterconnectConfig{
		LocalDomain:   "",
		LocalExtRegex: `^(1\d{3})$`,
		GatewayRoutes: []GatewayRoute{
			{GatewayName: "peer_b", Profile: "internal", RemoteDomain: "sip.b.example.com", DestRegex: `^(\d+)$`, P2PMux: true, Enabled: true},
		},
		FederationPeers: []FederationPeer{
			{Domain: "sip.c.example.com", OutboundProfile: "internal", DestRegex: `^([a-zA-Z0-9_.+-]+)$`, AllowOutbound: true, AllowInbound: true, Enabled: true},
		},
	}
	if err := store.SaveInterconnectConfig(cfg); err != nil {
		t.Fatalf("SaveInterconnectConfig: %v", err)
	}
	sr, err := store.SyncInterconnectXML("")
	if err != nil {
		t.Fatalf("SyncInterconnectXML: %v", err)
	}
	if len(sr.FilesWritten) != 3 {
		t.Fatalf("expected 3 managed XML files written, got %v", sr.FilesWritten)
	}

	// Verify outbound hook appears before local extension in default.xml
	defContent, _, err := store.ReadConfig("dialplan/default.xml")
	if err != nil {
		t.Fatal(err)
	}
	hookIdx := strings.Index(defContent, "fs_admin_outbound/*.xml")
	localIdx := strings.Index(defContent, `name="local"`)
	if hookIdx < 0 || localIdx < 0 || hookIdx > localIdx {
		t.Fatalf("expected outbound hook before local extension: hookIdx=%d localIdx=%d", hookIdx, localIdx)
	}

	// Verify managed outbound XML contains both gateway and federation rules with escaped domains
	outXML, _, err := store.ReadConfig(outboundCrossServerFileRel)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateXML([]byte(outXML)); err != nil {
		t.Fatalf("outbound XML invalid: %v", err)
	}
	for _, want := range []string{`^sip\.b\.example\.com$`, `sofia/gateway/peer_b/$1`, `p2p_mux_no_sdp_rewrite=true`, `^sip\.c\.example\.com$`, `sofia/internal/sip:$1@${sip_req_host};transport=tls`, `nolocal:sip_h_X-Origin-Domain=sip.a.example.com`} {
		if !strings.Contains(outXML, want) {
			t.Errorf("outbound XML missing %q:\n%s", want, outXML)
		}
	}

	// Verify trunk inbound XML and federation inbound whitelist
	trunkXML, _, err := store.ReadConfig(trunkInboundFileRel)
	if err != nil || !strings.Contains(trunkXML, "trunk_adopt_p2p_token") || validateXML([]byte(trunkXML)) != nil {
		t.Fatalf("invalid trunk XML: err=%v\n%s", err, trunkXML)
	}
	fedXML, _, err := store.ReadConfig(publicFederationFileRel)
	if err != nil || !strings.Contains(fedXML, `^(sip\.c\.example\.com)$`) || validateXML([]byte(fedXML)) != nil {
		t.Fatalf("invalid federation XML: err=%v\n%s", err, fedXML)
	}
}

func TestInterconnectHTTPAPI(t *testing.T) {
	tmp := t.TempDir()
	fakeCLI := filepath.Join(tmp, "fs_cli")
	if err := os.WriteFile(fakeCLI, []byte("#!/bin/sh\necho '+OK'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(tmp)
	_ = store.WriteConfig("dialplan/default.xml", []byte("<include><context name=\"default\"></context></include>\n"))
	_ = store.WriteConfig("dialplan/public.xml", []byte("<include><context name=\"public\"><X-PRE-PROCESS cmd=\"include\" data=\"public/*.xml\"/></context></include>\n"))
	_ = store.WriteConfig("sip_profiles/internal.xml", []byte("<profile name=\"internal\"><settings><param name=\"force-register-domain\" value=\"sip.a.example.com\"/></settings></profile>\n"))

	app := &App{
		fs:          NewFSClient(fakeCLI),
		store:       store,
		logPath:     filepath.Join(tmp, "freeswitch.log"),
		listenAddr:  "127.0.0.1:8132",
		authEnabled: false,
		services:    []string{},
	}
	handler, err := newAppHandler(app, false, "")
	if err != nil {
		t.Fatal(err)
	}

	// Create gateway with auto_route=true & p2p_mux=true
	gwBody, _ := json.Marshal(GatewayRequest{
		Profile:           "internal",
		Name:              "peer_b",
		Realm:             "sip.b.example.com",
		Username:          "trunk_a",
		Password:          "pw123",
		Register:          true,
		RegisterTransport: "tls",
		AutoRoute:         true,
		P2PMux:            true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/gateways", bytes.NewReader(gwBody))
	req.RemoteAddr = "192.168.1.50:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/gateways got %d: %s", rec.Code, rec.Body.String())
	}

	// Create federation peer
	fedBody, _ := json.Marshal(FederationPeer{
		Domain:          "sip.c.example.com",
		OutboundProfile: "internal",
		AllowOutbound:   true,
		AllowInbound:    true,
		Enabled:         true,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/interconnect/federation", bytes.NewReader(fedBody))
	req.RemoteAddr = "192.168.1.50:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/interconnect/federation got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify GET /api/interconnect reflects both
	req = httptest.NewRequest(http.MethodGet, "/api/interconnect", nil)
	req.RemoteAddr = "192.168.1.50:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "peer_b") || !strings.Contains(rec.Body.String(), "sip.c.example.com") {
		t.Fatalf("GET /api/interconnect unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// Delete federation peer
	req = httptest.NewRequest(http.MethodDelete, "/api/interconnect/federation/sip.c.example.com", nil)
	req.RemoteAddr = "192.168.1.50:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE federation got %d: %s", rec.Code, rec.Body.String())
	}
}
