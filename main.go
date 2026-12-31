package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/*
var webFS embed.FS

func isRFC1918OrLoopbackIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 127 {
		return true
	}
	if v4[0] == 10 {
		return true
	}
	if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
		return true
	}
	if v4[0] == 192 && v4[1] == 168 {
		return true
	}
	return false
}

func isPrivateIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil || v4.IsLoopback() {
		return false
	}
	return isRFC1918OrLoopbackIPv4(v4)
}

func detectLANIPv4(preferredIface string) string {
	if preferredIface != "" {
		if iface, err := net.InterfaceByName(preferredIface); err == nil && (iface.Flags&net.FlagUp) != 0 {
			if ip := firstPrivateIPv4OnInterface(iface); ip != "" {
				return ip
			}
		}
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for i := range ifaces {
			iface := ifaces[i]
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			if ip := firstPrivateIPv4OnInterface(&iface); ip != "" {
				return ip
			}
		}
	}
	return "127.0.0.1"
}

func firstPrivateIPv4OnInterface(iface *net.Interface) string {
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if isPrivateIPv4(ip) {
			return ip.To4().String()
		}
	}
	return ""
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envOrDefaultInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func hostnameOnly(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hostport, "[]")
}

func isAllowedOrigin(originHeader, reqHost string) bool {
	u, err := url.Parse(originHeader)
	if err != nil || u.Host == "" {
		return false
	}
	origHost := strings.ToLower(hostnameOnly(u.Host))
	reqHostname := strings.ToLower(hostnameOnly(reqHost))
	if origHost == reqHostname {
		return true
	}
	if origHost == "localhost" {
		return true
	}
	if ip := net.ParseIP(origHost); ip != nil && isRFC1918OrLoopbackIPv4(ip) {
		return true
	}
	return false
}

func extractRemoteIP(remoteAddr string) net.IP {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}

const (
	authFailWindow   = 5 * time.Minute
	authMaxFailures  = 5
	authLockDuration = 60 * time.Second
)

type authAttempt struct {
	failures    int
	firstFail   time.Time
	lockedUntil time.Time
}

type authRateLimiter struct {
	mu       sync.Mutex
	attempts map[string]*authAttempt
	now      func() time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{
		attempts: make(map[string]*authAttempt),
		now:      time.Now,
	}
}

func (l *authRateLimiter) Check(ip string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.attempts[ip]
	if !ok {
		return false, 0
	}
	now := l.now()
	if !a.lockedUntil.IsZero() && now.Before(a.lockedUntil) {
		secs := int(a.lockedUntil.Sub(now).Seconds()) + 1
		if secs < 1 {
			secs = 1
		}
		return true, secs
	}
	if !a.lockedUntil.IsZero() && !now.Before(a.lockedUntil) {
		delete(l.attempts, ip)
	}
	return false, 0
}

func (l *authRateLimiter) RecordFailure(ip string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.attempts) > 256 {
		for k, v := range l.attempts {
			if (!v.lockedUntil.IsZero() && now.After(v.lockedUntil)) || now.Sub(v.firstFail) > authFailWindow {
				delete(l.attempts, k)
			}
		}
	}
	a, ok := l.attempts[ip]
	if !ok || now.Sub(a.firstFail) > authFailWindow {
		a = &authAttempt{firstFail: now}
		l.attempts[ip] = a
	}
	a.failures++
	if a.failures >= authMaxFailures {
		a.lockedUntil = now.Add(authLockDuration)
		secs := int(authLockDuration.Seconds())
		return true, secs
	}
	return false, 0
}

func (l *authRateLimiter) Reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, ip)
}

func securityMiddleware(allowAnyIP bool, token string, next http.Handler) http.Handler {
	tokenBytes := []byte(token)
	limiter := newAuthRateLimiter()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowAnyIP {
			ip := extractRemoteIP(r.RemoteAddr)
			if !isRFC1918OrLoopbackIPv4(ip) {
				http.Error(w, "forbidden: LAN IPv4 access only", http.StatusForbidden)
				return
			}
		}

		// Basic security headers.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")

		// Anti-CSRF / DNS-rebinding check for state-changing requests.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" {
				if !isAllowedOrigin(origin, r.Host) {
					http.Error(w, "forbidden: origin mismatch", http.StatusForbidden)
					return
				}
			}
		}

		// Optional token authentication on /api/* endpoints with brute-force protection.
		if len(tokenBytes) > 0 && strings.HasPrefix(r.URL.Path, "/api/") {
			clientIP := ""
			if ip := extractRemoteIP(r.RemoteAddr); ip != nil {
				clientIP = ip.String()
			}
			if clientIP != "" {
				if blocked, retryAfter := limiter.Check(clientIP); blocked {
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = fmt.Fprintf(w, `{"error":"too many failed login attempts, please retry later","retry_after":%d}`, retryAfter)
					return
				}
			}

			provided := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
			if provided == "" {
				auth := r.Header.Get("Authorization")
				if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
					provided = strings.TrimSpace(auth[7:])
				}
			}
			if subtle.ConstantTimeCompare([]byte(provided), tokenBytes) != 1 {
				if provided != "" && clientIP != "" {
					if locked, retryAfter := limiter.RecordFailure(clientIP); locked {
						w.Header().Set("Content-Type", "application/json; charset=utf-8")
						w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
						w.WriteHeader(http.StatusTooManyRequests)
						_, _ = fmt.Fprintf(w, `{"error":"too many failed login attempts, please retry later","retry_after":%d}`, retryAfter)
						return
					}
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized: invalid or missing admin token"}`))
				return
			}
			if clientIP != "" {
				limiter.Reset(clientIP)
			}
		}

		next.ServeHTTP(w, r)
	})
}

func resolveListenAddr(listenFlag, iface string, port int) (string, string, error) {
	addr := strings.TrimSpace(listenFlag)
	if addr == "" {
		ip := detectLANIPv4(iface)
		addr = net.JoinHostPort(ip, strconv.Itoa(port))
	}
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if host == "" {
		return "", "", errors.New("refusing wildcard listen address without explicit IP; specify an IPv4 address")
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	network := "tcp4"
	if ip != nil && ip.To4() == nil {
		network = "tcp6"
	}
	return network, net.JoinHostPort(strings.Trim(host, "[]"), p), nil
}

func newAppHandler(app *App, allowAnyIP bool, token string) (http.Handler, error) {
	mux := http.NewServeMux()
	app.registerRoutes(mux)

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(sub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, http.StatusNotFound, "api endpoint not found")
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			data, err := fs.ReadFile(sub, "index.html")
			if err != nil {
				http.Error(w, "index.html missing", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(data)
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	return securityMiddleware(allowAnyIP, token, mux), nil
}

func main() {
	var (
		listenFlag = flag.String("listen", envOrDefault("FS_ADMIN_LISTEN", ""), "explicit ip:port to listen on (empty = auto-detect LAN IPv4 on -iface)")
		iface      = flag.String("iface", envOrDefault("FS_ADMIN_IFACE", "eth0"), "network interface used to auto-detect private IPv4")
		port       = flag.Int("port", envOrDefaultInt("FS_ADMIN_PORT", 8132), "port when -listen is empty")
		fsConf     = flag.String("fs-conf", envOrDefault("FS_ADMIN_CONF", "/usr/local/freeswitch/etc/freeswitch"), "FreeSWITCH config directory")
		fsCLI      = flag.String("fs-cli", envOrDefault("FS_ADMIN_CLI", "/usr/local/freeswitch/bin/fs_cli"), "path to fs_cli binary")
		fsLog      = flag.String("fs-log", envOrDefault("FS_ADMIN_LOG", "/usr/local/freeswitch/var/log/freeswitch/freeswitch.log"), "path to FreeSWITCH log file")
		token      = flag.String("token", envOrDefault("FS_ADMIN_TOKEN", ""), "optional admin token required for /api/*")
		allowAnyIP = flag.Bool("allow-any-ip", false, "disable RFC1918/loopback source IP restriction")
		authStore  = flag.String("auth-store", envOrDefault("FS_ADMIN_AUTH_STORE", "/var/lib/fs-admin/portal-users.json"), "modern user auth store (Argon2id + TOTP)")
		authSock   = flag.String("auth-sock", envOrDefault("FS_ADMIN_AUTH_SOCK", "/run/fs-admin/auth.sock"), "Unix socket path for FreeSWITCH SIP-TLS auth bridge")
	)
	flag.Parse()

	network, listenAddr, err := resolveListenAddr(*listenFlag, *iface, *port)
	if err != nil {
		log.Fatalf("listen config error: %v", err)
	}

	app := &App{
		fs:          NewFSClient(*fsCLI),
		store:       NewConfigStore(*fsConf),
		auth:        NewAuthStore(*authStore),
		sipLimiter:  newAuthRateLimiter(),
		logPath:     *fsLog,
		listenAddr:  listenAddr,
		authEnabled: strings.TrimSpace(*token) != "",
		services:    []string{"freeswitch", "cf-ddns", "natmap-sip4"},
	}

	var bridgeSrv *http.Server
	if strings.TrimSpace(*authSock) != "" {
		var bErr error
		bridgeSrv, _, bErr = StartAuthBridgeSocket(strings.TrimSpace(*authSock), app.newAuthBridgeHandler())
		if bErr != nil {
			log.Printf("warning: failed to start SIP auth bridge socket %s: %v", *authSock, bErr)
		}
	}

	handler, err := newAppHandler(app, *allowAnyIP, strings.TrimSpace(*token))
	if err != nil {
		log.Fatalf("init handler error: %v", err)
	}

	ln, err := net.Listen(network, listenAddr)
	if err != nil {
		log.Fatalf("failed to listen on %s (%s): %v", listenAddr, network, err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("fs-admin listening on http://%s (%s, lan_only=%v, auth=%v, conf=%s)",
			listenAddr, network, !*allowAnyIP, app.authEnabled, *fsConf)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	shutdownServerQuietly(bridgeSrv)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	log.Printf("fs-admin stopped")
}
