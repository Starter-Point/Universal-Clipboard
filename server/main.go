// Universal Clipboard server: stores end-to-end encrypted clipboard items per user
// and notifies the user's devices over WebSocket. It never sees plaintext.
package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	_ "modernc.org/sqlite"
)

const (
	version      = "1.2.0"
	chunkMax     = 4<<20 + 4096 // 4 MiB plaintext chunk + nonce/tag
	metaMax      = 1536 << 10   // encrypted metadata (text items live here)
	pairLifetime = 10 * time.Minute
)

type config struct {
	Addr, Data, PublicURL, Registration, WebDir string
	MaxItemMB, QuotaMB, RetentionDays, MaxItems int
}

// loadConfig reads KEY=VALUE lines from $UCB_CONFIG (default <data>/ucb.conf); env wins.
func loadConfig() config {
	file := map[string]string{}
	data := env("UCB_DATA", "/data", nil)
	if b, err := os.ReadFile(env("UCB_CONFIG", filepath.Join(data, "ucb.conf"), nil)); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && !strings.HasPrefix(k, "#") {
				file[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
			}
		}
	}
	num := func(k string, def int) int {
		n, err := strconv.Atoi(env(k, strconv.Itoa(def), file))
		if err != nil || n < 0 {
			log.Fatalf("config %s: want a non-negative number", k)
		}
		return n
	}
	c := config{
		Addr: env("UCB_ADDR", ":8080", file), Data: data, PublicURL: env("UCB_PUBLIC_URL", "", file),
		Registration: env("UCB_REGISTRATION", "first", file), WebDir: env("UCB_WEB_DIR", "/app/web", file),
		MaxItemMB: num("UCB_MAX_ITEM_MB", 100), QuotaMB: num("UCB_QUOTA_MB", 2048),
		RetentionDays: num("UCB_RETENTION_DAYS", 30), MaxItems: num("UCB_MAX_ITEMS", 500),
	}
	if c.Registration != "first" && c.Registration != "open" && c.Registration != "closed" {
		log.Fatal("UCB_REGISTRATION must be first, open or closed")
	}
	return c
}

func env(k, def string, file map[string]string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	if v := file[k]; v != "" {
		return v
	}
	return def
}

type server struct {
	cfg  config
	db   *sql.DB
	mu   sync.Mutex // guards subs
	subs map[int64]map[chan int64]struct{}
	rl   rateLimiter
}

const schema = `
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  auth_hash TEXT NOT NULL, wrapped_key TEXT NOT NULL, seq INTEGER NOT NULL DEFAULT 0,
  retention_days INTEGER, max_items INTEGER, dup_mode TEXT NOT NULL DEFAULT 'bump', created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL,
  platform TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, seq INTEGER NOT NULL DEFAULT 0,
  device_id TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0,
  deleted INTEGER NOT NULL DEFAULT 0, ready INTEGER NOT NULL DEFAULT 0, hash TEXT NOT NULL, meta TEXT NOT NULL,
  chunks INTEGER NOT NULL, size INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS items_seq ON items(user_id, seq);
CREATE INDEX IF NOT EXISTS items_hash ON items(user_id, hash);
CREATE TABLE IF NOT EXISTS pairs(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, wrapped TEXT NOT NULL, expires INTEGER NOT NULL);`

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // ponytail: single connection serialises writes; fine for a personal server
	if _, err = db.Exec(schema); err != nil {
		return db, err
	}
	migrate(db)
	return db, nil
}

func main() {
	log.SetFlags(log.LstdFlags)
	cfg := loadConfig()
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "health":
			addr := cfg.Addr
			if strings.HasPrefix(addr, ":") {
				addr = "127.0.0.1" + addr
			}
			r, err := http.Get("http://" + addr + "/healthz")
			if err != nil || r.StatusCode != 200 {
				os.Exit(1)
			}
			return
		case "backup":
			if len(os.Args) < 3 {
				log.Fatal("usage: ucb-server backup /path/to/backup.tar.gz")
			}
			if err := backup(cfg, os.Args[2]); err != nil {
				log.Fatal(err)
			}
			fmt.Println("backup written to", os.Args[2])
			return
		}
	}
	if err := os.MkdirAll(filepath.Join(cfg.Data, "blobs"), 0o700); err != nil {
		log.Fatal(err)
	}
	db, err := openDB(filepath.Join(cfg.Data, "ucb.db"))
	if err != nil {
		log.Fatal(err)
	}
	s := &server{cfg: cfg, db: db, subs: map[int64]map[chan int64]struct{}{}}
	go func() {
		for {
			s.janitor()
			time.Sleep(10 * time.Minute)
		}
	}()
	log.Printf("universal clipboard server %s listening on %s (registration=%s)", version, cfg.Addr, cfg.Registration)
	log.Fatal(http.ListenAndServe(cfg.Addr, s.routes()))
}

func (s *server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.db.Ping(); err != nil {
			http.Error(w, "db", 500)
			return
		}
		w.Write([]byte("ok"))
	})
	m.HandleFunc("GET /api/info", s.info)
	m.HandleFunc("POST /api/register", s.limited(s.register))
	m.HandleFunc("POST /api/login", s.limited(s.login))
	m.HandleFunc("POST /api/pair/claim", s.limited(s.pairClaim))
	m.HandleFunc("POST /api/pair", s.auth(s.pairCreate))
	m.HandleFunc("GET /api/me", s.auth(s.me))
	// clients report short error messages here (never clipboard content) so problems on phones can be traced
	m.HandleFunc("POST /api/log", s.auth(func(w http.ResponseWriter, r *http.Request, u *user) {
		var in struct{ Msg, UA string }
		if jin(w, r, &in) {
			log.Printf("client %s: %q (%s)", u.Device, clip(in.Msg, 300), clip(in.UA, 120))
			w.WriteHeader(204)
		}
	}))
	m.HandleFunc("POST /api/logout", s.auth(func(w http.ResponseWriter, r *http.Request, u *user) {
		s.db.Exec(`DELETE FROM devices WHERE id=?`, u.Device)
		w.WriteHeader(204)
	}))
	m.HandleFunc("PUT /api/password", s.limited(s.auth(s.changePassword)))
	m.HandleFunc("GET /api/settings", s.auth(s.getSettings))
	m.HandleFunc("PUT /api/settings", s.auth(s.putSettings))
	s.adminRoutes(m)
	m.HandleFunc("GET /api/devices", s.auth(s.devices))
	m.HandleFunc("PATCH /api/devices/{id}", s.auth(s.renameDevice))
	m.HandleFunc("DELETE /api/devices/{id}", s.auth(s.revokeDevice))
	m.HandleFunc("GET /api/items", s.auth(s.listItems))
	m.HandleFunc("POST /api/items", s.auth(s.createItem))
	m.HandleFunc("DELETE /api/items", s.auth(s.clearItems))
	m.HandleFunc("PATCH /api/items/{id}", s.auth(s.patchItem))
	m.HandleFunc("DELETE /api/items/{id}", s.auth(s.deleteItem))
	m.HandleFunc("PUT /api/items/{id}/chunks/{n}", s.auth(s.putChunk))
	m.HandleFunc("GET /api/items/{id}/chunks/{n}", s.auth(s.getChunk))
	m.HandleFunc("GET /api/ws", s.ws)
	// Android share target posts here; the service worker normally intercepts it.
	m.HandleFunc("POST /share", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/?share=failed", 303) })
	// Some browsers (Samsung Internet) deliver shares as GET /share?title=&text=&url=; the page
	// picks the fields up from the query and encrypts them like anything else.
	m.HandleFunc("GET /share", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/?share=get&"+r.URL.RawQuery, 303)
	})
	// Desktop auto-update manifest: URLs in it are written as {{base}}/download/..., so one
	// release works on any self-hosted domain.
	m.HandleFunc("GET /download/latest.json", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(filepath.Join(s.cfg.WebDir, "download", "latest.json"))
		if err != nil {
			jerr(w, 404, "no desktop release published on this server")
			return
		}
		base := strings.TrimRight(s.cfg.PublicURL, "/")
		if base == "" {
			proto := r.Header.Get("X-Forwarded-Proto")
			if proto == "" {
				proto = "http"
			}
			base = proto + "://" + r.Host
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write([]byte(strings.ReplaceAll(string(b), "{{base}}", base)))
	})
	if st, err := os.Stat(s.cfg.WebDir); err == nil && st.IsDir() {
		fs := http.FileServer(http.Dir(s.cfg.WebDir))
		m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache")
			if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				s.serveIndex(w)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/") { // no directory listings
				http.NotFound(w, r)
				return
			}
			fs.ServeHTTP(w, r)
		})
	}
	return logRequests(headers(cors(m)))
}

// serveIndex stamps app.js / style.css links with the files' mtime: CDNs such as Cloudflare
// override Cache-Control for .js/.css, and a stale script next to a fresh page breaks the app.
func (s *server) serveIndex(w http.ResponseWriter) {
	page, err := os.ReadFile(filepath.Join(s.cfg.WebDir, "index.html"))
	if err != nil {
		http.Error(w, "index.html missing", 500)
		return
	}
	html := string(page)
	for _, f := range []string{"app.js", "style.css"} {
		if st, err := os.Stat(filepath.Join(s.cfg.WebDir, f)); err == nil {
			v := strconv.FormatInt(st.ModTime().Unix(), 36)
			html = strings.Replace(html, `"`+f+`"`, `"`+f+"?v="+v+`"`, 1)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(html))
}

// ---------- middleware ----------

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int)           { w.code = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// logRequests logs method, path and status only — never bodies, queries or tokens.
func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := time.Now()
		sw := &statusWriter{w, 200}
		h.ServeHTTP(sw, r)
		if r.URL.Path != "/healthz" {
			log.Printf("%s %s %d %s", r.Method, r.URL.Path, sw.code, time.Since(t).Round(time.Millisecond))
		}
	})
}

// cors: desktop clients run in a webview with their own origin and authenticate with
// bearer tokens (no cookies), so allowing any origin is safe.
func cors(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Max-Age", "86400")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// headers: the web UI holds the vault key, so the browser may run only our own scripts and the
// page can't be framed.
func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' wss: ws:; worker-src 'self'; "+
			"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		h.ServeHTTP(w, r)
	})
}

type rateLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func clientIP(r *http.Request) string {
	if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
		return ip
	}
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// allow: 10 attempts per minute per IP for login/register/pairing.
func (l *rateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	now := time.Now()
	if len(l.hits) > 10000 { // forget idle addresses so the map can't grow forever
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > time.Minute {
				delete(l.hits, k)
			}
		}
	}
	keep := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 10 {
		l.hits[ip] = keep
		return false
	}
	l.hits[ip] = append(keep, now)
	return true
}

func (s *server) limited(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.rl.allow(clientIP(r)) {
			jerr(w, 429, "too many attempts, wait a minute")
			return
		}
		h(w, r)
	}
}

type user struct {
	ID     int64
	Device string
}

func (s *server) userByToken(tok string) (*user, error) {
	if tok == "" {
		return nil, errors.New("no token")
	}
	u := &user{}
	var seen int64
	err := s.db.QueryRow(`SELECT user_id, id, last_seen FROM devices WHERE token_hash=?`, sha(tok)).Scan(&u.ID, &u.Device, &seen)
	if err != nil {
		return nil, err
	}
	if now := time.Now().Unix(); now-seen > 30 {
		s.db.Exec(`UPDATE devices SET last_seen=? WHERE id=?`, now, u.Device)
	}
	return u, nil
}

func (s *server) auth(h func(http.ResponseWriter, *http.Request, *user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := s.userByToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			jerr(w, 401, "unauthorized")
			return
		}
		h(w, r, u)
	}
}

// ---------- helpers ----------

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func jout(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func jerr(w http.ResponseWriter, code int, msg string) {
	jout(w, code, map[string]string{"error": msg})
}

func jin(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, metaMax+64<<10)).Decode(v); err != nil {
		jerr(w, 400, "bad json")
		return false
	}
	return true
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

// change bumps the user's sequence number and applies fn in the same transaction, so a
// reader can never see the new seq without the change that produced it (and miss it forever).
// fn must use ex, not s.db: the pool has a single connection.
func (s *server) change(uid int64, fn func(ex execer, seq int64)) int64 {
	tx, err := s.db.Begin()
	if err != nil {
		return 0
	}
	var seq int64
	if err := tx.QueryRow(`UPDATE users SET seq=seq+1 WHERE id=? RETURNING seq`, uid).Scan(&seq); err != nil {
		tx.Rollback()
		return 0
	}
	if fn != nil {
		fn(tx, seq)
	}
	if tx.Commit() != nil {
		return 0
	}
	s.mu.Lock()
	for c := range s.subs[uid] {
		select {
		case c <- seq:
		default:
		}
	}
	s.mu.Unlock()
	return seq
}

// ---------- accounts & devices ----------

type deviceIn struct{ Name, Platform string }

func (d *deviceIn) clean() {
	d.Name = clip(strings.TrimSpace(d.Name), 64)
	if d.Name == "" {
		d.Name = "Пристрій"
	}
	d.Platform = clip(d.Platform, 32)
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func (s *server) newDevice(w http.ResponseWriter, uid int64, d deviceIn, extra map[string]any) {
	d.clean()
	tok, id, now := randHex(32), randHex(8), time.Now().Unix()
	if _, err := s.db.Exec(`INSERT INTO devices VALUES(?,?,?,?,?,?,?)`, id, uid, d.Name, d.Platform, sha(tok), now, now); err != nil {
		jerr(w, 500, "db")
		return
	}
	out := map[string]any{"token": tok, "deviceId": id}
	for k, v := range extra {
		out[k] = v
	}
	jout(w, 200, out)
}

func (s *server) registrationOpen() bool {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	switch s.registration() {
	case "open":
		return s.maxUsers() == 0 || n < s.maxUsers()
	case "first":
		return n == 0
	}
	return false
}

func (s *server) info(w http.ResponseWriter, r *http.Request) {
	jout(w, 200, map[string]any{"app": "universal-clipboard", "version": version, "publicUrl": s.cfg.PublicURL,
		"registration": s.registrationOpen(), "maxItemMB": s.defaults().ItemMB, "quotaMB": s.defaults().QuotaMB})
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username, AuthKey, WrappedKey string
		Device                        deviceIn
	}
	if !jin(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if len(in.Username) < 2 || len(in.Username) > 64 || len(in.AuthKey) != 64 || in.WrappedKey == "" || len(in.WrappedKey) > 512 {
		jerr(w, 400, "invalid username or keys")
		return
	}
	if !s.registrationOpen() {
		jerr(w, 403, "registration is closed on this server")
		return
	}
	limit := int64(1 << 62) // open, no user limit
	if s.registration() == "first" {
		limit = 1
	} else if s.maxUsers() > 0 {
		limit = int64(s.maxUsers())
	}
	// the very first account becomes the admin; the user-count check is part of the insert itself
	res, err := s.db.Exec(`INSERT INTO users(username, auth_hash, wrapped_key, created, is_admin)
		SELECT ?,?,?,?,(SELECT COUNT(*)=0 FROM users) WHERE (SELECT COUNT(*) FROM users) < ?`,
		in.Username, sha(in.AuthKey), in.WrappedKey, time.Now().Unix(), limit)
	if err != nil {
		jerr(w, 409, "username is taken")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		jerr(w, 403, "registration is closed on this server")
		return
	}
	uid, _ := res.LastInsertId()
	s.newDevice(w, uid, in.Device, map[string]any{"wrappedKey": in.WrappedKey})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username, AuthKey string
		Device            deviceIn
	}
	if !jin(w, r, &in) {
		return
	}
	var uid int64
	var hash, wrapped string
	err := s.db.QueryRow(`SELECT id, auth_hash, wrapped_key FROM users WHERE username=?`, strings.TrimSpace(in.Username)).Scan(&uid, &hash, &wrapped)
	if err != nil || subtle.ConstantTimeCompare([]byte(hash), []byte(sha(in.AuthKey))) != 1 {
		jerr(w, 401, "wrong username or password")
		return
	}
	s.newDevice(w, uid, in.Device, map[string]any{"wrappedKey": wrapped})
}

// changePassword: the client re-wraps the same vault key with the new password; the server only
// swaps the auth hash and the wrapped key. Optionally every other device is signed out.
func (s *server) changePassword(w http.ResponseWriter, r *http.Request, u *user) {
	var in struct {
		OldAuthKey, AuthKey, WrappedKey string
		SignOutOthers                   bool
	}
	if !jin(w, r, &in) {
		return
	}
	if len(in.AuthKey) != 64 || in.WrappedKey == "" || len(in.WrappedKey) > 512 {
		jerr(w, 400, "invalid keys")
		return
	}
	var hash string
	s.db.QueryRow(`SELECT auth_hash FROM users WHERE id=?`, u.ID).Scan(&hash)
	if subtle.ConstantTimeCompare([]byte(hash), []byte(sha(in.OldAuthKey))) != 1 {
		jerr(w, 403, "wrong current password")
		return
	}
	s.db.Exec(`UPDATE users SET auth_hash=?, wrapped_key=? WHERE id=?`, sha(in.AuthKey), in.WrappedKey, u.ID)
	if in.SignOutOthers {
		s.change(u.ID, func(ex execer, _ int64) {
			ex.Exec(`DELETE FROM devices WHERE user_id=? AND id<>?`, u.ID, u.Device)
			ex.Exec(`DELETE FROM pairs WHERE user_id=?`, u.ID)
		})
	}
	w.WriteHeader(204)
}

// pairCreate stores the vault key encrypted with a one-time code generated on an existing device.
func (s *server) pairCreate(w http.ResponseWriter, r *http.Request, u *user) {
	var in struct{ ID, Wrapped string }
	if !jin(w, r, &in) {
		return
	}
	if len(in.ID) != 32 || in.Wrapped == "" || len(in.Wrapped) > 512 {
		jerr(w, 400, "bad pairing data")
		return
	}
	s.db.Exec(`INSERT OR REPLACE INTO pairs VALUES(?,?,?,?)`, in.ID, u.ID, in.Wrapped, time.Now().Add(pairLifetime).Unix())
	jout(w, 200, map[string]any{"expires": int(pairLifetime.Seconds())})
}

func (s *server) pairClaim(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID     string
		Device deviceIn
	}
	if !jin(w, r, &in) {
		return
	}
	var uid int64
	var wrapped string
	err := s.db.QueryRow(`DELETE FROM pairs WHERE id=? AND expires>? RETURNING user_id, wrapped`, in.ID, time.Now().Unix()).Scan(&uid, &wrapped)
	if err != nil {
		jerr(w, 404, "code is wrong or expired")
		return
	}
	s.newDevice(w, uid, in.Device, map[string]any{"wrappedKey": wrapped})
}

func (s *server) me(w http.ResponseWriter, r *http.Request, u *user) {
	var name string
	var seq, used int64
	s.db.QueryRow(`SELECT username, seq FROM users WHERE id=?`, u.ID).Scan(&name, &seq)
	s.db.QueryRow(`SELECT COALESCE(SUM(size),0) FROM items WHERE user_id=? AND deleted=0`, u.ID).Scan(&used)
	l := s.userLimits(u.ID)
	jout(w, 200, map[string]any{"username": name, "deviceId": u.Device, "seq": seq, "usedBytes": used, "isAdmin": s.isAdmin(u.ID),
		"limits": l, "quotaBytes": int64(l.QuotaMB) << 20, "maxItemBytes": int64(l.ItemMB) << 20})
}

type settings struct {
	RetentionDays int    `json:"retentionDays"`
	MaxItems      int    `json:"maxItems"`
	DupMode       string `json:"dupMode"`
}

// clampPref: a user's own preference may only be tighter than their limit (0 = use the limit).
func clampPref(v, max int) int {
	if v <= 0 || (max > 0 && v > max) {
		return max
	}
	return v
}

// userSettings: the user's preferences, clamped to the limits the admin set for them.
func (s *server) userSettings(uid int64) settings {
	var rd, mi sql.NullInt64
	st := settings{}
	s.db.QueryRow(`SELECT retention_days, max_items, dup_mode FROM users WHERE id=?`, uid).Scan(&rd, &mi, &st.DupMode)
	l := s.userLimits(uid)
	st.RetentionDays, st.MaxItems = clampPref(int(rd.Int64), l.Days), clampPref(int(mi.Int64), l.Items)
	return st
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request, u *user) {
	jout(w, 200, map[string]any{"settings": s.userSettings(u.ID),
		"limits": map[string]int{"retentionDays": s.userLimits(u.ID).Days, "maxItems": s.userLimits(u.ID).Items}})
}

// putSettings: users may only tighten the server-wide limits (0 = server default/unlimited).
func (s *server) putSettings(w http.ResponseWriter, r *http.Request, u *user) {
	var in settings
	if !jin(w, r, &in) {
		return
	}
	l := s.userLimits(u.ID)
	in.RetentionDays, in.MaxItems = clampPref(in.RetentionDays, l.Days), clampPref(in.MaxItems, l.Items)
	if in.DupMode != "new" {
		in.DupMode = "bump"
	}
	s.db.Exec(`UPDATE users SET retention_days=?, max_items=?, dup_mode=? WHERE id=?`, in.RetentionDays, in.MaxItems, in.DupMode, u.ID)
	go s.janitor()
	jout(w, 200, map[string]any{"settings": in})
}

func (s *server) devices(w http.ResponseWriter, r *http.Request, u *user) {
	rows, err := s.db.Query(`SELECT id, name, platform, created, last_seen FROM devices WHERE user_id=? ORDER BY created`, u.ID)
	if err != nil {
		jerr(w, 500, "db")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, plat string
		var created, seen int64
		rows.Scan(&id, &name, &plat, &created, &seen)
		out = append(out, map[string]any{"id": id, "name": name, "platform": plat, "created": created,
			"lastSeen": seen, "current": id == u.Device, "online": s.online(id)})
	}
	jout(w, 200, map[string]any{"devices": out})
}

func (s *server) renameDevice(w http.ResponseWriter, r *http.Request, u *user) {
	var in deviceIn
	if !jin(w, r, &in) {
		return
	}
	in.clean()
	s.db.Exec(`UPDATE devices SET name=? WHERE id=? AND user_id=?`, in.Name, r.PathValue("id"), u.ID)
	s.change(u.ID, nil) // device names are shown next to items
	w.WriteHeader(204)
}

func (s *server) revokeDevice(w http.ResponseWriter, r *http.Request, u *user) {
	s.change(u.ID, func(ex execer, _ int64) {
		ex.Exec(`DELETE FROM devices WHERE id=? AND user_id=?`, r.PathValue("id"), u.ID)
	})
	w.WriteHeader(204)
}

// ---------- items ----------

type item struct {
	ID      string `json:"id"`
	Seq     int64  `json:"seq"`
	Device  string `json:"device"`
	Created int64  `json:"created"`
	Updated int64  `json:"updated"`
	Pinned  bool   `json:"pinned"`
	Deleted bool   `json:"deleted"`
	Hash    string `json:"hash,omitempty"`
	Meta    string `json:"meta,omitempty"`
	Chunks  int    `json:"chunks"`
	Size    int64  `json:"size"`
}

const itemCols = `id, seq, device_id, created, updated, pinned, deleted, hash, meta, chunks, size`

func scanItem(sc interface{ Scan(...any) error }) (item, error) {
	var it item
	err := sc.Scan(&it.ID, &it.Seq, &it.Device, &it.Created, &it.Updated, &it.Pinned, &it.Deleted, &it.Hash, &it.Meta, &it.Chunks, &it.Size)
	return it, err
}

func (s *server) listItems(w http.ResponseWriter, r *http.Request, u *user) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	q := `SELECT ` + itemCols + ` FROM items WHERE user_id=? AND ready=1 AND seq>?`
	if since == 0 {
		q += ` AND deleted=0` // a full sync needs no tombstones
	}
	// one transaction: the returned seq matches exactly the items returned
	tx, err := s.db.Begin()
	if err != nil {
		jerr(w, 500, "db")
		return
	}
	defer tx.Rollback()
	rows, err := tx.Query(q+` ORDER BY seq`, u.ID, since)
	if err != nil {
		jerr(w, 500, "db")
		return
	}
	items := []item{}
	for rows.Next() {
		if it, err := scanItem(rows); err == nil {
			items = append(items, it)
		}
	}
	rows.Close()
	var seq int64
	tx.QueryRow(`SELECT seq FROM users WHERE id=?`, u.ID).Scan(&seq)
	jout(w, 200, map[string]any{"seq": seq, "items": items})
}

func (s *server) getItem(uid int64, id string) (item, error) {
	return scanItem(s.db.QueryRow(`SELECT `+itemCols+` FROM items WHERE id=? AND user_id=?`, id, uid))
}

func (s *server) createItem(w http.ResponseWriter, r *http.Request, u *user) {
	var in struct {
		Hash, Meta string
		Chunks     int
		Size       int64
	}
	if !jin(w, r, &in) {
		return
	}
	lim := s.userLimits(u.ID)
	if len(in.Hash) != 64 || in.Meta == "" || len(in.Meta) > metaMax || in.Size < 0 || in.Chunks < 0 ||
		int64(in.Chunks) != (in.Size+(4<<20)-1)/(4<<20) {
		jerr(w, 400, "bad item")
		return
	}
	if lim.ItemMB > 0 && in.Size > int64(lim.ItemMB)<<20 {
		jerr(w, 413, fmt.Sprintf("item is larger than your limit of %d MB", lim.ItemMB))
		return
	}
	now := time.Now().Unix()
	if s.userSettings(u.ID).DupMode == "bump" {
		if it, err := scanItem(s.db.QueryRow(`SELECT `+itemCols+` FROM items WHERE user_id=? AND hash=? AND deleted=0 AND ready=1`, u.ID, in.Hash)); err == nil {
			seq := s.change(u.ID, func(ex execer, seq int64) {
				ex.Exec(`UPDATE items SET updated=?, device_id=?, seq=? WHERE id=?`, now, u.Device, seq, it.ID)
			})
			it.Updated, it.Device, it.Seq = now, u.Device, seq
			jout(w, 200, map[string]any{"item": it, "duplicate": true})
			return
		}
	}
	var used int64
	s.db.QueryRow(`SELECT COALESCE(SUM(size),0) FROM items WHERE user_id=? AND deleted=0`, u.ID).Scan(&used)
	if lim.QuotaMB > 0 && used+in.Size > int64(lim.QuotaMB)<<20 {
		jerr(w, 507, "storage quota exceeded; delete old items or ask the admin for more")
		return
	}
	it := item{ID: randHex(12), Device: u.Device, Created: now, Updated: now, Hash: in.Hash, Meta: in.Meta, Chunks: in.Chunks, Size: in.Size}
	if _, err := s.db.Exec(`INSERT INTO items(id,user_id,device_id,created,updated,hash,meta,chunks,size) VALUES(?,?,?,?,?,?,?,?,?)`,
		it.ID, u.ID, it.Device, now, now, it.Hash, it.Meta, it.Chunks, it.Size); err != nil {
		jerr(w, 500, "db")
		return
	}
	if it.Chunks == 0 {
		it.Seq = s.markReady(u.ID, it.ID)
	}
	jout(w, 200, map[string]any{"item": it})
}

func (s *server) markReady(uid int64, id string) int64 {
	seq := s.change(uid, func(ex execer, seq int64) { ex.Exec(`UPDATE items SET ready=1, seq=? WHERE id=?`, seq, id) })
	go s.janitor() // enforce max items right away
	return seq
}

func (s *server) blobDir(id string) string { return filepath.Join(s.cfg.Data, "blobs", id) }

func (s *server) chunkPath(w http.ResponseWriter, r *http.Request, u *user) (item, string, bool) {
	it, err := s.getItem(u.ID, r.PathValue("id"))
	n, nerr := strconv.Atoi(r.PathValue("n"))
	if err != nil || it.Deleted || nerr != nil || n < 0 || n >= it.Chunks {
		jerr(w, 404, "not found")
		return it, "", false
	}
	return it, filepath.Join(s.blobDir(it.ID), strconv.Itoa(n)), true
}

func (s *server) putChunk(w http.ResponseWriter, r *http.Request, u *user) {
	it, p, ok := s.chunkPath(w, r, u)
	if !ok {
		return
	}
	var ready int
	s.db.QueryRow(`SELECT ready FROM items WHERE id=?`, it.ID).Scan(&ready)
	if ready == 1 {
		jerr(w, 409, "item already complete")
		return
	}
	os.MkdirAll(filepath.Dir(p), 0o700)
	tmp := p + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		jerr(w, 500, "storage")
		return
	}
	// a chunk is at most its share of the declared size (+ nonce/tag), so the quota can't be dodged
	// by declaring a tiny item and uploading big chunks
	n, _ := strconv.Atoi(r.PathValue("n"))
	want := min(int64(4<<20), it.Size-int64(n)*(4<<20)) + 28
	_, err = io.Copy(f, http.MaxBytesReader(w, r.Body, want))
	f.Close()
	if err != nil {
		os.Remove(tmp)
		jerr(w, 413, "chunk too large or interrupted")
		return
	}
	os.Rename(tmp, p)
	for i := 0; i < it.Chunks; i++ {
		if _, err := os.Stat(filepath.Join(s.blobDir(it.ID), strconv.Itoa(i))); err != nil {
			jout(w, 200, map[string]any{"ready": false})
			return
		}
	}
	jout(w, 200, map[string]any{"ready": true, "seq": s.markReady(u.ID, it.ID)})
}

func (s *server) getChunk(w http.ResponseWriter, r *http.Request, u *user) {
	if _, p, ok := s.chunkPath(w, r, u); ok {
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, p)
	}
}

func (s *server) patchItem(w http.ResponseWriter, r *http.Request, u *user) {
	var in struct{ Pinned bool }
	if !jin(w, r, &in) {
		return
	}
	if _, err := s.getItem(u.ID, r.PathValue("id")); err != nil {
		jerr(w, 404, "not found")
		return
	}
	s.change(u.ID, func(ex execer, seq int64) {
		ex.Exec(`UPDATE items SET pinned=?, seq=? WHERE id=? AND user_id=?`, in.Pinned, seq, r.PathValue("id"), u.ID)
	})
	w.WriteHeader(204)
}

// tombstone keeps a deleted row (without content) so other devices learn about the deletion.
func tombstone(ex execer, s *server, uid int64, id string, seq int64) {
	ex.Exec(`UPDATE items SET deleted=1, meta='', hash='', size=0, updated=strftime('%s','now'), seq=? WHERE id=? AND user_id=?`, seq, id, uid)
	os.RemoveAll(s.blobDir(id))
}

func (s *server) deleteItem(w http.ResponseWriter, r *http.Request, u *user) {
	if _, err := s.getItem(u.ID, r.PathValue("id")); err != nil {
		jerr(w, 404, "not found")
		return
	}
	s.change(u.ID, func(ex execer, seq int64) { tombstone(ex, s, u.ID, r.PathValue("id"), seq) })
	w.WriteHeader(204)
}

// clearItems deletes everything except pinned items.
func (s *server) clearItems(w http.ResponseWriter, r *http.Request, u *user) {
	s.deleteWhere(u.ID, `pinned=0`)
	w.WriteHeader(204)
}

func (s *server) deleteWhere(uid int64, cond string, args ...any) int {
	rows, err := s.db.Query(`SELECT id FROM items WHERE user_id=? AND deleted=0 AND ready=1 AND `+cond, append([]any{uid}, args...)...)
	if err != nil {
		return 0
	}
	var ids []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) > 0 {
		s.change(uid, func(ex execer, seq int64) {
			for _, id := range ids {
				tombstone(ex, s, uid, id, seq)
			}
		})
	}
	return len(ids)
}

var janitorMu sync.Mutex

// janitor applies retention and max-items, drops abandoned uploads, old tombstones and pairing codes.
func (s *server) janitor() {
	janitorMu.Lock()
	defer janitorMu.Unlock()
	now := time.Now().Unix()
	rows, err := s.db.Query(`SELECT id FROM users`)
	if err != nil {
		return
	}
	var uids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		uids = append(uids, id)
	}
	rows.Close()
	for _, uid := range uids {
		st := s.userSettings(uid)
		if st.RetentionDays > 0 {
			s.deleteWhere(uid, `pinned=0 AND updated<?`, now-int64(st.RetentionDays)*86400)
		}
		if st.MaxItems > 0 {
			s.deleteWhere(uid, `pinned=0 AND id NOT IN (SELECT id FROM items WHERE user_id=? AND deleted=0 AND ready=1 AND pinned=0 ORDER BY updated DESC LIMIT ?)`, uid, st.MaxItems)
		}
	}
	stale, _ := s.db.Query(`SELECT id FROM items WHERE ready=0 AND created<?`, now-86400)
	var ids []string
	for stale != nil && stale.Next() {
		var id string
		stale.Scan(&id)
		ids = append(ids, id)
	}
	if stale != nil {
		stale.Close()
	}
	for _, id := range ids {
		s.db.Exec(`DELETE FROM items WHERE id=?`, id)
		os.RemoveAll(s.blobDir(id))
	}
	// Clients do a full sync on every (re)connect, so tombstones only matter for a short while.
	s.db.Exec(`DELETE FROM items WHERE deleted=1 AND updated<?`, now-7*86400)
	s.db.Exec(`DELETE FROM pairs WHERE expires<?`, now)
	// a device silent for 180 days (lost, sold, forgotten) is signed out
	s.db.Exec(`DELETE FROM devices WHERE last_seen<?`, now-180*86400)
}

// ---------- websocket ----------

func (s *server) online(device string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return onlineDevices[device] > 0
}

var onlineDevices = map[string]int{} // guarded by server.mu

// ws pushes the user's current sequence number on connect and after every change.
// Browsers cannot set headers on WebSocket, so the token comes in the query.
func (s *server) ws(w http.ResponseWriter, r *http.Request) {
	u, err := s.userByToken(r.URL.Query().Get("token"))
	if err != nil {
		jerr(w, 401, "unauthorized")
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer c.CloseNow()
	ch := make(chan int64, 1)
	s.mu.Lock()
	if s.subs[u.ID] == nil {
		s.subs[u.ID] = map[chan int64]struct{}{}
	}
	s.subs[u.ID][ch] = struct{}{}
	onlineDevices[u.Device]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs[u.ID], ch)
		if onlineDevices[u.Device]--; onlineDevices[u.Device] <= 0 {
			delete(onlineDevices, u.Device)
		}
		s.mu.Unlock()
	}()
	ctx := c.CloseRead(r.Context())
	var seq int64
	s.db.QueryRow(`SELECT seq FROM users WHERE id=?`, u.ID).Scan(&seq)
	send := func(seq int64) error {
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return c.Write(wctx, websocket.MessageText, []byte(fmt.Sprintf(`{"seq":%d}`, seq)))
	}
	if send(seq) != nil {
		return
	}
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case seq := <-ch:
			if send(seq) != nil {
				return
			}
		case <-tick.C:
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := c.Ping(pctx)
			cancel()
			if err != nil {
				return
			}
			// a revoked device must lose its live channel too
			if _, err := s.userByToken(r.URL.Query().Get("token")); err != nil {
				c.Close(4001, "revoked")
				return
			}
		}
	}
}

// ---------- backup ----------

// backup writes a consistent snapshot (VACUUM INTO) of the database plus all blobs into a tar.gz.
func backup(cfg config, out string) error {
	db, err := openDB(filepath.Join(cfg.Data, "ucb.db"))
	if err != nil {
		return err
	}
	snap := filepath.Join(os.TempDir(), "ucb-backup-"+randHex(4)+".db")
	defer os.Remove(snap)
	if _, err := db.Exec(`VACUUM INTO ?`, snap); err != nil {
		return err
	}
	db.Close()
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	add := func(src, name string) error {
		st, err := os.Stat(src)
		if err != nil {
			return err
		}
		hdr, _ := tar.FileInfoHeader(st, "")
		hdr.Name = name
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if st.IsDir() {
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(tw, bufio.NewReader(in))
		return err
	}
	if err := add(snap, "ucb.db"); err != nil {
		return err
	}
	blobs := filepath.Join(cfg.Data, "blobs")
	err = filepath.Walk(blobs, func(p string, info os.FileInfo, err error) error {
		if err != nil || strings.HasSuffix(p, ".part") {
			return err
		}
		rel, _ := filepath.Rel(cfg.Data, p)
		return add(p, filepath.ToSlash(rel))
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}
