package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFlow walks the whole API: register, login, items, dedup, chunks, pairing, revoke, isolation.
func TestFlow(t *testing.T) {
	dir := t.TempDir()
	cfg := config{Data: dir, Registration: "first", MaxItemMB: 10, QuotaMB: 20, RetentionDays: 30, MaxItems: 3}
	db, err := openDB(filepath.Join(dir, "ucb.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{cfg: cfg, db: db, subs: map[int64]map[chan int64]struct{}{}}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()

	call := func(method, path, tok string, body any, want int) map[string]any {
		t.Helper()
		var rd *bytes.Reader
		if b, ok := body.([]byte); ok {
			rd = bytes.NewReader(b)
		} else {
			j, _ := json.Marshal(body)
			rd = bytes.NewReader(j)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rd)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s: got %d want %d", method, path, res.StatusCode, want)
		}
		out := map[string]any{}
		json.NewDecoder(res.Body).Decode(&out)
		return out
	}
	key := strings.Repeat("a", 64)
	h1, h2, h3 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)

	reg := call("POST", "/api/register", "", map[string]any{"username": "me", "authKey": key, "wrappedKey": "W", "device": map[string]string{"name": "PC1", "platform": "windows"}}, 200)
	t1 := reg["token"].(string)
	call("POST", "/api/register", "", map[string]any{"username": "other", "authKey": key, "wrappedKey": "W"}, 403) // only first user
	call("POST", "/api/login", "", map[string]any{"username": "me", "authKey": strings.Repeat("b", 64)}, 401)
	t2 := call("POST", "/api/login", "", map[string]any{"username": "ME", "authKey": key, "device": map[string]string{"name": "PC2"}}, 200)["token"].(string)

	// text item, then the same hash again is bumped instead of duplicated
	a := call("POST", "/api/items", t1, map[string]any{"hash": h1, "meta": "enc", "chunks": 0, "size": 0}, 200)["item"].(map[string]any)
	b := call("POST", "/api/items", t2, map[string]any{"hash": h1, "meta": "enc", "chunks": 0, "size": 0}, 200)
	if b["duplicate"] != true || b["item"].(map[string]any)["id"] != a["id"] {
		t.Fatal("duplicate was not bumped")
	}
	// file item stays invisible until every chunk is uploaded
	f := call("POST", "/api/items", t1, map[string]any{"hash": h2, "meta": "enc", "chunks": 2, "size": 5 << 20}, 200)["item"].(map[string]any)
	if n := len(call("GET", "/api/items?since=0", t2, nil, 200)["items"].([]any)); n != 1 {
		t.Fatalf("unready item listed: %d", n)
	}
	id := f["id"].(string)
	call("PUT", "/api/items/"+id+"/chunks/0", t1, []byte("chunk0"), 200)
	if r := call("PUT", "/api/items/"+id+"/chunks/1", t1, []byte("chunk1"), 200); r["ready"] != true {
		t.Fatal("not ready after last chunk")
	}
	call("PUT", "/api/items/"+id+"/chunks/2", t1, []byte("x"), 404)
	call("POST", "/api/items", t1, map[string]any{"hash": h3, "meta": "enc", "chunks": 3, "size": 11 << 20}, 413)
	list := call("GET", "/api/items?since=0", t2, nil, 200)
	if len(list["items"].([]any)) != 2 {
		t.Fatal("want 2 items")
	}
	seq := int(list["seq"].(float64))

	// chunk download
	req, _ := http.NewRequest("GET", ts.URL+"/api/items/"+id+"/chunks/1", nil)
	req.Header.Set("Authorization", "Bearer "+t2)
	res, _ := http.DefaultClient.Do(req)
	var buf bytes.Buffer
	buf.ReadFrom(res.Body)
	if buf.String() != "chunk1" {
		t.Fatal("chunk content mismatch")
	}

	// pin + delete propagate as changes after seq; clear keeps pinned
	call("PATCH", "/api/items/"+a["id"].(string), t2, map[string]any{"pinned": true}, 204)
	call("DELETE", "/api/items/"+id, t2, nil, 204)
	ch := call("GET", "/api/items?since="+itoa(seq), t1, nil, 200)["items"].([]any)
	if len(ch) != 2 {
		t.Fatalf("want 2 changes, got %d", len(ch))
	}
	call("DELETE", "/api/items", t1, nil, 204)
	if n := len(call("GET", "/api/items?since=0", t1, nil, 200)["items"].([]any)); n != 1 {
		t.Fatal("clear removed a pinned item")
	}

	// max items = 3: the oldest unpinned item goes away
	for _, h := range []string{"4", "5", "6", "7"} {
		call("POST", "/api/items", t1, map[string]any{"hash": strings.Repeat(h, 64), "meta": "enc"}, 200)
	}
	s.janitor()
	if n := len(call("GET", "/api/items?since=0", t1, nil, 200)["items"].([]any)); n != 4 { // 3 + pinned
		t.Fatalf("max items not enforced: %d", n)
	}

	// pairing: one-time code, then the new device works; revoke kills it
	pid := strings.Repeat("c", 32)
	call("POST", "/api/pair", t1, map[string]any{"id": pid, "wrapped": "PW"}, 200)
	p := call("POST", "/api/pair/claim", "", map[string]any{"id": pid, "device": map[string]string{"name": "Phone", "platform": "android"}}, 200)
	if p["wrappedKey"] != "PW" {
		t.Fatal("pair wrapped key")
	}
	call("POST", "/api/pair/claim", "", map[string]any{"id": pid}, 404)
	t3 := p["token"].(string)
	call("GET", "/api/me", t3, nil, 200)
	call("DELETE", "/api/devices/"+p["deviceId"].(string), t1, nil, 204)
	call("GET", "/api/me", t3, nil, 401)

	// a second user (open registration) cannot see or touch the first user's items
	s.cfg.Registration = "open"
	t4 := call("POST", "/api/register", "", map[string]any{"username": "other", "authKey": key, "wrappedKey": "W"}, 200)["token"].(string)
	if n := len(call("GET", "/api/items?since=0", t4, nil, 200)["items"].([]any)); n != 0 {
		t.Fatal("isolation broken")
	}
	call("DELETE", "/api/items/"+a["id"].(string), t4, nil, 404)
	call("GET", "/api/items/"+id+"/chunks/0", t4, nil, 404)
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestUpdateManifest(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "download"), 0o755)
	os.WriteFile(filepath.Join(dir, "download", "latest.json"), []byte(`{"url":"{{base}}/download/x.exe"}`), 0o644)
	db, _ := openDB(filepath.Join(dir, "ucb.db"))
	s := &server{cfg: config{Data: dir, WebDir: dir, PublicURL: "https://clip.example.com/"}, db: db, subs: map[int64]map[chan int64]struct{}{}}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest("GET", "/download/latest.json", nil))
	if got := rec.Body.String(); got != `{"url":"https://clip.example.com/download/x.exe"}` {
		t.Fatalf("manifest: %s", got)
	}
}

// TestAdmin: first user is admin; admin sets anyone's limits (own too) and server registration;
// being admin gives no extra room; others can't reach admin endpoints.
func TestAdmin(t *testing.T) {
	dir := t.TempDir()
	db, _ := openDB(filepath.Join(dir, "ucb.db"))
	s := &server{cfg: config{Data: dir, Registration: "open", MaxItemMB: 10, QuotaMB: 20, MaxItems: 100}, db: db, subs: map[int64]map[chan int64]struct{}{}}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()
	call := func(method, path, tok string, body any, want int) map[string]any {
		t.Helper()
		j, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(j))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s: got %d want %d", method, path, res.StatusCode, want)
		}
		out := map[string]any{}
		json.NewDecoder(res.Body).Decode(&out)
		return out
	}
	key := strings.Repeat("a", 64)
	reg := func(name string, want int) string {
		r := call("POST", "/api/register", "", map[string]any{"username": name, "authKey": key, "wrappedKey": "W"}, want)
		tok, _ := r["token"].(string)
		return tok
	}
	admin, bob := reg("admin", 200), reg("bob", 200)
	if call("GET", "/api/me", admin, nil, 200)["isAdmin"] != true || call("GET", "/api/me", bob, nil, 200)["isAdmin"] != false {
		t.Fatal("first user must be the only admin")
	}
	call("GET", "/api/admin", bob, nil, 403)
	ov := call("GET", "/api/admin", admin, nil, 200)
	users := ov["users"].([]any)
	adminID, bobID := users[0].(map[string]any)["id"], users[1].(map[string]any)["id"]

	item := func(tok string, size int, h string) map[string]any {
		return map[string]any{"hash": strings.Repeat(h, 64), "meta": "enc", "chunks": size/(4<<20) + 1, "size": size}
	}
	// bob: 1 MB per item; admin limits itself to a 2 MB quota — no admin privileges on storage
	call("PUT", "/api/admin/users/"+itoa(int(bobID.(float64))), admin, map[string]any{"itemMB": 1}, 200)
	call("PUT", "/api/admin/users/"+itoa(int(adminID.(float64))), admin, map[string]any{"quotaMB": 2}, 200)
	call("POST", "/api/items", bob, item(bob, 2<<20, "1"), 413)
	call("POST", "/api/items", bob, item(bob, 1<<20, "2"), 200)
	call("POST", "/api/items", admin, item(admin, 3<<20, "3"), 507)
	if l := call("GET", "/api/me", bob, nil, 200)["maxItemBytes"].(float64); l != 1<<20 {
		t.Fatalf("bob limit %v", l)
	}
	// back to defaults (null)
	call("PUT", "/api/admin/users/"+itoa(int(bobID.(float64))), admin, map[string]any{"itemMB": nil}, 200)
	call("POST", "/api/items", bob, item(bob, 2<<20, "4"), 200)
	call("PUT", "/api/admin/users/"+itoa(int(bobID.(float64))), admin, map[string]any{"itemMB": -1}, 400)

	// server: at most 3 users, then closed
	call("PUT", "/api/admin/server", admin, map[string]any{"registration": "open", "maxUsers": 3, "defaults": map[string]int{"itemMB": 5, "quotaMB": 50, "items": 10, "days": 7}}, 200)
	reg("carol", 200)
	reg("dave", 403)
	call("PUT", "/api/admin/server", bob, map[string]any{"registration": "open"}, 403)
	call("PUT", "/api/admin/server", admin, map[string]any{"registration": "closed", "maxUsers": 0, "defaults": map[string]int{"itemMB": 5}}, 200)
	call("DELETE", "/api/admin/users/"+itoa(int(adminID.(float64))), admin, nil, 400)
	call("DELETE", "/api/admin/users/"+itoa(int(bobID.(float64))), admin, nil, 200)
	call("GET", "/api/me", bob, nil, 401)
	reg("erin", 403)
}

// TestSecurity: quota can't be dodged with undersized declarations, password change, headers, no listings.
func TestSecurity(t *testing.T) {
	dir := t.TempDir()
	web := filepath.Join(dir, "web")
	os.MkdirAll(filepath.Join(web, "download"), 0o755)
	os.WriteFile(filepath.Join(web, "index.html"), []byte("<script src=\"app.js\"></script>"), 0o644)
	os.WriteFile(filepath.Join(web, "download", "a.apk"), []byte("x"), 0o644)
	db, err := openDB(filepath.Join(dir, "ucb.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{cfg: config{Data: dir, WebDir: web, Registration: "first", MaxItemMB: 10, QuotaMB: 20}, db: db, subs: map[int64]map[chan int64]struct{}{}}
	ts := httptest.NewServer(s.routes())
	defer ts.Close()
	do := func(method, path, tok string, body any) *http.Response {
		t.Helper()
		var rd *bytes.Reader
		if b, ok := body.([]byte); ok {
			rd = bytes.NewReader(b)
		} else {
			j, _ := json.Marshal(body)
			rd = bytes.NewReader(j)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rd)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	tokenOf := func(r *http.Response) string {
		var o map[string]any
		json.NewDecoder(r.Body).Decode(&o)
		r.Body.Close()
		s, _ := o["token"].(string)
		return s
	}
	k1, k2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	t1 := tokenOf(do("POST", "/api/register", "", map[string]any{"username": "me", "authKey": k1, "wrappedKey": "W"}))
	t2 := tokenOf(do("POST", "/api/login", "", map[string]any{"username": "me", "authKey": k1}))

	// declared 1 byte → the chunk may carry at most 1 + 28 bytes
	var o map[string]any
	json.NewDecoder(do("POST", "/api/items", t1, map[string]any{"hash": strings.Repeat("1", 64), "meta": "m", "chunks": 1, "size": 1}).Body).Decode(&o)
	id := o["item"].(map[string]any)["id"].(string)
	if r := do("PUT", "/api/items/"+id+"/chunks/0", t1, bytes.Repeat([]byte("x"), 1000)); r.StatusCode != 413 {
		t.Fatalf("oversized chunk accepted: %d", r.StatusCode)
	}
	if r := do("PUT", "/api/items/"+id+"/chunks/0", t1, bytes.Repeat([]byte("x"), 29)); r.StatusCode != 200 {
		t.Fatalf("right-sized chunk refused: %d", r.StatusCode)
	}
	if r := do("POST", "/api/items", t1, map[string]any{"hash": strings.Repeat("2", 64), "meta": "m", "chunks": 1, "size": 9 << 20}); r.StatusCode != 400 {
		t.Fatalf("chunk count not matching size accepted: %d", r.StatusCode)
	}

	// password change: old key required, other devices signed out on request
	if r := do("PUT", "/api/password", t1, map[string]any{"oldAuthKey": k2, "authKey": k2, "wrappedKey": "W2"}); r.StatusCode != 403 {
		t.Fatalf("wrong old password accepted: %d", r.StatusCode)
	}
	if r := do("PUT", "/api/password", t1, map[string]any{"oldAuthKey": k1, "authKey": k2, "wrappedKey": "W2", "signOutOthers": true}); r.StatusCode != 204 {
		t.Fatalf("password change: %d", r.StatusCode)
	}
	if r := do("POST", "/api/login", "", map[string]any{"username": "me", "authKey": k1}); r.StatusCode != 401 {
		t.Fatal("old password still works")
	}
	if do("POST", "/api/login", "", map[string]any{"username": "me", "authKey": k2}).StatusCode != 200 {
		t.Fatal("new password refused")
	}
	if do("GET", "/api/me", t2, nil).StatusCode != 401 || do("GET", "/api/me", t1, nil).StatusCode != 200 {
		t.Fatal("sign out others went wrong")
	}

	// headers and no directory listing
	r := do("GET", "/", "", nil)
	if !strings.Contains(r.Header.Get("Content-Security-Policy"), "script-src 'self'") || r.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("security headers missing")
	}
	if do("GET", "/download/", "", nil).StatusCode != 404 || do("GET", "/download/a.apk", "", nil).StatusCode != 200 {
		t.Fatal("listing / download")
	}
}
