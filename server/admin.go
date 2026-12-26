package main

// Admin: the first account administers the server — registration, number of users and every
// user's limits, its own included. Being admin gives no extra room: its limits work like anyone's.
// Admins never see clipboard contents (they are end-to-end encrypted).

import (
	"database/sql"
	"net/http"
	"os"
	"strconv"
)

type limits struct {
	ItemMB  int `json:"itemMB"`  // one item (file/image), MB; 0 = no limit
	QuotaMB int `json:"quotaMB"` // storage per user, MB; 0 = no limit
	Items   int `json:"items"`   // stored items, pinned excluded; 0 = no limit
	Days    int `json:"days"`    // retention in days; 0 = keep forever
}

// migrate adds what came after 1.0. ALTER fails harmlessly when a column already exists.
func migrate(db *sql.DB) {
	for _, c := range []string{"is_admin INTEGER NOT NULL DEFAULT 0", "lim_item_mb INTEGER", "lim_quota_mb INTEGER", "lim_items INTEGER", "lim_days INTEGER"} {
		db.Exec(`ALTER TABLE users ADD COLUMN ` + c)
	}
	db.Exec(`CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)`)
	// servers created before admins existed: the oldest account becomes the admin
	db.Exec(`UPDATE users SET is_admin=1 WHERE id=(SELECT MIN(id) FROM users) AND NOT EXISTS(SELECT 1 FROM users WHERE is_admin=1)`)
}

// Server-wide values: what the admin saved in the UI, otherwise the env/config file value.
func (s *server) settingInt(key string, def int) int {
	var v string
	if s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v) != nil {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func (s *server) registration() string {
	var v string
	if s.db.QueryRow(`SELECT value FROM settings WHERE key='registration'`).Scan(&v) != nil {
		return s.cfg.Registration
	}
	return v
}

func (s *server) maxUsers() int { return s.settingInt("max_users", 0) }

func (s *server) defaults() limits {
	return limits{
		ItemMB:  s.settingInt("default_item_mb", s.cfg.MaxItemMB),
		QuotaMB: s.settingInt("default_quota_mb", s.cfg.QuotaMB),
		Items:   s.settingInt("default_items", s.cfg.MaxItems),
		Days:    s.settingInt("default_days", s.cfg.RetentionDays),
	}
}

// userLimits: the admin's per-user override, or the server default.
func (s *server) userLimits(uid int64) limits {
	var a, b, c, d sql.NullInt64
	s.db.QueryRow(`SELECT lim_item_mb, lim_quota_mb, lim_items, lim_days FROM users WHERE id=?`, uid).Scan(&a, &b, &c, &d)
	def := s.defaults()
	pick := func(n sql.NullInt64, v int) int {
		if n.Valid {
			return int(n.Int64)
		}
		return v
	}
	return limits{pick(a, def.ItemMB), pick(b, def.QuotaMB), pick(c, def.Items), pick(d, def.Days)}
}

func (s *server) isAdmin(uid int64) bool {
	var a bool
	s.db.QueryRow(`SELECT is_admin FROM users WHERE id=?`, uid).Scan(&a)
	return a
}

func (s *server) adminOnly(h func(http.ResponseWriter, *http.Request, *user)) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, u *user) {
		if !s.isAdmin(u.ID) {
			jerr(w, 403, "admin only")
			return
		}
		h(w, r, u)
	})
}

func (s *server) adminRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/admin", s.adminOnly(s.adminOverview))
	m.HandleFunc("PUT /api/admin/server", s.adminOnly(s.adminServer))
	m.HandleFunc("PUT /api/admin/users/{id}", s.adminOnly(s.adminUserLimits))
	m.HandleFunc("DELETE /api/admin/users/{id}", s.adminOnly(s.adminDeleteUser))
}

func (s *server) adminOverview(w http.ResponseWriter, r *http.Request, u *user) {
	rows, err := s.db.Query(`SELECT u.id, u.username, u.is_admin, u.created, u.lim_item_mb, u.lim_quota_mb, u.lim_items, u.lim_days,
		(SELECT COUNT(*) FROM devices d WHERE d.user_id=u.id),
		(SELECT COUNT(*) FROM items i WHERE i.user_id=u.id AND i.deleted=0 AND i.ready=1),
		(SELECT COALESCE(SUM(size),0) FROM items i WHERE i.user_id=u.id AND i.deleted=0)
		FROM users u ORDER BY u.id`)
	if err != nil {
		jerr(w, 500, "db")
		return
	}
	type row struct {
		ID        int64          `json:"id"`
		Username  string         `json:"username"`
		Admin     bool           `json:"admin"`
		Me        bool           `json:"me"`
		Created   int64          `json:"created"`
		Overrides map[string]any `json:"overrides"` // null = server default
		Limits    limits         `json:"limits"`    // effective
		Devices   int            `json:"devices"`
		Items     int            `json:"items"`
		UsedBytes int64          `json:"usedBytes"`
	}
	var users []row
	for rows.Next() {
		var x row
		var a, b, c, d sql.NullInt64
		rows.Scan(&x.ID, &x.Username, &x.Admin, &x.Created, &a, &b, &c, &d, &x.Devices, &x.Items, &x.UsedBytes)
		nv := func(n sql.NullInt64) any {
			if n.Valid {
				return n.Int64
			}
			return nil
		}
		x.Overrides = map[string]any{"itemMB": nv(a), "quotaMB": nv(b), "items": nv(c), "days": nv(d)}
		x.Me = x.ID == u.ID
		users = append(users, x)
	}
	rows.Close()
	for i := range users {
		users[i].Limits = s.userLimits(users[i].ID)
	}
	jout(w, 200, map[string]any{
		"server": map[string]any{"registration": s.registration(), "maxUsers": s.maxUsers(), "defaults": s.defaults(), "users": len(users)},
		"users":  users,
	})
}

func validLimits(l limits) bool {
	const max = 10_000_000
	return l.ItemMB >= 0 && l.QuotaMB >= 0 && l.Items >= 0 && l.Days >= 0 && l.ItemMB <= max && l.QuotaMB <= max && l.Items <= max && l.Days <= max
}

func (s *server) adminServer(w http.ResponseWriter, r *http.Request, u *user) {
	var in struct {
		Registration string `json:"registration"`
		MaxUsers     int    `json:"maxUsers"`
		Defaults     limits `json:"defaults"`
	}
	if !jin(w, r, &in) {
		return
	}
	if (in.Registration != "open" && in.Registration != "closed" && in.Registration != "first") || in.MaxUsers < 0 || !validLimits(in.Defaults) {
		jerr(w, 400, "bad server settings")
		return
	}
	for k, v := range map[string]string{
		"registration": in.Registration, "max_users": strconv.Itoa(in.MaxUsers),
		"default_item_mb": strconv.Itoa(in.Defaults.ItemMB), "default_quota_mb": strconv.Itoa(in.Defaults.QuotaMB),
		"default_items": strconv.Itoa(in.Defaults.Items), "default_days": strconv.Itoa(in.Defaults.Days),
	} {
		s.db.Exec(`INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v)
	}
	go s.janitor()
	s.adminOverview(w, r, u)
}

// adminUserLimits: a null field means "use the server default".
func (s *server) adminUserLimits(w http.ResponseWriter, r *http.Request, u *user) {
	var in struct {
		ItemMB  *int `json:"itemMB"`
		QuotaMB *int `json:"quotaMB"`
		Items   *int `json:"items"`
		Days    *int `json:"days"`
	}
	if !jin(w, r, &in) {
		return
	}
	v := func(p *int) any {
		if p == nil {
			return nil
		}
		return *p
	}
	z := func(p *int) int {
		if p == nil {
			return 0
		}
		return *p
	}
	if !validLimits(limits{z(in.ItemMB), z(in.QuotaMB), z(in.Items), z(in.Days)}) {
		jerr(w, 400, "limits must be 0 or more")
		return
	}
	res, _ := s.db.Exec(`UPDATE users SET lim_item_mb=?, lim_quota_mb=?, lim_items=?, lim_days=? WHERE id=?`,
		v(in.ItemMB), v(in.QuotaMB), v(in.Items), v(in.Days), r.PathValue("id"))
	if n, _ := res.RowsAffected(); n == 0 {
		jerr(w, 404, "no such user")
		return
	}
	go s.janitor()
	s.adminOverview(w, r, u)
}

func (s *server) adminDeleteUser(w http.ResponseWriter, r *http.Request, u *user) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id == u.ID {
		jerr(w, 400, "you cannot delete your own account")
		return
	}
	rows, err := s.db.Query(`SELECT id FROM items WHERE user_id=?`, id)
	if err != nil {
		jerr(w, 500, "db")
		return
	}
	var ids []string
	for rows.Next() {
		var x string
		rows.Scan(&x)
		ids = append(ids, x)
	}
	rows.Close()
	for _, x := range ids {
		os.RemoveAll(s.blobDir(x))
	}
	for _, q := range []string{`DELETE FROM items WHERE user_id=?`, `DELETE FROM devices WHERE user_id=?`, `DELETE FROM pairs WHERE user_id=?`, `DELETE FROM users WHERE id=?`} {
		s.db.Exec(q, id)
	}
	s.adminOverview(w, r, u)
}
