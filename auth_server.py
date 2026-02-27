"""
╔══════════════════════════════════════════════════════════════╗
║         MT5 BOT — AUTH SERVER (Flask + MySQL XAMPP)          ║
║              Untuk testing di localhost / XAMPP              ║
╚══════════════════════════════════════════════════════════════╝

SETUP (XAMPP — 3 langkah saja):
──────────────────────────────────────────────────────────────
1. Buka XAMPP → Start Apache + MySQL

2. Buka browser → http://localhost/phpmyadmin
   → Klik "New" → buat database baru bernama:  mt5bot
   → Klik Create
   (tabel dibuat OTOMATIS saat server pertama dijalankan)

3. Jalankan server ini:
   pip install flask flask-cors mysql-connector-python bcrypt
   python auth_server.py

4. Server berjalan di → http://localhost:5000
   Admin panel      → http://localhost:5000/admin
   (login admin default: username=admin, password=admin123)

5. Di mt5_scalping_bot.py ganti:
   AUTH_SERVER = "http://localhost:5000"

CATATAN:
- Jika MySQL XAMPP pakai password, isi DB_PASSWORD di bawah
- Default XAMPP: user=root, password kosong ("")
- Kalau mau online nanti, tinggal ganti host/user/password
──────────────────────────────────────────────────────────────
"""

from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import mysql.connector
import bcrypt
import hashlib
from datetime import datetime, timedelta
import os

app = Flask(__name__)
CORS(app)

# ─────────────────────────────────────────────
#  ⚙️  CONFIG — ISI SESUAI cPanel KAMU
# ─────────────────────────────────────────────
# ── XAMPP default: host=localhost, user=root, password=""
# ── Kalau MySQL kamu pakai password, isi di DB_PASSWORD
DB_CONFIG = {
    "host":            "localhost",   # XAMPP = localhost
    "port":            3306,
    "user":            "root",        # default XAMPP = root
    "password":        "",            # default XAMPP = kosong. Kalau pakai password isi di sini
    "database":        "mt5bot",      # nama database yg dibuat di phpMyAdmin
    "connect_timeout": 10,
    "autocommit":      False,
}

# Secret key untuk admin panel — bebas diganti, jangan kasih ke orang lain
SECRET_KEY = "MT5BOT_ADMIN_SECRET_2025"

# ─────────────────────────────────────────────
#  DB HELPERS
# ─────────────────────────────────────────────
def get_db():
    return mysql.connector.connect(**DB_CONFIG)

def init_db():
    """Buat tabel otomatis jika belum ada."""
    try:
        conn = get_db()
        cur  = conn.cursor()

        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id           INT AUTO_INCREMENT PRIMARY KEY,
                username     VARCHAR(50)  UNIQUE NOT NULL,
                password     VARCHAR(255) NOT NULL,
                email        VARCHAR(100) DEFAULT '',
                expired      TINYINT(1)  DEFAULT 0 COMMENT '0=tidak bisa login, 1=bisa login',
                expire_date  DATETIME    DEFAULT NULL COMMENT 'NULL=unlimited',
                created_at   DATETIME    DEFAULT CURRENT_TIMESTAMP,
                last_login   DATETIME    DEFAULT NULL,
                note         VARCHAR(255) DEFAULT ''
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS login_log (
                id         INT AUTO_INCREMENT PRIMARY KEY,
                username   VARCHAR(50),
                ip_address VARCHAR(45),
                status     VARCHAR(30),
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_username (username),
                INDEX idx_created  (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        """)

        # Buat akun admin default jika belum ada
        cur.execute("SELECT id FROM users WHERE username='admin'")
        if not cur.fetchone():
            h = bcrypt.hashpw(b"admin123", bcrypt.gensalt()).decode()
            cur.execute("""
                INSERT INTO users (username, password, email, expired, expire_date, note)
                VALUES (%s, %s, %s, 1, %s, 'Default admin — segera ganti password!')
            """, ("admin", h, "admin@mt5bot.com", datetime.now() + timedelta(days=3650)))

        conn.commit()
        cur.close()
        conn.close()
        print("[DB] ✅ Koneksi ke remote MySQL berhasil & tabel siap")
        return True

    except mysql.connector.Error as e:
        print(f"[DB] ❌ Gagal koneksi MySQL: {e}")
        print("[DB] Pastikan:")
        print("     1. DB_HOST, DB_USER, DB_PASSWORD, DB_NAME sudah benar")
        print("     2. Remote MySQL sudah diaktifkan di cPanel")
        print("     3. IP server sudah ditambahkan di cPanel → Remote MySQL")
        return False

def log_attempt(username, ip, status):
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute(
            "INSERT INTO login_log (username, ip_address, status) VALUES (%s, %s, %s)",
            (username, ip, status)
        )
        conn.commit()
        cur.close()
        conn.close()
    except Exception:
        pass

def make_token(username: str) -> str:
    raw = f"{username}:{SECRET_KEY}:{datetime.now().strftime('%Y%m%d')}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]

def verify_token(username: str, token: str) -> bool:
    return token == make_token(username)

# ─────────────────────────────────────────────
#  API ROUTES
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return jsonify({
        "app":     "MT5 Scalping Bot — Auth Server",
        "version": "1.0",
        "status":  "running ✅",
    })

@app.route("/api/ping")
def ping():
    """Bot pakai ini untuk cek koneksi server."""
    return jsonify({"ok": True, "time": datetime.now().strftime("%d/%m/%Y %H:%M:%S")})


# ── LOGIN ─────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def api_login():
    d  = request.get_json(force=True)
    un = d.get("username", "").strip()
    pw = d.get("password", "").strip()
    ip = request.remote_addr

    if not un or not pw:
        return jsonify({"success": False, "message": "Username dan password wajib diisi"}), 400

    try:
        conn = get_db()
        cur  = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE username = %s", (un,))
        user = cur.fetchone()
        cur.close()
        conn.close()
    except mysql.connector.Error as e:
        return jsonify({"success": False, "message": f"Server error: {e}"}), 500

    # Validasi user
    if not user:
        log_attempt(un, ip, "FAIL_NOT_FOUND")
        return jsonify({"success": False, "message": "Username tidak ditemukan"}), 401

    if not bcrypt.checkpw(pw.encode(), user["password"].encode()):
        log_attempt(un, ip, "FAIL_WRONG_PASS")
        return jsonify({"success": False, "message": "Password salah"}), 401

    # Cek expired (kolom expired = 0 → tidak bisa login)
    if int(user["expired"]) == 0:
        log_attempt(un, ip, "FAIL_EXPIRED")
        return jsonify({
            "success": False,
            "message": (
                "❌ Akun kamu belum aktif atau sudah expired.\n"
                "Hubungi admin untuk aktivasi lisensi."
            )
        }), 403

    # Cek expire_date
    if user["expire_date"] and datetime.now() > user["expire_date"]:
        try:
            conn = get_db()
            cur  = conn.cursor()
            cur.execute("UPDATE users SET expired = 0 WHERE id = %s", (user["id"],))
            conn.commit()
            cur.close()
            conn.close()
        except Exception:
            pass
        log_attempt(un, ip, "FAIL_DATE_EXPIRED")
        return jsonify({
            "success": False,
            "message": (
                f"❌ Lisensi kamu sudah habis pada "
                f"{user['expire_date'].strftime('%d/%m/%Y')}.\n"
                f"Hubungi admin untuk perpanjang lisensi."
            )
        }), 403

    # Update last_login
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("UPDATE users SET last_login = %s WHERE id = %s",
                    (datetime.now(), user["id"]))
        conn.commit()
        cur.close()
        conn.close()
    except Exception:
        pass

    log_attempt(un, ip, "SUCCESS")

    exp_str = (
        user["expire_date"].strftime("%d/%m/%Y")
        if user["expire_date"] else "Unlimited"
    )
    return jsonify({
        "success":     True,
        "message":     f"Selamat datang, {un}! 🚀",
        "username":    un,
        "expire_date": exp_str,
        "token":       make_token(un),
    })


# ── REGISTER ─────────────────────────────────
@app.route("/api/register", methods=["POST"])
def api_register():
    d  = request.get_json(force=True)
    un = d.get("username", "").strip()
    pw = d.get("password", "").strip()
    em = d.get("email", "").strip()

    if not un or not pw:
        return jsonify({"success": False, "message": "Username dan password wajib diisi"}), 400
    if len(un) < 4:
        return jsonify({"success": False, "message": "Username minimal 4 karakter"}), 400
    if len(pw) < 6:
        return jsonify({"success": False, "message": "Password minimal 6 karakter"}), 400
    if " " in un:
        return jsonify({"success": False, "message": "Username tidak boleh ada spasi"}), 400

    h = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute(
            "INSERT INTO users (username, password, email, expired) VALUES (%s, %s, %s, 0)",
            (un, h, em)
        )
        conn.commit()
        cur.close()
        conn.close()
    except mysql.connector.IntegrityError:
        return jsonify({"success": False, "message": "Username sudah dipakai, coba yang lain"}), 409
    except mysql.connector.Error as e:
        return jsonify({"success": False, "message": f"Server error: {e}"}), 500

    return jsonify({
        "success": True,
        "message": (
            "✅ Registrasi berhasil!\n\n"
            "Akun kamu sudah terdaftar.\n"
            "Hubungi admin untuk aktivasi lisensi agar bisa login."
        )
    })


# ── LICENSE CHECK (dari bot setiap N menit) ──
@app.route("/api/check", methods=["POST"])
def api_check():
    d  = request.get_json(force=True)
    un = d.get("username", "").strip()
    tk = d.get("token",    "").strip()

    if not verify_token(un, tk):
        return jsonify({"valid": False, "message": "Token tidak valid"}), 401

    try:
        conn = get_db()
        cur  = conn.cursor(dictionary=True)
        cur.execute("SELECT expired, expire_date FROM users WHERE username = %s", (un,))
        user = cur.fetchone()
        cur.close()
        conn.close()
    except Exception as e:
        # Jika DB error saat check, biarkan bot tetap jalan (fail open)
        return jsonify({"valid": True, "message": "DB check error — allowed", "expire_date": "?"}), 200

    if not user:
        return jsonify({"valid": False, "message": "User tidak ditemukan"}), 404

    if int(user["expired"]) == 0:
        return jsonify({"valid": False, "message": "Lisensi expired / dinonaktifkan admin"}), 403

    if user["expire_date"] and datetime.now() > user["expire_date"]:
        return jsonify({"valid": False, "message": "Tanggal lisensi sudah habis"}), 403

    exp_str = (
        user["expire_date"].strftime("%d/%m/%Y")
        if user["expire_date"] else "Unlimited"
    )
    return jsonify({"valid": True, "expire_date": exp_str})


# ── ADMIN: list users ─────────────────────────
@app.route("/api/admin/users")
def admin_users():
    if request.args.get("key") != SECRET_KEY:
        return jsonify({"error": "Unauthorized"}), 401
    try:
        conn = get_db()
        cur  = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT id, username, email, expired, expire_date,
                   created_at, last_login, note
            FROM users ORDER BY id DESC
        """)
        rows = cur.fetchall()
        cur.close()
        conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    for u in rows:
        for k in ["expire_date", "created_at", "last_login"]:
            u[k] = u[k].strftime("%d/%m/%Y %H:%M") if u[k] else None
    return jsonify(rows)


# ── ADMIN: update user ────────────────────────
@app.route("/api/admin/update", methods=["POST"])
def admin_update():
    d = request.get_json(force=True)
    if d.get("key") != SECRET_KEY:
        return jsonify({"error": "Unauthorized"}), 401

    uid     = d.get("id")
    expired = d.get("expired")
    days    = d.get("days")
    note    = d.get("note", "")

    if uid is None or expired is None:
        return jsonify({"error": "id dan expired wajib"}), 400

    exp_date = None
    if days:
        exp_date = datetime.now() + timedelta(days=int(days))

    try:
        conn = get_db()
        cur  = conn.cursor()
        if exp_date:
            cur.execute(
                "UPDATE users SET expired=%s, expire_date=%s, note=%s WHERE id=%s",
                (expired, exp_date, note, uid)
            )
        else:
            cur.execute(
                "UPDATE users SET expired=%s, note=%s WHERE id=%s",
                (expired, note, uid)
            )
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify({"success": True, "message": "User berhasil diupdate"})


# ── ADMIN: login log ──────────────────────────
@app.route("/api/admin/logs")
def admin_logs():
    if request.args.get("key") != SECRET_KEY:
        return jsonify({"error": "Unauthorized"}), 401
    limit = int(request.args.get("limit", 100))
    try:
        conn = get_db()
        cur  = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT * FROM login_log ORDER BY created_at DESC LIMIT %s",
            (limit,)
        )
        rows = cur.fetchall()
        cur.close()
        conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    for r in rows:
        if r["created_at"]:
            r["created_at"] = r["created_at"].strftime("%d/%m/%Y %H:%M:%S")
    return jsonify(rows)


# ── ADMIN: delete user ────────────────────────
@app.route("/api/admin/delete", methods=["POST"])
def admin_delete():
    d = request.get_json(force=True)
    if d.get("key") != SECRET_KEY:
        return jsonify({"error": "Unauthorized"}), 401
    uid = d.get("id")
    if not uid:
        return jsonify({"error": "id wajib"}), 400
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("DELETE FROM users WHERE id = %s AND username != 'admin'", (uid,))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"success": True})


# ── ADMIN PANEL HTML ──────────────────────────
@app.route("/admin")
def admin_panel():
    return render_template_string(ADMIN_HTML, sk=SECRET_KEY)


# ─────────────────────────────────────────────
#  ADMIN HTML
# ─────────────────────────────────────────────
ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MT5 Bot — Admin Panel</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&display=swap');
*{box-sizing:border-box;margin:0;padding:0}
body{background:#07070e;color:#dde0f0;font-family:'JetBrains Mono',monospace;font-size:13px;min-height:100vh}
::-webkit-scrollbar{width:6px;height:6px}::-webkit-scrollbar-track{background:#0e0e1a}::-webkit-scrollbar-thumb{background:#2a2a44;border-radius:3px}
header{background:linear-gradient(90deg,#f0c040 0%,#ffaa00 100%);padding:0 28px;height:54px;display:flex;align-items:center;justify-content:space-between;position:sticky;top:0;z-index:30;box-shadow:0 2px 20px #0008}
header h1{color:#07070e;font-size:15px;font-weight:700;letter-spacing:.02em}
header .hright{display:flex;align-items:center;gap:16px}
header span{color:#07070e;font-size:11px;opacity:.65}
.wrap{max-width:1200px;margin:0 auto;padding:24px 16px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:24px}
.sbox{background:#11111c;border:1px solid #1c1c2e;border-radius:10px;padding:18px 14px;text-align:center;transition:.2s}
.sbox:hover{border-color:#f0c04060;transform:translateY(-2px)}
.snum{font-size:30px;font-weight:700;color:#f0c040;line-height:1}
.slbl{font-size:10px;color:#44445a;margin-top:6px;letter-spacing:.08em;text-transform:uppercase}
.card{background:#11111c;border:1px solid #1c1c2e;border-radius:10px;margin-bottom:20px;overflow:hidden}
.card-hdr{display:flex;justify-content:space-between;align-items:center;padding:16px 20px;border-bottom:1px solid #1c1c2e}
.card-hdr h2{color:#f0c040;font-size:13px;font-weight:700}
.card-body{padding:0}
table{width:100%;border-collapse:collapse}
th{text-align:left;padding:10px 14px;color:#44445a;font-size:10px;border-bottom:1px solid #181828;letter-spacing:.08em;text-transform:uppercase;background:#0e0e1a}
td{padding:10px 14px;border-bottom:1px solid #141424;font-size:12px;vertical-align:middle}
tr:last-child td{border-bottom:none}
tr:hover td{background:#13132210}
.badge{display:inline-flex;align-items:center;gap:5px;padding:3px 12px;border-radius:20px;font-size:11px;font-weight:700}
.bon{background:#00ff8812;color:#00ff88;border:1px solid #00ff8830}
.boff{background:#ff446612;color:#ff4466;border:1px solid #ff446630}
.bblu{background:#4488ff12;color:#4488ff;border:1px solid #4488ff30}
button,.btn{font-family:inherit;cursor:pointer;border:none;border-radius:5px;font-size:11px;font-weight:700;padding:6px 14px;transition:.15s}
.btn-y{background:#f0c040;color:#07070e}.btn-y:hover{background:#ffd060;transform:translateY(-1px)}
.btn-r{background:#ff446620;color:#ff4466;border:1px solid #ff446640}.btn-r:hover{background:#ff4466;color:#fff}
.btn-b{background:#4488ff20;color:#4488ff;border:1px solid #4488ff40}.btn-b:hover{background:#4488ff;color:#fff}
.btn-g{background:#00ff8820;color:#00ff88;border:1px solid #00ff8840}.btn-g:hover{background:#00ff88;color:#000}
.btn-ghost{background:transparent;color:#44445a;border:1px solid #2a2a40}.btn-ghost:hover{color:#dde0f0;border-color:#4a4a60}
.row{display:flex;gap:10px}
.overlay{display:none;position:fixed;inset:0;background:#000c;z-index:50;align-items:center;justify-content:center;backdrop-filter:blur(2px)}
.overlay.show{display:flex}
.modal{background:#11111c;border:1px solid #2a2a44;border-radius:12px;padding:28px;min-width:400px;max-width:95vw;box-shadow:0 20px 60px #0008}
.modal h3{color:#f0c040;margin-bottom:20px;font-size:15px;display:flex;align-items:center;gap:8px}
label{display:block;color:#44445a;font-size:10px;margin:12px 0 4px;letter-spacing:.06em;text-transform:uppercase}
input[type=text],input[type=number],input[type=email],input[type=password],select,textarea{width:100%;background:#0e0e1a;border:1px solid #2a2a40;color:#dde0f0;padding:9px 12px;border-radius:6px;font-family:inherit;font-size:12px;transition:.15s}
input:focus,select:focus{outline:none;border-color:#f0c040;box-shadow:0 0 0 2px #f0c04020}
.search{background:#0e0e1a;border:1px solid #2a2a40;color:#dde0f0;padding:8px 14px;border-radius:6px;font-family:inherit;font-size:12px;width:240px}
.search:focus{outline:none;border-color:#f0c040}
.tabs{display:flex;gap:2px;background:#0e0e1a;padding:3px;border-radius:7px}
.tab{padding:7px 18px;border-radius:5px;cursor:pointer;font-size:11px;font-weight:700;color:#44445a;border:none;background:none;font-family:inherit;transition:.15s}
.tab.active{background:#1c1c2e;color:#f0c040}
.tab:hover:not(.active){color:#888}
.toast{position:fixed;bottom:24px;right:24px;padding:14px 22px;border-radius:8px;font-weight:700;font-size:13px;z-index:200;display:none;box-shadow:0 8px 30px #0006;animation:slideup .3s}
@keyframes slideup{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.log-status{display:inline-block;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700}
.log-ok{background:#00ff8815;color:#00ff88}.log-fail{background:#ff446615;color:#ff4466}.log-warn{background:#f0c04015;color:#f0c040}
.empty{text-align:center;padding:40px;color:#333348;font-size:12px}
.confirm-bar{background:#ff446610;border:1px solid #ff446630;border-radius:6px;padding:10px 14px;margin-top:12px;font-size:11px;color:#ff4466;display:none}
</style>
</head>
<body>

<header>
  <h1>⚡ MT5 SCALPING BOT — ADMIN PANEL</h1>
  <div class="hright">
    <span id="clk"></span>
    <span id="dbStatus" class="badge bblu">● DB</span>
  </div>
</header>

<div class="wrap">

  <!-- Stats -->
  <div class="stats">
    <div class="sbox"><div class="snum" id="sT">—</div><div class="slbl">Total User</div></div>
    <div class="sbox"><div class="snum" id="sA" style="color:#00ff88">—</div><div class="slbl">Aktif</div></div>
    <div class="sbox"><div class="snum" id="sE" style="color:#ff4466">—</div><div class="slbl">Expired</div></div>
    <div class="sbox"><div class="snum" id="sN" style="color:#4488ff">—</div><div class="slbl">Baru 7 Hari</div></div>
  </div>

  <!-- Tabs -->
  <div class="row" style="margin-bottom:16px">
    <div class="tabs">
      <button class="tab active" onclick="switchTab('users',this)">👥 Users</button>
      <button class="tab" onclick="switchTab('logs',this)">📋 Login Log</button>
    </div>
    <div style="flex:1"></div>
    <input class="search" id="searchBox" placeholder="🔍 Cari username / email..." oninput="filterTable()" style="display:none">
    <button class="btn-y" onclick="openAddUser()">+ Tambah User</button>
  </div>

  <!-- Users Table -->
  <div id="tabUsers">
    <div class="card">
      <table>
        <thead><tr>
          <th>#</th><th>Username</th><th>Email</th>
          <th>Status</th><th>Expire Date</th>
          <th>Terdaftar</th><th>Last Login</th><th>Note</th><th>Aksi</th>
        </tr></thead>
        <tbody id="tbl"></tbody>
      </table>
    </div>
  </div>

  <!-- Logs Table -->
  <div id="tabLogs" style="display:none">
    <div class="card">
      <table>
        <thead><tr>
          <th>#</th><th>Username</th><th>IP</th><th>Status</th><th>Waktu</th>
        </tr></thead>
        <tbody id="logTbl"></tbody>
      </table>
    </div>
  </div>

</div><!-- .wrap -->

<!-- Modal Edit/Add -->
<div class="overlay" id="ov">
  <div class="modal">
    <h3 id="modalTitle">✏️ Edit User</h3>
    <input type="hidden" id="eId">

    <label>Username</label>
    <input id="eUn" type="text" placeholder="username">

    <label>Password <span id="passHint" style="color:#44445a;font-size:10px;text-transform:none">(kosong = tidak diubah)</span></label>
    <input id="ePass" type="password" placeholder="●●●●●●">

    <label>Email</label>
    <input id="eEmail" type="email" placeholder="user@email.com">

    <label>Status Lisensi</label>
    <select id="eExp">
      <option value="1">✅ AKTIF — bisa login (expired = 1)</option>
      <option value="0">❌ EXPIRED — tidak bisa login (expired = 0)</option>
    </select>

    <label>Perpanjang lisensi (hari dari sekarang)</label>
    <input id="eDays" type="number" placeholder="30 = 1 bulan · 90 = 3 bulan · 365 = 1 tahun · 0 = unlimited">

    <label>Catatan Admin</label>
    <input id="eNote" type="text" placeholder="misal: paket 1 bulan / VIP">

    <div id="confirmDelete" class="confirm-bar">
      ⚠️ Yakin hapus user ini? Aksi tidak bisa dibatalkan.
      <div class="row" style="margin-top:8px">
        <button class="btn-r" onclick="confirmDelete()">Ya, Hapus</button>
        <button class="btn-ghost" onclick="document.getElementById('confirmDelete').style.display='none'">Batal</button>
      </div>
    </div>

    <div class="row" style="margin-top:20px">
      <button class="btn-y" onclick="saveUser()">💾 Simpan</button>
      <button class="btn-r" id="btnDel" onclick="showDeleteConfirm()" style="display:none">🗑 Hapus</button>
      <button class="btn-ghost" onclick="closeM()">✕ Tutup</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const SK = "{{ sk }}";
let allUsers = [];
let currentTab = 'users';
let deleteId = null;

// ── Tab switch
function switchTab(tab, el) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  currentTab = tab;
  document.getElementById('tabUsers').style.display = tab==='users' ? '' : 'none';
  document.getElementById('tabLogs').style.display  = tab==='logs'  ? '' : 'none';
  document.getElementById('searchBox').style.display = tab==='users' ? '' : 'none';
  if (tab === 'logs') loadLogs();
}

// ── Load users
async function load() {
  try {
    const r = await fetch('/api/admin/users?key='+SK);
    if (!r.ok) { renderEmpty('tbl','Gagal load data'); return; }
    allUsers = await r.json();
    renderUsers(allUsers);
    updateStats(allUsers);
    document.getElementById('dbStatus').textContent = '● DB Online';
    document.getElementById('dbStatus').className = 'badge bon';
  } catch(e) {
    document.getElementById('dbStatus').textContent = '● DB Error';
    document.getElementById('dbStatus').className = 'badge boff';
    renderEmpty('tbl','Tidak bisa terhubung ke server');
  }
}

function updateStats(data) {
  let a=0,e=0,n=0,now=Date.now(),week=7*864e5;
  data.forEach(u => {
    if (u.expired==1) a++; else e++;
    if (u.created_at) { let d=pd(u.created_at); if(d&&now-d<week) n++; }
  });
  document.getElementById('sT').textContent = data.length;
  document.getElementById('sA').textContent = a;
  document.getElementById('sE').textContent = e;
  document.getElementById('sN').textContent = n;
}

function pd(s) {
  if (!s) return null;
  let p=s.split(' '), dm=p[0].split('/');
  return new Date(`${dm[2]}-${dm[1]}-${dm[0]}`);
}

function renderUsers(data) {
  if (!data.length) { renderEmpty('tbl','Belum ada user terdaftar'); return; }
  let h = '';
  data.forEach(u => {
    const badge = u.expired==1
      ? '<span class="badge bon">● AKTIF</span>'
      : '<span class="badge boff">● EXPIRED</span>';
    const expTxt = u.expire_date
      ? `<span style="color:${isExpiringSoon(u.expire_date)?'#f0c040':'#aaa'}">${u.expire_date}</span>`
      : '<span style="color:#4488ff">Unlimited</span>';
    h += `<tr>
      <td style="color:#33334a">#${u.id}</td>
      <td><span style="color:#f0c040;font-weight:700">${esc(u.username)}</span></td>
      <td style="color:#666">${esc(u.email||'—')}</td>
      <td>${badge}</td>
      <td style="font-size:11px">${expTxt}</td>
      <td style="color:#444;font-size:11px">${u.created_at||'—'}</td>
      <td style="color:#444;font-size:11px">${u.last_login||'Belum pernah'}</td>
      <td style="color:#555;font-size:11px;max-width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(u.note||'')}">${esc(u.note||'—')}</td>
      <td><button class="btn-b" onclick='openEdit(${JSON.stringify(u)})'>Edit</button></td>
    </tr>`;
  });
  document.getElementById('tbl').innerHTML = h;
}

function isExpiringSoon(dateStr) {
  if (!dateStr) return false;
  let d = pd(dateStr);
  return d && (d - Date.now()) < 7*864e5;
}

function renderEmpty(id, msg) {
  document.getElementById(id).innerHTML =
    `<tr><td colspan="9" class="empty">${msg}</td></tr>`;
}

function filterTable() {
  const q = document.getElementById('searchBox').value.toLowerCase();
  renderUsers(allUsers.filter(u =>
    u.username.toLowerCase().includes(q) ||
    (u.email||'').toLowerCase().includes(q) ||
    (u.note||'').toLowerCase().includes(q)
  ));
}

// ── Load logs
async function loadLogs() {
  try {
    const r = await fetch('/api/admin/logs?key='+SK+'&limit=200');
    const logs = await r.json();
    if (!logs.length) { renderEmpty('logTbl','Belum ada log login'); return; }
    let h = '';
    logs.forEach((l,i) => {
      const sc = l.status==='SUCCESS' ? 'log-ok'
                : l.status.includes('EXPIRED') ? 'log-warn' : 'log-fail';
      h += `<tr>
        <td style="color:#33334a">#${l.id}</td>
        <td style="color:#f0c040">${esc(l.username||'?')}</td>
        <td style="color:#555;font-size:11px">${esc(l.ip_address||'?')}</td>
        <td><span class="log-status ${sc}">${esc(l.status)}</span></td>
        <td style="color:#444;font-size:11px">${l.created_at||'—'}</td>
      </tr>`;
    });
    document.getElementById('logTbl').innerHTML = h;
  } catch(e) {
    renderEmpty('logTbl','Gagal load log');
  }
}

// ── Modal helpers
function openEdit(u) {
  deleteId = u.id;
  document.getElementById('modalTitle').textContent = '✏️ Edit User';
  document.getElementById('eId').value    = u.id;
  document.getElementById('eUn').value   = u.username;
  document.getElementById('eUn').readOnly = true;
  document.getElementById('ePass').value  = '';
  document.getElementById('eEmail').value = u.email||'';
  document.getElementById('eExp').value   = u.expired;
  document.getElementById('eDays').value  = '';
  document.getElementById('eNote').value  = u.note||'';
  document.getElementById('passHint').style.display = '';
  document.getElementById('btnDel').style.display = u.username!=='admin' ? '' : 'none';
  document.getElementById('confirmDelete').style.display = 'none';
  document.getElementById('ov').classList.add('show');
}

function openAddUser() {
  deleteId = null;
  document.getElementById('modalTitle').textContent = '➕ Tambah User Baru';
  document.getElementById('eId').value    = '';
  document.getElementById('eUn').value   = '';
  document.getElementById('eUn').readOnly = false;
  document.getElementById('ePass').value  = '';
  document.getElementById('eEmail').value = '';
  document.getElementById('eExp').value   = '1';
  document.getElementById('eDays').value  = '30';
  document.getElementById('eNote').value  = '';
  document.getElementById('passHint').style.display = 'none';
  document.getElementById('btnDel').style.display = 'none';
  document.getElementById('confirmDelete').style.display = 'none';
  document.getElementById('ov').classList.add('show');
}

function closeM() {
  document.getElementById('ov').classList.remove('show');
}

async function saveUser() {
  const id      = document.getElementById('eId').value;
  const un      = document.getElementById('eUn').value.trim();
  const pw      = document.getElementById('ePass').value.trim();
  const em      = document.getElementById('eEmail').value.trim();
  const expired = document.getElementById('eExp').value;
  const days    = document.getElementById('eDays').value;
  const note    = document.getElementById('eNote').value.trim();

  if (!un) { toast('Username wajib diisi!','#ff4466'); return; }

  if (!id) {
    // Tambah user baru via register API + langsung update status
    if (!pw) { toast('Password wajib untuk user baru!','#ff4466'); return; }
    const reg = await post('/api/register', {username:un, password:pw, email:em});
    if (!reg.success) { toast('❌ '+reg.message,'#ff4466'); return; }
    // Setelah register, cari id user baru dan update status
    await new Promise(r => setTimeout(r, 300));
    const users = await (await fetch('/api/admin/users?key='+SK)).json();
    const newU  = users.find(u => u.username === un);
    if (newU) {
      const body = {key:SK, id:newU.id, expired:+expired, note};
      if (days) body.days = +days;
      await post('/api/admin/update', body);
    }
    toast('✅ User berhasil ditambahkan!');
  } else {
    const body = {key:SK, id:+id, expired:+expired, note};
    if (days) body.days = +days;
    // Update password jika diisi
    if (pw) body.new_password = pw;
    const r = await post('/api/admin/update', body);
    if (!r.success && !r.message) { toast('❌ '+(r.error||'Gagal'),'#ff4466'); return; }
    toast('✅ User berhasil diupdate!');
  }

  closeM(); load();
}

function showDeleteConfirm() {
  document.getElementById('confirmDelete').style.display = '';
}

async function confirmDelete() {
  if (!deleteId) return;
  const r = await post('/api/admin/delete', {key:SK, id:deleteId});
  if (r.success) { toast('🗑 User dihapus'); closeM(); load(); }
  else toast('❌ '+(r.error||'Gagal hapus'),'#ff4466');
}

async function post(url, body) {
  try {
    const r = await fetch(url, {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify(body)
    });
    return await r.json();
  } catch(e) {
    return {success:false, error: String(e)};
  }
}

function toast(msg, color='#00ff88') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.background = color;
  t.style.color = color==='#00ff88' ? '#000' : '#fff';
  t.style.display = 'block';
  setTimeout(() => t.style.display='none', 3000);
}

function esc(s) {
  return String(s)
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// Clock + init
setInterval(() => {
  document.getElementById('clk').textContent = new Date().toLocaleString('id-ID');
}, 1000);

document.getElementById('searchBox').style.display = '';
load();
setInterval(load, 30000);
</script>
</body>
</html>
"""

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    ok = init_db()
    if not ok:
        print("\n⚠️  Server tetap jalan tapi DB belum tersambung.")
        print("    Edit DB_CONFIG lalu restart server.\n")

    port = 5000  # ganti jika ingin port lain
    print(f"\n{'='*55}")
    print(f"  MT5 BOT AUTH SERVER — BERJALAN DI PORT {port}")
    print(f"  API  : http://localhost:{port}")
    print(f"  Admin: http://localhost:{port}/admin")
    print(f"  Login admin default: admin / admin123")
    print(f"{'='*55}\n")
    app.run(host="0.0.0.0", port=port, debug=False)