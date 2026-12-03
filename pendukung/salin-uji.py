#!/usr/bin/env python3
"""salin-uji.py - membuat dan menyinkronkan SITUS SALINAN untuk pengujian (berkas lewat rsync, database ditarik dari produksi).

Pakai (root):
  python3 salin-uji.py [cek]               lihat rencana: situs, ukuran, database, vhost. TIDAK mengubah apa pun
  python3 salin-uji.py buat                buat salinan (atau tarik ulang dari situs asli bila sudah ada) untuk semua situs
  python3 salin-uji.py buat --hanya uji-jurnal.stai-ali.ac.id
  python3 salin-uji.py status              cek salinan yang sudah ada (HTTP lewat domain uji)
  python3 salin-uji.py hapus uji-jurnal.stai-ali.ac.id   hapus vhost, berkas, database, dan akun salinan itu
  python3 salin-uji.py sync                samakan salinan yang SUDAH ADA dengan keadaan terbaru situs asli (web + database)
  python3 salin-uji.py sync --web          hanya berkas web (rsync); --db hanya database; boleh ditambah --hanya <domain uji>
                                           Penanda dan akun uji yang pernah ditanam di salinan ikut hilang (salinan = situs asli)
  python3 salin-uji.py baseline            simpan snapshot BERSIH situs uji (untuk 'reset'). Ulangi untuk memperbarui baseline
  python3 salin-uji.py reset               kembalikan situs uji ke baseline: berkas asing (malware uji) dihapus, database dipulihkan
  python3 salin-uji.py reset --hanya uji-jurnal.stai-ali.ac.id
  python3 salin-uji.py alamat              WordPress salinan yang SUDAH ADA: ganti alamat situs asli -> domain uji di database
                                           dan CSS/JS uploads (tanpa menarik ulang dari produksi). Lalu ulangi 'baseline'
  python3 salin-uji.py log                 lihat hasil terakhir dan apakah masih berjalan (langsung selesai)
'baseline' dan 'reset' HANYA menyentuh 3 situs uji di /var/www/uji dan tidak pernah berjalan otomatis; Anda sendiri yang menjalankannya.
'buat', 'sync', 'baseline', 'reset', dan 'hapus' cukup dijalankan biasa: kemajuan tampil di layar dan prompt kembali saat selesai. Kalau SSH putus,
proses tetap lanjut sampai selesai dan semua keluarannya tersimpan di /var/log/salin-uji/. Tidak perlu nohup atau tail.
Syarat: record DNS domain uji di Cloudflare dengan Proxy aktif (awan oranye), dan real_ip Nginx untuk Cloudflare.
Opsi: --ip 203.0.113.7 (IP tambahan yang boleh mengakses salinan; IP_KANTOR dan IP_KANTOR_TETAP di /etc/web-integrity.env selalu diizinkan.
      Bila IP_KANTOR berubah (DDNS), ip-kantor-sync.sh ikut memperbarui /etc/nginx/conf.d/uji-izin.conf)

Yang dilakukan "buat" untuk tiap situs:
  1. rsync folder situs produksi -> /var/www/uji/<domain-uji>/ (di luar /var/www/html, supaya M1 tidak menganggapnya berkas baru)
  2. mysqldump database produksi (sebagai root lewat socket) -> database uji_<nama> dengan akun dan kata sandi sendiri
  3. menyesuaikan konfigurasi: kredensial database, alamat situs (WordPress/OJS), folder berkas OJS, jalur absolut
  3b. WordPress: SEMUA alamat situs asli di database (isi tulisan, Elementor, slider, opsi tema/widget, data berseri PHP
      dan JSON) dan di berkas CSS/JS/JSON buatan plugin di wp-content/uploads diganti ke domain uji. Tanpa ini gambar
      slider tetap diambil dari situs asli dan ditolak browser (CORS), dan klik tautan pindah ke produksi
  4. mematikan email keluar (WordPress: mu-plugin; OJS: mailer log) supaya salinan tidak mengirim email ke pengguna sungguhan
  5. vhost Nginx dari blok server produksi: server_name/root diganti, hanya IP yang diizinkan (geo atas IP asli setelah real_ip), noindex
  6. log salinan ditulis TERPISAH di /var/log/nginx/uji/ (format log sama dengan produksi), supaya lalu lintas uji tidak
     tercampur ke log produksi yang dianalisis ip-report, cf-guard, SOC-IR, dan metrik baseline/evaluasi
Produksi hanya DIBACA. Kata sandi akun salinan disimpan di /root/uji-salinan/<domain>.env (root 600) dan tidak dicetak.
"""
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys

LOG_JALAN = "/var/log/salin-uji"      # log setiap 'buat'/'hapus'
KUNCI = "/run/salin-uji.lock"         # mencegah dua 'buat'/'hapus' berjalan bersamaan

SITUS = [  # (domain produksi, domain uji)
    ("stai-ali.ac.id", "uji.stai-ali.ac.id"),
    ("jurnal.stai-ali.ac.id", "uji-jurnal.stai-ali.ac.id"),
    ("library.stai-ali.ac.id", "uji-library.stai-ali.ac.id"),
]
TUJUAN = "/var/www/uji"
RAHASIA = "/root/uji-salinan"
BASELINE = "/var/opt/BACKUP/uji-baseline"   # snapshot situs uji BERSIH untuk 'reset' (hanya menyentuh /var/www/uji)
WEBROOT = "/var/www/html"
NGX_AVAIL, NGX_EN = "/etc/nginx/sites-available", "/etc/nginx/sites-enabled"
NGX_IZIN = "/etc/nginx/conf.d/uji-izin.conf"
LOG_UJI = "/var/log/nginx/uji"
LOGROTATE_UJI = "/etc/logrotate.d/nginx-uji"


def sh(cmd, inp=None, cek=True):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), input=inp, capture_output=True, text=True,
                       executable="/bin/bash" if isinstance(cmd, str) else None)
    if cek and r.returncode != 0:
        raise RuntimeError("perintah gagal: %s\n%s" % (cmd if isinstance(cmd, str) else " ".join(cmd), r.stderr.strip()[-800:]))
    return r.stdout


def sql(q, db=None):
    """perintah lewat stdin, supaya kata sandi tidak terlihat di daftar proses"""
    return sh(["mysql", "-N", "-B"] + ([db] if db else []), inp=q)


def info(m): print("  " + m)
def ok(m): print("  [ OK ] " + m)
def warn(m): print("  [WARN] " + m)


# ------------------------------------------------------------------ nginx
def nginx_berkas():
    """{path: isi} dari nginx -T"""
    out = sh("nginx -T 2>/dev/null", cek=False)
    berkas, cur = {}, None
    for line in out.splitlines(keepends=True):
        m = re.match(r"^# configuration file (.+):\s*$", line)
        if m:
            cur = m.group(1); berkas[cur] = ""; continue
        if cur:
            berkas[cur] += line
    return berkas


def blok_server(teks):
    """daftar (awal, akhir) blok 'server { ... }' tingkat atas di sebuah berkas"""
    hasil, i, n = [], 0, len(teks)
    while True:
        m = re.compile(r"(^|\n)\s*server\s*\{").search(teks, i)
        if not m:
            return hasil
        a = m.start() + (1 if m.group(1) else 0); j = m.end(); d = 1; q = None
        while j < n and d:
            c = teks[j]
            if q:
                if c == q and teks[j - 1] != "\\":
                    q = None
            elif c in "\"'":
                q = c
            elif c == "#":
                j = teks.find("\n", j); j = n if j < 0 else j; continue
            elif c == "{":
                d += 1
            elif c == "}":
                d -= 1
            j += 1
        hasil.append((a, j)); i = j


def nama_server(blok):
    s = set()
    for m in re.finditer(r"^\s*server_name\s+([^;]+);", blok, re.M):
        s.update(m.group(1).split())
    return s


def cari_vhost(domain):
    for path, teks in nginx_berkas().items():
        if not path.startswith("/etc/nginx/") or "/uji-" in path:
            continue
        bl = [teks[a:b] for a, b in blok_server(teks) if domain in nama_server(teks[a:b])]
        if bl:
            return path, bl
    return None, []


def ganti_domain(teks, src, dst):
    return re.sub(r"(?<![\w.-])(?:www\.)?" + re.escape(src) + r"(?![\w-])", dst, teks)


def vhost_uji(blok_list, src, dst, src_dir, dst_dir):
    out = []
    for b in blok_list:
        b = re.sub(r"^(\s*)server_name\s+[^;]+;", lambda m: "%sserver_name %s;\n%s# salinan uji: hanya IP yang diizinkan, tidak diindeks mesin pencari\n"
                   "%sif ($uji_boleh = 0) { return 403; }\n%sadd_header X-Robots-Tag \"noindex, nofollow\" always;"
                   % (m.group(1), dst, m.group(1), m.group(1), m.group(1)), b, count=1, flags=re.M)
        b = b.replace(src_dir, dst_dir)
        b = "".join(l if re.match(r"\s*ssl_", l) else ganti_domain(l, src, dst) for l in b.splitlines(keepends=True))
        b = re.sub(r"\s+default_server", "", b)
        b = re.sub(r"(^\s*(?:access|error)_log\s+)(/\S+?)(;|\s)", lambda m: m.group(1) + "%s/%s_%s.log" % (
            LOG_UJI, dst, "access" if "access" in m.group(1) else "error") + m.group(3), b, flags=re.M)
        for jenis in ("access", "error"):  # vhost tanpa direktif log: tetap ditulis terpisah
            if not re.search(r"^\s*%s_log\s" % jenis, b, re.M):
                b = re.sub(r"^(\s*)(server_name [^;]+;)", lambda m: "%s%s\n%s%s_log %s/%s_%s.log;" % (
                    m.group(1), m.group(2), m.group(1), jenis, LOG_UJI, dst, jenis), b, count=1, flags=re.M)
        out.append(b)
    return "# dibuat oleh salin-uji.py dari vhost %s - JANGAN disunting manual, jalankan ulang salin-uji.py\n\n" % src + "\n\n".join(out) + "\n"


def izin_tambahan_lama():
    """IP tambahan (--ip) yang sudah ada di uji-izin.conf: ditandai '# tambahan', dipertahankan saat berkas ditulis ulang."""
    out = []
    try:
        for ln in open(NGX_IZIN):
            m = re.match(r"^\s*([0-9a-fA-F:.]+(?:/\d+)?)\s+1;\s*#\s*tambahan", ln)
            if m:
                out.append(m.group(1))
    except OSError:
        pass
    return out


def tulis_izin(ips, tambahan=()):
    """geo membaca alamat pengunjung SETELAH real_ip Cloudflare diproses. Header CF-Connecting-IP
    hanya dipercaya bila koneksi datang dari rentang IP Cloudflare, jadi header palsu dari akses
    langsung ke server diabaikan. geo juga menerima CIDR dan IPv6.
    IP dari --ip ditandai '# tambahan' supaya ip-kantor-sync.sh tidak membuangnya saat IP kantor berubah."""
    tambahan = list(dict.fromkeys(list(tambahan) + izin_tambahan_lama()))
    ips = list(dict.fromkeys(list(ips) + tambahan))
    baris = "\n".join("    %s 1;%s" % (ip, "   # tambahan" if ip in tambahan else "") for ip in ips)
    isi = ("# dibuat oleh salin-uji.py / ip-kantor-sync.sh: IP yang boleh membuka situs salinan uji-*.\n"
           "geo $uji_boleh {\n    default 0;\n%s\n}\n" % baris)
    open(NGX_IZIN, "w").write(isi)


def realip_aktif():
    """True bila Nginx mempercayai CF-Connecting-IP hanya dari rentang Cloudflare (tingkat http)."""
    r = subprocess.run(["nginx", "-T"], capture_output=True, text=True)
    t = r.stdout
    return bool(re.search(r"(?m)^\s*real_ip_header\s+CF-Connecting-IP\s*;", t, re.I)) and \
        len(re.findall(r"(?m)^\s*set_real_ip_from\s", t)) >= 10


# ------------------------------------------------------------------ aplikasi
def rx_define(teks, nama):
    m = re.search(r"define\(\s*['\"]%s['\"]\s*,\s*['\"]([^'\"]*)['\"]" % nama, teks)
    return m.group(1) if m else None


def set_define(teks, nama, nilai):
    pola = r"(define\(\s*['\"]%s['\"]\s*,\s*)(['\"])[^'\"]*\2" % nama
    if re.search(pola, teks):
        return re.sub(pola, lambda m: m.group(1) + "'" + nilai + "'", teks, count=1)
    return teks


def rx_larik(teks, kunci):
    m = re.search(r"['\"]%s['\"]\s*=>\s*['\"]([^'\"]*)['\"]" % kunci, teks)
    return m.group(1) if m else None


def set_larik(teks, kunci, nilai):
    return re.sub(r"(['\"]%s['\"]\s*=>\s*)(['\"])[^'\"]*\2" % kunci, lambda m: m.group(1) + "'" + nilai + "'", teks, count=1)


def ini_baca(teks, bagian, kunci):
    cur = None
    for line in teks.splitlines():
        m = re.match(r"^\s*\[([^\]]+)\]", line)
        if m:
            cur = m.group(1).strip(); continue
        if cur == bagian:
            m = re.match(r"^\s*%s\s*=\s*\"?([^\"\r\n]*)\"?" % re.escape(kunci), line)
            if m:
                return m.group(1).strip()
    return None


def ini_tulis(teks, bagian, kunci, nilai):
    out, cur, done = [], None, False
    for line in teks.splitlines(keepends=True):
        m = re.match(r"^\s*\[([^\]]+)\]", line)
        if m:
            cur = m.group(1).strip()
        elif cur == bagian and not done and re.match(r"^\s*%s\s*=" % re.escape(kunci), line):
            eol = "\r\n" if line.endswith("\r\n") else "\n"
            line = '%s = "%s"%s' % (kunci, nilai, eol) if '"' in line else "%s = %s%s" % (kunci, nilai, eol); done = True
        out.append(line)
    return "".join(out)


def kenali(site_dir):
    if os.path.isfile(os.path.join(site_dir, "wp-config.php")):
        t = open(os.path.join(site_dir, "wp-config.php"), errors="replace").read()
        m = re.search(r"\$table_prefix\s*=\s*['\"]([^'\"]+)['\"]", t)
        return {"app": "WordPress", "conf": "wp-config.php", "db": rx_define(t, "DB_NAME"), "prefix": m.group(1) if m else "wp_"}
    if os.path.isfile(os.path.join(site_dir, "config.inc.php")):
        t = open(os.path.join(site_dir, "config.inc.php"), errors="replace").read()
        return {"app": "OJS", "conf": "config.inc.php", "db": ini_baca(t, "database", "name"), "files_dir": ini_baca(t, "files", "files_dir")}
    p = os.path.join(site_dir, "config", "database.php")  # SLiMS 9: return ['nodes' => ['SLiMS' => ['database' => ...]]]
    if os.path.isfile(p):
        t = open(p, errors="replace").read()
        if rx_larik(t, "database"):
            return {"app": "SLiMS", "conf": "config/database.php", "db": rx_larik(t, "database"), "gaya": "larik"}
    for rel in ("config/sysconfig.local.inc.php", "sysconfig.local.inc.php"):  # SLiMS lama: define('DB_NAME', ...)
        p = os.path.join(site_dir, rel)
        if os.path.isfile(p):
            t = open(p, errors="replace").read()
            return {"app": "SLiMS", "conf": rel, "db": rx_define(t, "DB_NAME"), "gaya": "define"}
    return {"app": "?", "conf": None, "db": None}


def ukuran(p):
    try:
        return int(sh(["du", "-sb", p]).split()[0])
    except Exception:
        return 0


def gb(n): return "%.1f GB" % (n / 1e9)


def rencana_situs(src, dst):
    path, bl = cari_vhost(src)
    if not bl:
        return {"src": src, "dst": dst, "galat": "vhost untuk %s tidak ditemukan di nginx -T" % src}
    roots = [m.group(1) for b in bl for m in re.finditer(r"^\s*root\s+([^;]+);", b, re.M)]
    if not roots:
        return {"src": src, "dst": dst, "galat": "vhost %s tidak punya root" % src}
    root = roots[0].strip()
    if not root.startswith(WEBROOT + "/"):
        return {"src": src, "dst": dst, "galat": "root %s di luar %s (sesuaikan manual)" % (root, WEBROOT)}
    site_dir = os.path.join(WEBROOT, root[len(WEBROOT) + 1:].split("/")[0])
    k = kenali(site_dir)
    if k["app"] == "?":
        k = kenali(root)
    if k["app"] == "?":
        cand = sh("find %s -maxdepth 3 -name '*.php' \\( -name 'database.php' -o -name 'sysconfig*' -o -name 'config*.php' \\) "
                  "-not -path '*/vendor/*' 2>/dev/null | head -5" % shlex.quote(site_dir), cek=False).split()
        return {"src": src, "dst": dst, "galat": "aplikasi di %s tidak dikenali. Kandidat berkas konfigurasi: %s" % (site_dir, ", ".join(cand) or "-")}
    r = {"src": src, "dst": dst, "vhost": path, "blok": bl, "root": root, "site_dir": site_dir,
         "dst_dir": os.path.join(TUJUAN, dst), "ukuran": ukuran(site_dir), **k}
    if k.get("files_dir"):
        # files_dir OJS boleh relatif; OJS membacanya relatif terhadap folder OJS, bukan folder kerja script
        fd = k["files_dir"].rstrip("/")
        fd = fd if os.path.isabs(fd) else os.path.normpath(os.path.join(site_dir, fd))
        r["files_src"] = fd
        if fd == site_dir or fd.startswith(site_dir + "/"):
            r["files_dalam"] = True                     # sudah ikut tersalin bersama folder situs
            r["files_ukuran"] = 0
            r["files_dst"] = os.path.join(r["dst_dir"], os.path.relpath(fd, site_dir))
        else:
            r["files_ukuran"] = ukuran(fd)
            r["files_dst"] = os.path.join(TUJUAN, dst + "-files")
    r["db_uji"] = ("uji_" + re.sub(r"\W", "_", k["db"] or "x"))[:60]
    r["akun_uji"] = ("uji_" + (re.sub(r"\W", "_", re.sub(r"^uji[-_]?", "", dst.split(".")[0])) or "utama"))[:30]
    return r


def ips_izin(tambahan):
    ips = []
    try:
        for line in open("/etc/web-integrity.env"):
            m = re.match(r"^\s*(?:export\s+)?IP_KANTOR(?:_TETAP)?\s*=\s*\"?([^\"\n]*)", line)  # hasil sinkron + IP tetap
            if m:
                ips += m.group(1).split()
    except OSError:
        pass
    ips += tambahan
    return [ip for ip in dict.fromkeys(ips) if re.fullmatch(r"[0-9a-fA-F:.]+(/\d+)?", ip)]


# ------------------------------------------------------------------ eksekusi
def kata_sandi(dst):
    os.makedirs(RAHASIA, mode=0o700, exist_ok=True)
    f = os.path.join(RAHASIA, dst + ".env")
    if os.path.isfile(f):
        for line in open(f):
            if line.startswith("DB_PASSWORD="):
                return line.split("=", 1)[1].strip()
    pw = secrets.token_hex(20)
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, ("DB_PASSWORD=%s\n" % pw).encode()); os.close(fd)
    return pw


DISESUAIKAN = (".user.ini", "wordfence-waf.php", "wp-content/advanced-cache.php", "wp-content/wp-cache-config.php", ".htaccess")
MU_UJI = "wp-content/mu-plugins/uji-tanpa-email.php"
# drop-in cache objek (Redis/Memcached): di salinan DIBUANG, supaya salinan tidak membaca/menulis cache milik produksi
# (kunci cache sama -> salinan bisa menampilkan alamat/opsi produksi, atau mengotori cache produksi)
DIBUANG_WP = ("wp-content/object-cache.php",)


def berkas_khusus(r):
    """Berkas yang isinya beda di salinan. Tidak pernah ditimpa rsync, supaya salinan tidak sempat
    tersambung ke database produksi; isinya dibuat ulang oleh sesuaikan_berkas()."""
    return list(dict.fromkeys([r["conf"]] + list(DISESUAIKAN) + ([MU_UJI] + list(DIBUANG_WP) if r["app"] == "WordPress" else [])))


def tulis_aman(path, teks, ref=None):
    """Tulis sekali jadi (berkas sementara lalu rename), pemilik dan izin mengikuti berkas acuan."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".salin-uji.tmp"
    with open(tmp, "w", newline="") as f:
        f.write(teks)
    if ref and os.path.exists(ref):
        st = os.stat(ref)
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)


def salin_berkas(r):
    os.makedirs(TUJUAN, mode=0o755, exist_ok=True)
    kecuali = ["--exclude=wp-content/cache/"] + ["--exclude=/%s" % rel for rel in berkas_khusus(r)]
    sh(["rsync", "-aHAX", "--delete"] + kecuali + [r["site_dir"] + "/", r["dst_dir"] + "/"])
    ok("berkas situs disalin ke %s" % r["dst_dir"])
    if r.get("files_dir") and not r.get("files_dalam"):
        if not os.path.isdir(r["files_src"]):
            raise RuntimeError("folder berkas OJS %s tidak ada" % r["files_src"])
        sh(["rsync", "-aHAX", "--delete", r["files_src"] + "/", r["files_dst"] + "/"])
        ok("folder berkas OJS disalin ke %s" % r["files_dst"])
    elif r.get("files_dalam"):
        ok("folder berkas OJS ikut tersalin bersama folder situs: %s" % r["files_dst"])


def bersihkan_cache_ojs(r):
    if r["app"] != "OJS":
        return
    for sub in ("cache/t_compile", "cache/fc-locale", "cache/_db"):
        shutil.rmtree(os.path.join(r["dst_dir"], sub), ignore_errors=True)
    c = os.path.join(r["dst_dir"], "cache")
    for f in os.listdir(c) if os.path.isdir(c) else []:
        if f.endswith(".php"):
            os.remove(os.path.join(c, f))


def salin_db(r):
    if not r["db"]:
        raise RuntimeError("nama database tidak terbaca dari %s" % r["conf"])
    pw = kata_sandi(r["dst"]); db, u = r["db_uji"], r["akun_uji"]
    sql("DROP DATABASE IF EXISTS `%s`; CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; "
        "CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s'; ALTER USER '%s'@'localhost' IDENTIFIED BY '%s'; "
        "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost';" % (db, db, u, pw, u, pw, db, u))
    sh("set -o pipefail; mysqldump --single-transaction --routines --triggers --events --default-character-set=utf8mb4 '%s' | mysql '%s'" % (r["db"], db))
    jml = sql("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='%s'" % db).strip()
    ok("database %s disalin ke %s (%s tabel)" % (r["db"], db, jml))
    if r["app"] == "WordPress":
        sql("UPDATE `%soptions` SET option_value='%s' WHERE option_name IN ('siteurl','home')" % (r["prefix"], "https://" + r["dst"]), db)
        ganti_url_db(r)
    bersihkan_cache_ojs(r)


PHP_GANTI_URL = r"""<?php
// salin-uji.py: ganti alamat situs asli -> situs uji di SEMUA tabel database salinan.
// Aman untuk data berseri PHP termasuk objek (panjang string dihitung ulang) dan JSON (\/ ikut diganti).
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$db = new mysqli('localhost', getenv('U_DB_USER'), getenv('U_DB_PASS'), getenv('U_DB_NAME'));
$db->set_charset('utf8mb4');
$pasang = json_decode(getenv('U_PASANG'), true);
$kunci = getenv('U_KUNCI');
$rusak = 0;
// Penulis ulang data berseri PHP tanpa unserialize(): token dibaca satu per satu, hanya isi s:N:"..." yang diganti
// dan panjangnya dihitung ulang. Objek, angka desimal, dan referensi tetap persis seperti aslinya.
function berseri($v) {
    return is_string($v) && strlen($v) >= 4 && (bool)preg_match('/^(a:\d+:\{|O:\d+:"|s:\d+:"|C:\d+:")/', $v)
        && in_array(substr(rtrim($v), -1), array(';', '}'), true);
}
function tulis_ulang($v, $pasang, &$i) {
    $n = strlen($v); $out = '';
    while ($i < $n) {
        $c = $v[$i];
        if ($c === '}') { $out .= '}'; $i++; return $out; }
        if ($c === 'N' && substr($v, $i, 2) === 'N;') { $out .= 'N;'; $i += 2; continue; }
        if (strpos('idbrR', $c) !== false && $v[$i + 1] === ':') {
            $j = strpos($v, ';', $i); if ($j === false) throw new Exception('rusak');
            $out .= substr($v, $i, $j - $i + 1); $i = $j + 1; continue;
        }
        if (($c === 's' || $c === 'E') && $v[$i + 1] === ':') {
            $j = strpos($v, ':', $i + 2); $len = (int)substr($v, $i + 2, $j - $i - 2);
            if ($v[$j + 1] !== '"' || substr($v, $j + 2 + $len, 2) !== '";') throw new Exception('rusak');
            $isi = substr($v, $j + 2, $len);
            if ($c === 's') $isi = ganti($isi, $pasang);
            $out .= $c . ':' . strlen($isi) . ':"' . $isi . '";'; $i = $j + 4 + $len; continue;
        }
        if ($c === 'a' && $v[$i + 1] === ':') {
            $j = strpos($v, '{', $i); if ($j === false) throw new Exception('rusak');
            $out .= substr($v, $i, $j - $i + 1); $i = $j + 1;
            $out .= tulis_ulang($v, $pasang, $i); continue;
        }
        if ($c === 'O' && $v[$i + 1] === ':') {
            $j = strpos($v, ':', $i + 2); $len = (int)substr($v, $i + 2, $j - $i - 2);
            $k = strpos($v, '{', $j + 3 + $len); if ($k === false) throw new Exception('rusak');
            $out .= substr($v, $i, $k - $i + 1); $i = $k + 1;
            $out .= tulis_ulang($v, $pasang, $i); continue;
        }
        if ($c === 'C' && $v[$i + 1] === ':') {     // serialisasi khusus kelas: disalin apa adanya
            $j = strpos($v, ':', $i + 2); $len = (int)substr($v, $i + 2, $j - $i - 2);
            $k = strpos($v, ':', $j + 3 + $len); $dl = (int)substr($v, $k + 1);
            $m = strpos($v, '{', $k); $out .= substr($v, $i, $m - $i + 1 + $dl + 1); $i = $m + 1 + $dl + 1; continue;
        }
        throw new Exception('rusak');
    }
    return $out;
}
function ganti($v, $pasang) {
    global $rusak;
    if (berseri($v)) {
        try {
            $i = 0; $hasil = tulis_ulang($v, $pasang, $i);
            if ($i === strlen(rtrim($v)) && @unserialize($hasil, array('allowed_classes' => false)) !== false) return $hasil;
        } catch (Exception $e) {}
        $rusak++;
        return $v;                                   // tidak dikenali: biarkan (lebih baik tidak berubah daripada rusak)
    }
    return strtr($v, $pasang);
}
$hasil = array(); $lewat = array(); $galat = '';
$tabel = $db->query("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'")->fetch_all();
foreach ($tabel as $t) {
    $t = $t[0];
    $kol = array(); $pk = array(); $maks = array();
    foreach ($db->query("SHOW COLUMNS FROM `$t`")->fetch_all(MYSQLI_ASSOC) as $c) {
        if ($c['Key'] === 'PRI') $pk[] = $c['Field'];
        if (preg_match('/char|text|json|enum|set/i', $c['Type']) && !preg_match('/^(enum|set)/i', $c['Type'])) {
            $kol[] = $c['Field'];
            if (preg_match('/char\((\d+)\)/i', $c['Type'], $m)) $maks[$c['Field']] = (int)$m[1];   // varchar(255) dsb.
        }
    }
    if (!$kol) continue;
    foreach ($kol as $c) {
        $q = $db->prepare("SELECT " . ($pk ? implode(',', array_map(function ($x) { return "`$x`"; }, $pk)) . ',' : '') .
                          "`$c` FROM `$t` WHERE LOCATE(?, `$c`) > 0");
        $q->bind_param('s', $kunci);
        $q->execute();
        $rows = $q->get_result()->fetch_all(MYSQLI_NUM);
        foreach ($rows as $row) {
            $lama = array_pop($row);
            $baru = ganti($lama, $pasang);
            if ($baru === $lama) continue;
            if (isset($maks[$c]) && (function_exists('mb_strlen') ? mb_strlen($baru, 'UTF-8') : preg_match_all('/./su', $baru)) > $maks[$c]) {     // mis. guid 255 karakter + "uji."
                $lewat["$t.$c"] = (isset($lewat["$t.$c"]) ? $lewat["$t.$c"] : 0) + 1;
                continue;
            }
            if ($pk) {
                $w = implode(' AND ', array_map(function ($x) { return "`$x` <=> ?"; }, $pk));
                $u = $db->prepare("UPDATE `$t` SET `$c` = ? WHERE $w");
                $arg = array_merge(array($baru), $row);
            } else {
                $u = $db->prepare("UPDATE `$t` SET `$c` = ? WHERE `$c` = ? LIMIT 1");
                $arg = array($baru, $lama);
            }
            $u->bind_param(str_repeat('s', count($arg)), ...$arg);
            try {
                $u->execute();
            } catch (mysqli_sql_exception $e) {                       // satu baris gagal tidak menghentikan semuanya
                $lewat["$t.$c"] = (isset($lewat["$t.$c"]) ? $lewat["$t.$c"] : 0) + 1;
                if (!$galat) $galat = "$t.$c: " . $e->getMessage();
                continue;
            }
            $hasil["$t.$c"] = (isset($hasil["$t.$c"]) ? $hasil["$t.$c"] : 0) + $u->affected_rows;
        }
    }
}
echo json_encode(array('ubah' => (object)$hasil, 'rusak' => $rusak, 'lewat' => (object)$lewat, 'galat' => $galat));
"""


def pasangan_url(src, dst):
    """Pasangan alamat asli -> uji. Bentuk JSON (\\/), urlencode, dan tanpa skema ikut diganti.
    'https://stai-ali.ac.id' tidak cocok dengan 'https://jurnal.stai-ali.ac.id', jadi situs lain aman."""
    p = {}
    for sk in ("https://", "http://"):
        p[sk + src] = sk + dst
        p[sk.replace("/", "\\/") + src] = sk.replace("/", "\\/") + dst
        p[sk.replace(":", "%3A").replace("/", "%2F") + src] = sk.replace(":", "%3A").replace("/", "%2F") + dst
    p["//" + src] = "//" + dst
    p["\\/\\/" + src] = "\\/\\/" + dst
    return p


def ganti_url_db(r):
    """WordPress: semua alamat situs asli di database salinan -> domain uji (aman untuk data berseri PHP)."""
    if r["app"] != "WordPress":
        return
    cek_php = subprocess.run(["php", "-r", "exit(extension_loaded('mysqli') ? 0 : 1);"], capture_output=True)
    if cek_php.returncode != 0:
        warn("php-cli dengan mysqli belum terpasang, jadi alamat situs asli di database tidak diganti (gambar bisa kena CORS). Pasang: apt install php-cli php-mysql")
        return
    fd, tmp = __import__("tempfile").mkstemp(prefix="salin-uji-", suffix=".php")
    try:
        os.write(fd, PHP_GANTI_URL.encode()); os.close(fd)
        env = {"PATH": "/usr/bin:/bin", "U_DB_USER": r["akun_uji"], "U_DB_PASS": kata_sandi(r["dst"]), "U_DB_NAME": r["db_uji"],
               "U_PASANG": __import__("json").dumps(pasangan_url(r["src"], r["dst"])), "U_KUNCI": r["src"]}
        p = subprocess.run(["php", "-d", "memory_limit=1024M", tmp], capture_output=True, text=True, env=env)
    finally:
        os.remove(tmp)
    if p.returncode != 0:
        raise RuntimeError("ganti alamat di database gagal: %s" % (p.stderr or p.stdout).strip()[-600:])
    h = __import__("json").loads(p.stdout)
    jml = sum(h["ubah"].values())
    ok("database: %s alamat diganti ke %s" % ("{:,}".format(jml).replace(",", "."), r["dst"]))
    if h.get("lewat"):
        kol = sorted({k.split(".", 1)[1] for k in h["lewat"]})
        print("  [INFO] %d alamat dilewati karena kolomnya terlalu pendek (%s). Tampilan tidak terpengaruh%s" % (
            sum(h["lewat"].values()), ", ".join(kol[:4]), ". Contoh galat: " + h["galat"][:150] if h.get("galat") else ""))
    if h["rusak"]:
        warn("%d data tidak bisa dibaca, dibiarkan apa adanya (biasanya cache plugin yang memang sudah rusak)" % h["rusak"])


def ganti_url_berkas(r):
    """WordPress: CSS/JS/JSON buatan plugin (Elementor, slider, tema) di wp-content/uploads memuat alamat absolut."""
    if r["app"] != "WordPress":
        return
    up = os.path.join(r["dst_dir"], "wp-content", "uploads")
    pasang = [(a.encode(), b.encode()) for a, b in sorted(pasangan_url(r["src"], r["dst"]).items(), key=lambda kv: -len(kv[0]))]
    kunci = r["src"].encode()
    n = 0
    for akar, _, berkas in os.walk(up):
        for f in berkas:
            if not f.endswith((".css", ".js", ".json")):
                continue
            p = os.path.join(akar, f)
            try:
                if os.path.islink(p) or os.path.getsize(p) > 20 * 1024 * 1024:
                    continue
                isi = open(p, "rb").read()
            except OSError:
                continue
            if kunci not in isi:
                continue
            baru = isi
            for a, b in pasang:
                baru = baru.replace(a, b)
            if baru != isi:
                st = os.stat(p)
                with open(p + ".salin-uji.tmp", "wb") as fh:
                    fh.write(baru)
                os.chown(p + ".salin-uji.tmp", st.st_uid, st.st_gid)
                os.chmod(p + ".salin-uji.tmp", st.st_mode & 0o7777)
                os.replace(p + ".salin-uji.tmp", p)
                n += 1
    ok("uploads: %d berkas CSS/JS ikut diganti" % n)


def sesuaikan_berkas(r):
    """Buat ulang berkas khusus salinan dari versi produksi yang terbaru."""
    pw = kata_sandi(r["dst"]); db, u = r["db_uji"], r["akun_uji"]
    url = "https://" + r["dst"]
    sumber = os.path.join(r["site_dir"], r["conf"])
    t = open(sumber, newline="", errors="replace").read()
    if r["app"] == "WordPress":
        for k_, v in (("DB_NAME", db), ("DB_USER", u), ("DB_PASSWORD", pw), ("DB_HOST", "localhost")):
            t = set_define(t, k_, v)
        t = re.sub(r"^\s*define\(\s*['\"]WP_(HOME|SITEURL)['\"].*\n", "", t, flags=re.M)
        t = t.replace("<?php", "<?php\n/* salinan uji (salin-uji.py) */\ndefine('WP_HOME', '%s');\ndefine('WP_SITEURL', '%s');" % (url, url), 1)
    elif r["app"] == "OJS":
        for k_, v in (("host", "localhost"), ("username", u), ("password", pw), ("name", db)):
            t = ini_tulis(t, "database", k_, v)
        t = ganti_domain(t, r["src"], r["dst"])
        if r.get("files_dst"):
            t = ini_tulis(t, "files", "files_dir", r["files_dst"])
        if ini_baca(t, "email", "default") is not None:
            t = ini_tulis(t, "email", "default", "log")
    elif r["app"] == "SLiMS" and r.get("gaya") == "larik":
        for k_, v in (("database", db), ("username", u), ("password", pw), ("host", "localhost")):
            t = set_larik(t, k_, v)
    elif r["app"] == "SLiMS":
        for k_, v in (("DB_NAME", db), ("DB_USERNAME", u), ("DB_PASSWORD", pw), ("DB_HOST", "localhost")):
            t = set_define(t, k_, v)
    tulis_aman(os.path.join(r["dst_dir"], r["conf"]), t.replace(r["site_dir"], r["dst_dir"]), sumber)
    # jalur absolut ke folder produksi (Wordfence, cache plugin, .user.ini) diarahkan ke salinan
    for rel in DISESUAIKAN:
        if rel == r["conf"]:
            continue
        p, d = os.path.join(r["site_dir"], rel), os.path.join(r["dst_dir"], rel)
        if os.path.isfile(p):
            s = open(p, newline="", errors="replace").read()
            if r["site_dir"] in s:
                info("jalur produksi diganti di %s" % rel)
            tulis_aman(d, s.replace(r["site_dir"], r["dst_dir"]), p)
        elif os.path.isfile(d):
            os.remove(d)
    if r["app"] == "WordPress":
        for rel in DIBUANG_WP:
            d = os.path.join(r["dst_dir"], rel)
            if os.path.isfile(d) or os.path.isfile(os.path.join(r["site_dir"], rel)):
                if os.path.isfile(d):
                    os.remove(d)
                info("%s tidak dipakai di salinan, supaya salinan tidak memakai cache situs asli" % rel)
        tulis_aman(os.path.join(r["dst_dir"], MU_UJI),
                   "<?php\n/* salinan uji: semua email keluar dibatalkan (salin-uji.py) */\nadd_filter('pre_wp_mail', '__return_false');\n",
                   os.path.join(r["dst_dir"], "wp-content"))
        os.chmod(os.path.join(r["dst_dir"], MU_UJI), 0o644)
    bersihkan_cache_ojs(r)
    ok("%s disesuaikan: database salinan, alamat %s, email keluar dimatikan" % (r["conf"], url))


def perbaiki_alamat(r):
    """Untuk salinan yang sudah ada: alamat di database + berkas uploads, dan buang drop-in cache objek."""
    if not sudah_ada(r):
        raise RuntimeError("salinan %s belum ada (buat dulu)" % r["dst"])
    for rel in DIBUANG_WP:
        d = os.path.join(r["dst_dir"], rel)
        if os.path.isfile(d):
            os.remove(d)
            info("%s dibuang dari salinan, supaya salinan tidak memakai cache situs asli" % rel)
    ganti_url_db(r)
    ganti_url_berkas(r)


def tulis_vhost(r):
    isi = vhost_uji(r["blok"], r["src"], r["dst"], r["site_dir"], r["dst_dir"])
    fa = os.path.join(NGX_AVAIL, "uji-" + r["dst"]); fe = os.path.join(NGX_EN, "uji-" + r["dst"])
    open(fa, "w").write(isi)
    if not os.path.islink(fe):
        os.symlink(fa, fe)
    ok("vhost %s" % fa)


def salin(r):
    print("\n%s ke %s (%s)" % (r["src"], r["dst"], r["app"]))
    salin_berkas(r)
    salin_db(r)
    sesuaikan_berkas(r)
    ganti_url_berkas(r)
    tulis_vhost(r)


def _folder_uji(path):
    """Pastikan path benar-benar di dalam folder situs uji, bukan produksi. Pengaman reset."""
    p = os.path.realpath(path)
    akar = os.path.realpath(TUJUAN)
    if p != akar and not p.startswith(akar + "/"):
        raise RuntimeError("menolak menyentuh %s (di luar %s)" % (p, TUJUAN))
    return p


def _dump_db(db, keluar):
    sh("set -o pipefail; mysqldump --single-transaction --routines --triggers --events "
       "--default-character-set=utf8mb4 %s | gzip > %s" % (shlex.quote(db), shlex.quote(keluar)))


def buat_baseline(r):
    """Simpan snapshot BERSIH (berkas + database) situs uji ke BASELINE/<domain>."""
    _folder_uji(r["dst_dir"])
    bdir = os.path.join(BASELINE, r["dst"])
    os.makedirs(bdir, mode=0o700, exist_ok=True)
    # salinan mandiri (bukan hardlink ke live) supaya reset tidak ikut mengubah baseline
    sh(["rsync", "-aHAX", "--delete", r["dst_dir"] + "/", os.path.join(bdir, "files") + "/"])
    if r.get("files_dst") and not r.get("files_dalam") and os.path.isdir(r["files_dst"]):
        sh(["rsync", "-aHAX", "--delete", r["files_dst"] + "/", os.path.join(bdir, "files-ojs") + "/"])
    _dump_db(r["db_uji"], os.path.join(bdir, "db.sql.gz"))
    open(os.path.join(bdir, "INFO.txt"), "w").write(
        "baseline %s\ndibuat %s\ndatabase %s\n" % (r["dst"], _waktu(), r["db_uji"]))
    ok("baseline %s disimpan di %s" % (r["dst"], bdir))


def reset_baseline(r):
    """Kembalikan situs uji ke baseline bersih. Berkas asing yang ditanam (malware uji) ikut terhapus."""
    _folder_uji(r["dst_dir"])
    bdir = os.path.join(BASELINE, r["dst"])
    fdir = os.path.join(bdir, "files")
    if not os.path.isdir(fdir) or not os.path.isfile(os.path.join(bdir, "db.sql.gz")):
        raise RuntimeError("baseline %s belum ada (buat dulu: python3 %s baseline --hanya %s)"
                           % (r["dst"], sys.argv[0], r["dst"]))
    sh(["rsync", "-aHAX", "--delete", fdir + "/", r["dst_dir"] + "/"])   # --delete: buang berkas asing
    ojs = os.path.join(bdir, "files-ojs")
    if os.path.isdir(ojs) and r.get("files_dst"):
        _folder_uji(r["files_dst"])
        sh(["rsync", "-aHAX", "--delete", ojs + "/", r["files_dst"] + "/"])
    db = r["db_uji"]
    sql("DROP DATABASE IF EXISTS `%s`; CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" % (db, db))
    sh("set -o pipefail; zcat %s | mysql %s" % (shlex.quote(os.path.join(bdir, "db.sql.gz")), shlex.quote(db)))
    bersihkan_cache_ojs(r)
    ok("%s dikembalikan ke baseline bersih (berkas asing dihapus, database dipulihkan)" % r["dst"])


def _waktu():
    import time
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _jalankan_tiap(rs, fn, judul):
    gagal, dikerjakan = [], []
    for r in rs:
        if "galat" in r:
            warn("%s: %s" % (r["src"], r["galat"])); continue
        if not sudah_ada(r):
            warn("%s belum dibuat, dilewati" % r["dst"]); continue
        print("\n%s" % r["dst"])
        try:
            fn(r); dikerjakan.append(r)
        except Exception as e:
            gagal.append(r["dst"]); print("  [FAIL] %s gagal: %s" % (r["dst"], e))
    print()
    if gagal:
        sys.exit("Selesai, tetapi gagal untuk: " + ", ".join(gagal) + " (lihat baris [FAIL] di atas)")
    if not dikerjakan:
        sys.exit("Tidak ada situs uji yang diproses. Buat dulu: python3 %s buat" % sys.argv[0])
    print("Selesai (%s, %d situs uji)." % (judul, len(dikerjakan)))


def sudah_ada(r):
    return os.path.isdir(r["dst_dir"]) and os.path.exists(os.path.join(NGX_EN, "uji-" + r["dst"]))


def sinkron(r, web=True, db=True):
    """Samakan salinan yang SUDAH ADA dengan keadaan terbaru situs asli. Vhost dan IP izin tidak diubah."""
    print("\n%s ke %s (%s)%s" % (r["src"], r["dst"], r["app"], "" if (web and db) else (", hanya berkas" if web else ", hanya database")))
    if web:
        salin_berkas(r)
        sesuaikan_berkas(r)
        ganti_url_berkas(r)
    if db:
        salin_db(r)


def siapkan_log():
    """folder log salinan + logrotate sendiri (logrotate bawaan hanya memutar /var/log/nginx/*.log)"""
    os.makedirs(LOG_UJI, mode=0o750, exist_ok=True)
    if not os.path.isfile(LOGROTATE_UJI):
        open(LOGROTATE_UJI, "w").write(
            "# dibuat oleh salin-uji.py: log situs salinan uji\n%s/*.log {\n    daily\n    rotate 60\n    missingok\n    notifempty\n"
            "    compress\n    delaycompress\n    create 0640 www-data adm\n    sharedscripts\n    postrotate\n"
            "        [ -s /run/nginx.pid ] && kill -USR1 $(cat /run/nginx.pid)\n    endscript\n}\n" % LOG_UJI)
    ok("log salinan: %s (logrotate: %s)" % (LOG_UJI, LOGROTATE_UJI))


def uji_nginx():
    r = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
    return r.returncode == 0, r.stderr.strip()


def status(rs):
    for r in rs:
        if "galat" in r:
            continue
        c = subprocess.run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-m", "20", "https://%s/?c=%d" % (r["dst"], secrets.randbelow(99999))],
                           capture_output=True, text=True).stdout
        ada = os.path.isdir(r["dst_dir"])
        info("%-28s salinan %-5s HTTP %s %s" % (r["dst"], "ada" if ada else "belum", c,
             "(403 = IP Anda tidak diizinkan, itu benar bila dicek dari server)" if c == "403" else ""))


def hapus(dst):
    r = next((x for x in rencana_semua() if x["dst"] == dst), None)
    if not r or "galat" in r:
        sys.exit("domain uji tidak dikenal: %s" % dst)
    for f in (os.path.join(NGX_EN, "uji-" + dst), os.path.join(NGX_AVAIL, "uji-" + dst)):
        if os.path.lexists(f):
            os.remove(f)
    sh(["systemctl", "reload", "nginx"], cek=False)
    for p in (r["dst_dir"], r.get("files_dst")):
        if p and p.startswith(TUJUAN + "/") and os.path.isdir(p):
            shutil.rmtree(p)
    sql("DROP DATABASE IF EXISTS `%s`; DROP USER IF EXISTS '%s'@'localhost';" % (r["db_uji"], r["akun_uji"]))
    f = os.path.join(RAHASIA, dst + ".env")
    if os.path.isfile(f):
        os.remove(f)
    ok("salinan %s dihapus (vhost, berkas, database, akun)" % dst)


def rencana_semua(hanya=None):
    return [rencana_situs(s, d) for s, d in SITUS if not hanya or d == hanya]


class _Ganda:
    """Tulis ke layar sekaligus ke log. Bila layar hilang (SSH putus), lanjut menulis ke log saja."""
    def __init__(self, layar, berkas):
        self.layar, self.berkas, self.hidup = layar, berkas, True

    def write(self, s):
        self.berkas.write(s)
        self.berkas.flush()
        if self.hidup:
            try:
                self.layar.write(s)
                self.layar.flush()
            except (OSError, ValueError):
                self.hidup = False
        return len(s)

    def flush(self):
        try:
            self.berkas.flush()
        except (OSError, ValueError):
            pass
        if self.hidup:
            try:
                self.layar.flush()
            except (OSError, ValueError):
                self.hidup = False

    def isatty(self):
        return False


def mulai_jalan(mode, a):
    """Untuk 'buat' dan 'hapus': tahan SSH putus, simpan log, dan tolak bila sudah ada yang berjalan."""
    import fcntl, signal, time
    os.makedirs(LOG_JALAN, mode=0o700, exist_ok=True)
    kunci = open(KUNCI, "a+")
    try:
        fcntl.flock(kunci, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("Masih ada salin-uji.py %s yang berjalan. Lihat kemajuannya: python3 %s log" % (mode, sys.argv[0]))
    signal.signal(signal.SIGHUP, signal.SIG_IGN)      # SSH putus tidak menghentikan proses
    path = os.path.join(LOG_JALAN, "%s-%s.log" % (mode, time.strftime("%Y%m%d-%H%M%S")))
    f = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "w")
    sys.stdout = _Ganda(sys.__stdout__, f)
    sys.stderr = _Ganda(sys.__stderr__, f)
    print("salin-uji.py %s   (log: %s)" % (" ".join(a), path))
    info("kalau SSH putus, proses tetap jalan. Lihat hasilnya nanti: python3 %s log" % sys.argv[0])
    return kunci


def jalankan_sync(rs, web=True, db=True):
    import time
    if not web and not db:
        sys.exit("Pilih salah satu: --web atau --db (atau tanpa keduanya untuk web + database).")
    print("Menyamakan salinan uji dengan situs asli per %s (situs asli hanya dibaca)" % time.strftime("%Y-%m-%d %H:%M"))
    warn("penanda dan akun uji yang pernah ditanam di salinan akan hilang")
    gagal, dikerjakan = [], []
    for r in rs:
        if "galat" in r:
            warn("%s: %s" % (r["src"], r["galat"])); continue
        if not sudah_ada(r):
            warn("%s belum dibuat, dilewati. Buat dulu: python3 %s buat --hanya %s" % (r["dst"], sys.argv[0], r["dst"])); continue
        try:
            sinkron(r, web, db); dikerjakan.append(r)
        except Exception as e:
            gagal.append(r["dst"]); print("  [FAIL] %s gagal: %s" % (r["dst"], e))
    print()
    status(dikerjakan)
    if gagal:
        sys.exit("Selesai, tetapi gagal untuk: " + ", ".join(gagal) + " (lihat baris [FAIL] di atas)")
    if not dikerjakan:
        sys.exit("Tidak ada salinan yang disamakan.")
    print("Selesai. %d salinan sudah sama dengan situs asli." % len(dikerjakan))


def lihat_log():
    import fcntl, glob
    logs = sorted(glob.glob(os.path.join(LOG_JALAN, "*.log")), key=os.path.getmtime)
    if not logs:
        print("Belum ada log 'buat' atau 'hapus'.")
        return
    berjalan = False
    if os.path.exists(KUNCI):
        with open(KUNCI) as k:
            try:
                fcntl.flock(k, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(k, fcntl.LOCK_UN)
            except OSError:
                berjalan = True
    print("Log terakhir : %s" % logs[-1])
    print("Status       : %s" % ("MASIH BERJALAN (ulangi perintah ini beberapa saat lagi)" if berjalan else "sudah selesai"))
    print("-" * 60)
    with open(logs[-1], errors="replace") as f:
        sys.stdout.write("".join(f.readlines()[-40:]))


def main():
    try:
        sys.stdout.reconfigure(line_buffering=True)   # keluaran langsung tampil per baris
    except AttributeError:
        pass
    if os.geteuid() != 0:
        sys.exit("Jalankan sebagai root.")
    a = sys.argv[1:]
    mode = a[0] if a and not a[0].startswith("--") else "cek"
    if mode not in ("cek", "buat", "status", "hapus", "log", "sync", "baseline", "reset", "alamat"):
        sys.exit(__doc__.split("Yang dilakukan")[0].strip())
    if mode == "log":
        return lihat_log()
    _kunci = mulai_jalan(mode, a) if mode in ("buat", "hapus", "sync", "baseline", "reset", "alamat") else None  # noqa: F841 (kunci dipegang sampai selesai)
    hanya = a[a.index("--hanya") + 1] if "--hanya" in a else None
    tambahan = [a[i + 1] for i, x in enumerate(a) if x == "--ip" and i + 1 < len(a)]
    if mode == "hapus":
        return hapus(a[1])
    rs = rencana_semua(hanya)
    if mode == "status":
        return status(rs)
    if mode == "sync":
        return jalankan_sync(rs, web="--db" not in a, db="--web" not in a)
    if mode == "alamat":
        print("Mengganti alamat situs asli dengan domain uji di salinan WordPress yang sudah ada")
        rs = [r for r in rs if r.get("app") == "WordPress"]
        hasil = _jalankan_tiap(rs, perbaiki_alamat, "alamat")
        if any(os.path.isdir(os.path.join(BASELINE, r["dst"])) for r in rs):
            print("Baseline masih versi lama, perbarui dengan: python3 %s baseline" % sys.argv[0])
        return hasil
    if mode == "baseline":
        print("Menyimpan baseline bersih situs uji (berkas + database, dipakai oleh 'reset')")
        return _jalankan_tiap(rs, buat_baseline, "baseline")
    if mode == "reset":
        print("Mengembalikan situs uji ke baseline bersih")
        warn("berkas yang ditanam setelah baseline (malware uji, backdoor) di situs uji akan dihapus")
        return _jalankan_tiap(rs, reset_baseline, "reset")
    print("Rencana salinan uji (situs asli hanya dibaca)")
    total = 0
    for r in rs:
        if "galat" in r:
            warn("%s: %s" % (r["src"], r["galat"])); continue
        total += r["ukuran"] + r.get("files_ukuran", 0)
        print("\n  %s ke %s" % (r["src"], r["dst"]))
        info("aplikasi      : %s (%s)" % (r["app"], r["conf"]))
        info("folder        : %s (%s) ke %s" % (r["site_dir"], gb(r["ukuran"]), r["dst_dir"]))
        if r.get("files_dir"):
            if r.get("files_dalam"):
                info("berkas OJS    : %s (di dalam folder situs, ikut tersalin) ke %s" % (r["files_src"], r["files_dst"]))
            else:
                info("berkas OJS    : %s (%s) ke %s" % (r["files_src"], gb(r["files_ukuran"]), r["files_dst"]))
        info("database      : %s ke %s (akun %s)" % (r["db"], r["db_uji"], r["akun_uji"]))
        info("vhost sumber  : %s (%d blok server)" % (r["vhost"], len(r["blok"])))
        info("log salinan   : %s/%s_access.log (terpisah dari log produksi)" % (LOG_UJI, r["dst"]))
    bebas = shutil.disk_usage(TUJUAN if os.path.isdir(TUJUAN) else "/var/www").free
    print()
    info("butuh sekitar %s, ruang kosong %s" % (gb(total), gb(bebas)))
    ips = ips_izin(tambahan)
    info("IP yang boleh membuka salinan: %s" % (", ".join(ips) if ips else "belum ada (isi IP_KANTOR atau pakai --ip)"))
    if realip_aktif():
        ok("real_ip Cloudflare aktif: izin memakai IP asli pengunjung, header palsu diabaikan")
    else:
        warn("real_ip_header CF-Connecting-IP belum aktif di Nginx, jadi salinan selalu menjawab 403 sampai real_ip dipasang")
    info("DNS: buat record A uji, uji-jurnal, uji-library ke IP server di Cloudflare dengan Proxy aktif (awan oranye)")
    if mode != "buat":
        print("\nBelum ada yang diubah. Untuk membuat salinan: python3 %s buat" % sys.argv[0]); return
    if total * 1.2 > bebas:
        sys.exit("Ruang disk tidak cukup.")
    if not ips:
        warn("tanpa IP yang diizinkan, salinan akan selalu menjawab 403")
    tulis_izin(ips, [ip for ip in tambahan if ip in ips])
    siapkan_log()
    gagal = []
    for r in rs:
        if "galat" in r:
            continue
        try:
            salin(r)
        except Exception as e:
            gagal.append(r["dst"]); print("  [FAIL] %s gagal: %s" % (r["dst"], e))
    lulus, pesan = uji_nginx()
    if not lulus:
        for _, d in SITUS:
            f = os.path.join(NGX_EN, "uji-" + d)
            if os.path.islink(f):
                os.remove(f)
        sys.exit("nginx -t gagal, vhost uji dilepas lagi (situs asli tidak terganggu):\n" + pesan)
    sh(["systemctl", "reload", "nginx"])
    ok("nginx -t lulus dan dimuat ulang")
    print()
    status(rs)
    if gagal:
        sys.exit("Selesai, tetapi gagal untuk: " + ", ".join(gagal) + " (lihat baris [FAIL] di atas)")
    print("Selesai. Semua salinan berhasil dibuat.")


if __name__ == "__main__":
    main()
