#!/usr/bin/env python3
"""
uji-skripsi.py - satu alat bermenu untuk pengujian skripsi
"Rancang Bangun Sistem Pertahanan Berlapis dan Pemulihan Cadangan pada Website STAI-ALI Surabaya
 Menggunakan Metode Design Science Research"

Isi (mengikuti Bab III bagian D.12):
  - uji konfigurasi K1-K11 dan dua pemeriksaan manual (CF, TS)
  - sembilan skenario S1-S7 dan N1-N2 (Tabel 3.11), diperiksa per butir; restore drill R1 (RPO dan RTO)
  - rekap trafik harian dari log Nginx: N, A, dan R per 10.000 permintaan (persamaan 3.1), P (persamaan 3.2)
  - sampel 30 permintaan untuk pemeriksaan label, daftar pola serangan (SHA-256), beban modul, rekap Bab IV

Aturan keselamatan (tertulis supaya mudah dicek):
  1. Bawaan HANYA MEMBACA. Langkah yang mengubah sesuatu selalu minta persetujuan (ketik y) atau hanya dicetak
     sebagai perintah untuk Anda jalankan sendiri di terminal lain.
  2. Tidak ada rm, DROP, atau TRUNCATE di alat ini. Situs salinan dibersihkan lewat salin-uji.py reset.
  3. Rahasia (token, kunci, kata sandi) tidak dicetak dan disamarkan pada bukti dan log sesi.
  4. Yang diuji hanya SALINAN situs dan folder uji. Log dan database produksi hanya dibaca.
  5. Hanya pustaka standar Python 3.6+. Koneksi keluar hanya ke domain salinan (K3) dan API Cloudflare (K10, baca saja).

Cara pakai:
  python3 uji-skripsi.py                       menu interaktif (ketik angka menu atau kode, mis. K3, S1, R1)
  python3 uji-skripsi.py K3                    langsung jalankan satu item lalu keluar
  python3 uji-skripsi.py --trafik [PERIODE]    rekap harian N, A, R. PERIODE: baseline, evaluasi, atau semua
  python3 uji-skripsi.py --kelas [PERIODE]     rekap per kelas ancaman
  python3 uji-skripsi.py --cuplikan [PERIODE]  contoh baris log mentah, satu per kelas, IP disamarkan
  python3 uji-skripsi.py --asal [PERIODE] [IP ...]   permintaan dari IP penguji dibanding pengunjung lain
  python3 uji-skripsi.py --sampel [30]         sampel acak periode baseline untuk pemeriksaan label (CSV)
  python3 uji-skripsi.py --catat-sumber        catatan sumber untuk restore drill (jalankan sesaat setelah backup 00:10)
  python3 uji-skripsi.py --ambil-log           ambil dan rekap log harian (untuk cron)
  python3 uji-skripsi.py --pola cetak|bekukan|verifikasi
  python3 uji-skripsi.py --rekap | --selftest | --bantuan
"""
import csv
import datetime
import functools
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import shlex
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

VERSI = "2.0"

# ------------------------------------------------------------------ pengaturan bawaan
DEFAULTS = {
    "script_dir": "/var/opt/script/tools",
    "data_dir": "/var/opt/script/uji-skripsi",
    "area_uji": "/var/tmp/uji-skripsi",
    "webroot": "/var/www/html",
    "www_user": "www-data",
    "m3_user": "uji-m3",              # pengguna khusus skenario S3, supaya timer M3 di produksi tidak terpengaruh
    "nginx_log_dir": "/var/log/nginx",
    "ulangan": "3",                   # ulangan S1, S2, S3, S4; skenario lain cukup sekali
    "periode_baseline": "2026-11-21 2026-12-04",   # Bab III bagian A: 14 hari penuh
    "periode_evaluasi": "2026-12-17 2026-12-30",   # Bab III bagian A: 14 hari penuh
    "ip_penguji": "",                 # IP lain yang dipakai penulis untuk menguji (selain IP kantor), pisahkan spasi
    "arsip_log": "",                  # folder arsip log mentah (kosong = <data_dir>/baseline-arsip)
    "situs_uji": "stai-ali.ac.id,jurnal.stai-ali.ac.id,library.stai-ali.ac.id",   # situs yang diukur (kosong = semua vhost)
    "office_cidrs": "",               # mis. 203.0.113.0/24,198.51.100.7 (ikut menentukan rekap; jangan diubah di tengah periode)
    "salinan_domains": "uji.stai-ali.ac.id,uji-jurnal.stai-ali.ac.id,uji-library.stai-ali.ac.id",
    "salinan_wp_path": "",            # lima baris ini boleh kosong: dibaca otomatis dari /var/www/uji/<domain>
    "salinan_wp_db": "",
    "salinan_wp_prefix": "",
    "salinan_ojs_path": "",
    "salinan_ojs_db": "",
    "salinan_slims_path": "",
    "salinan_slims_db": "",
    "ojs_config": "",                 # config.inc.php OJS produksi (kosong = cari otomatis)
    "ojs_db": "",                     # database OJS produksi (kosong = OJS_DB di /etc/web-integrity.env)
    "ojs_register_url": "",           # mis. https://jurnal.stai-ali.ac.id/index.php/jurnal/user/register
    "rclone_remote": "",              # nama remote rclone diakhiri titik dua, mis. gdrive:
    "rclone_web_path": "VPS-Website/WEB",
    "rclone_db_path": "VPS-Website/DB",
    "backup_web_dir": "",                # kosong = BACKUP_WEB_DIR di /etc/web-integrity.env, lalu /var/opt/BACKUP/web
    "backup_db_dir": "",                 # kosong = BACKUP_DB_DIR, lalu /var/opt/BACKUP/DB
    "backup_vps_dir": "",                # kosong = BACKUP_VPS_DIR, lalu /var/opt/BACKUP/vps
    "git_backup_dir": "",
    "cf_env_file": "",
    "mysql_cmd": "mysql",
    "cmd_cf_guard": "",
}
SALINAN_AKAR = "/var/www/uji"         # sama dengan TUJUAN di salin-uji.py
ENV_WI = "/etc/web-integrity.env"

KUNCI_RAHASIA = re.compile(r"(?i)(token|secret|passw|api[_-]?key|hmac|bearer|private)")

_REDACT = [
    (re.compile(r"(?i)\b([A-Za-z0-9_]*(?:token|secret|passwd|password|api[_-]?key|hmac|private[_-]?key)[A-Za-z0-9_]*)(\s*[=:]\s*)(\S+)"), r"\1\2***"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"), "***token-telegram***"),
    (re.compile(r"(?i)(authorization:\s*bearer\s+)\S+"), r"\1***"),
]


def redact(teks):
    for pola, ganti in _REDACT:
        teks = pola.sub(ganti, teks)
    return teks


class Keluar(Exception):
    pass


# ------------------------------------------------------------------ folder data dan pengaturan
def _siapkan_dir(d):
    try:
        os.makedirs(d, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
        return os.access(d, os.W_OK)
    except OSError:
        return False


def tentukan_data_dir():
    d = os.environ.get("UJI_DATA") or DEFAULTS["data_dir"]
    if _siapkan_dir(d):
        return d
    alt = os.path.join(os.path.expanduser("~"), "uji-skripsi")
    _siapkan_dir(alt)
    return alt


DATA_DIR = tentukan_data_dir()
BUKTI_DIR = os.path.join(DATA_DIR, "bukti")
HASIL_CSV = os.path.join(DATA_DIR, "hasil.csv")
PENGATURAN = os.path.join(DATA_DIR, "pengaturan.json")
POLA_BEKU = os.path.join(DATA_DIR, "pola.beku.json")
POLA_TAMBAH = os.path.join(DATA_DIR, "pola-tambahan.txt")
HARIAN_JSON = os.path.join(DATA_DIR, "harian.json")
METRIK_JSON = os.path.join(DATA_DIR, "metrik.json")
SESI_LOG = os.path.join(DATA_DIR, "sesi-%s.log" % datetime.date.today().strftime("%Y%m%d"))
S = {}


def muat_pengaturan():
    S.clear()
    try:
        with open(PENGATURAN, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            S.update({k: str(v) for k, v in data.items()})
    except (OSError, ValueError):
        pass


def simpan_pengaturan():
    tmp = PENGATURAN + ".tmp"
    with open(tmp, "w") as f:
        json.dump(S, f, indent=2, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, PENGATURAN)


def st(kunci):
    v = S.get(kunci, "")
    if v == "":
        v = DEFAULTS.get(kunci, "")
    return v


def st_int(kunci, bawaan=0):
    try:
        return int(st(kunci))
    except (TypeError, ValueError):
        return bawaan


# ------------------------------------------------------------------ keluaran dan masukan
WARNA = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
_W = {"OK": "\033[32m", "WARN": "\033[33m", "FAIL": "\033[31m", "SKIP": "\033[36m", "INFO": "\033[0m"}


_BUF = []          # penampung keluaran untuk bukti; kosong bila tidak sedang menangkap
_TANGKAP = [False]


def mulai_tangkap():
    del _BUF[:]
    _TANGKAP[0] = True


def selesai_tangkap():
    _TANGKAP[0] = False
    teks = "\n".join(_BUF)
    del _BUF[:]
    return teks


def _log_tulis(teks):
    if _TANGKAP[0]:
        _BUF.append(teks)
    try:
        with open(SESI_LOG, "a") as f:
            f.write(redact(teks) + "\n")
        os.chmod(SESI_LOG, 0o600)
    except OSError:
        pass


def cetak(teks=""):
    print(teks)
    sys.stdout.flush()
    _log_tulis(teks)


def judul(teks):
    cetak("")
    cetak("== %s ==" % teks)


def _tanda(kode, pesan):
    label = {"OK": "[ OK ]", "WARN": "[WARN]", "FAIL": "[FAIL]", "SKIP": "[SKIP]", "INFO": "[INFO]"}[kode]
    if WARNA and kode in _W:
        tampil = "%s%s\033[0m" % (_W[kode], label)
    else:
        tampil = label
    print("  %s %s" % (tampil, pesan))
    sys.stdout.flush()
    _log_tulis("  %s %s" % (label, pesan))


class Hitung(object):
    """Menghitung penanda satu uji supaya ringkasan bisa dibuat."""

    def __init__(self):
        self.n = {"OK": 0, "WARN": 0, "FAIL": 0, "SKIP": 0, "INFO": 0}

    def ok(self, m):
        self.n["OK"] += 1
        _tanda("OK", m)

    def warn(self, m):
        self.n["WARN"] += 1
        _tanda("WARN", m)

    def fail(self, m):
        self.n["FAIL"] += 1
        _tanda("FAIL", m)

    def skip(self, m):
        self.n["SKIP"] += 1
        _tanda("SKIP", m)

    def info(self, m):
        self.n["INFO"] += 1
        _tanda("INFO", m)

    def status(self):
        if self.n["FAIL"]:
            return "FAIL"
        if self.n["WARN"]:
            return "WARN"
        if self.n["OK"]:
            return "OK"
        return "SKIP"

    def ringkas(self):
        return "OK=%d WARN=%d FAIL=%d SKIP=%d" % (self.n["OK"], self.n["WARN"], self.n["FAIL"], self.n["SKIP"])


def tanya(prompt, default=""):
    try:
        s = input(prompt)
    except EOFError:
        raise Keluar()
    _log_tulis("> %s%s" % (prompt, redact(s)))
    s = s.strip()
    return s if s else default


def ya(prompt, default=False):
    mark = "[Y/n]" if default else "[y/N]"
    s = tanya("%s %s " % (prompt, mark)).lower()
    if not s:
        return default
    return s in ("y", "ya", "yes", "iya")


def tekan_enter(prompt="  Tekan Enter untuk lanjut..."):
    tanya(prompt)


def bersihkan_layar():
    if sys.stdout.isatty() and not os.environ.get("UJI_NOCLEAR"):
        os.system("clear")


# ------------------------------------------------------------------ menjalankan perintah
def ada(nama):
    return shutil.which(nama) is not None


def jalankan(cmd, timeout=60, env=None, input_text=None, cwd=None, shell=False):
    """Mengembalikan (kode_keluar, keluaran gabungan). Tidak pernah melempar galat."""
    try:
        e = dict(os.environ)
        if env:
            e.update(env)
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                           timeout=timeout, env=e, input=input_text, cwd=cwd, shell=shell)
        return p.returncode, p.stdout or ""
    except subprocess.TimeoutExpired as ex:
        out = ex.stdout if isinstance(ex.stdout, str) else ""
        return 124, out + "\n(waktu habis setelah %s detik)" % timeout
    except FileNotFoundError:
        return 127, "perintah tidak ditemukan: %s" % (cmd if isinstance(cmd, str) else cmd[0])
    except PermissionError:
        return 126, "tidak boleh dijalankan: %s" % (cmd if isinstance(cmd, str) else cmd[0])
    except OSError as ex:
        return 125, "galat OS: %s" % ex


def baca_teks(path, maks=2000000):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(maks)
    except OSError:
        return None


def sha256_teks(teks):
    return hashlib.sha256(teks.encode("utf-8")).hexdigest()


def sha256_berkas(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blok in iter(lambda: f.read(1024 * 1024), b""):
            h.update(blok)
    return h.hexdigest()


def sekarang():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def stamp():
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


def simpan_bukti(kode, judul_bukti, isi):
    """Simpan keluaran sebagai bukti (disamarkan), catat SHA-256-nya. Mengembalikan path."""
    _siapkan_dir(BUKTI_DIR)
    nama = "%s-%s.txt" % (re.sub(r"[^A-Za-z0-9_.-]", "_", kode), stamp())
    path = os.path.join(BUKTI_DIR, nama)
    n = 1
    while os.path.exists(path):
        n += 1
        path = os.path.join(BUKTI_DIR, "%s-%s-%d.txt" % (re.sub(r"[^A-Za-z0-9_.-]", "_", kode), stamp(), n))
    with open(path, "w") as f:
        f.write("# %s\n# waktu: %s\n# kode: %s\n\n" % (judul_bukti, sekarang(), kode))
        f.write(redact(isi))
        if not isi.endswith("\n"):
            f.write("\n")
    os.chmod(path, 0o600)
    try:
        h = sha256_berkas(path)
        with open(os.path.join(BUKTI_DIR, "SHA256SUMS"), "a") as f:
            f.write("%s  %s\n" % (h, os.path.basename(path)))
    except OSError:
        pass
    return path


# ------------------------------------------------------------------ hasil (CSV)
KOLOM_HASIL = ["waktu", "kode", "butir", "ulangan", "hasil", "detik", "catatan", "bukti"]
# Versi daftar skenario. Bila berubah (kode skenario diganti), hasil.csv lama otomatis dipindah ke
# hasil-sebelum-<versi>-<waktu>.csv supaya rekap tidak mencampur kode lama dan kode baru.
VERSI_SKENARIO = "9-skenario-2026-12-29"
HASIL_VERSI = os.path.join(DATA_DIR, "hasil.versi")


def cek_versi_hasil():
    try:
        versi = open(HASIL_VERSI).read().strip()
    except OSError:
        versi = ""
    if versi == VERSI_SKENARIO:
        return
    if os.path.exists(HASIL_CSV):
        lama = os.path.join(DATA_DIR, "hasil-sebelum-%s-%s.csv" % (versi or "lama", time.strftime("%Y%m%d-%H%M%S")))
        os.rename(HASIL_CSV, lama)
        print("  [INFO] daftar skenario berubah; hasil.csv lama dipindah ke %s (uji ulang K dan skenario)" % lama)
    try:
        with open(HASIL_VERSI, "w") as f:
            f.write(VERSI_SKENARIO + "\n")
        os.chmod(HASIL_VERSI, 0o600)
    except OSError:
        pass


def catat(kode, butir, ulangan, hasil, detik="", catatan="", bukti=""):
    baru = not os.path.exists(HASIL_CSV)
    with open(HASIL_CSV, "a", newline="") as f:
        w = csv.writer(f)
        if baru:
            w.writerow(KOLOM_HASIL)
        w.writerow([sekarang(), kode, butir, ulangan, hasil, detik, redact(catatan), bukti])
    try:
        os.chmod(HASIL_CSV, 0o600)
    except OSError:
        pass


def baca_hasil():
    out = []
    try:
        with open(HASIL_CSV, "r", newline="") as f:
            for r in csv.DictReader(f):
                out.append(r)
    except OSError:
        pass
    return out



# ====================================================================== ANGKA DAN RUMUS (Bab III bagian D.12)
SEED_TETAP = 20261111      # benih acak tetap, supaya sampel yang sama terpilih bila diulang


def fmt_angka(x, desimal=1):
    """Angka gaya Indonesia: 25.000 atau 6,92. Bilangan bulat ditulis tanpa desimal."""
    if x is None:
        return "-"
    if abs(x - round(x)) < 1e-9:
        return "{:,}".format(int(round(x))).replace(",", ".")
    s = ("%." + str(desimal) + "f") % x
    return s.replace(".", ",")


def fmt_dua(x):
    """Selalu dua desimal, mis. 5,00 (dipakai untuk R dan P)."""
    if x is None:
        return "-"
    return ("{:,.2f}".format(x)).replace(",", "#").replace(".", ",").replace("#", ".")


def laju(a, n):
    """Persamaan 3.1: R = (A / N) x 10.000."""
    return a * 10000.0 / n if n else None


def perubahan(rb, re_):
    """Persamaan 3.2: P = ((Re - Rb) / Rb) x 100 persen."""
    return (re_ - rb) * 100.0 / rb if rb else None


def jam_menit(detik):
    """Lama dalam detik menjadi '19 jam 42 menit'."""
    d = int(round(detik))
    return "%d jam %d menit" % (d // 3600, d % 3600 // 60) if d >= 3600 else "%d menit %d detik" % (d // 60, d % 60)


def samarkan_ip(ip):
    """Bagian belakang alamat IP disamarkan: 203.0.xxx.xxx atau 2001:db8:xxxx."""
    if ":" in ip:
        return ":".join(ip.split(":")[:2]) + ":xxxx"
    p = ip.split(".")
    return ".".join(p[:2]) + ".xxx.xxx" if len(p) == 4 else "xxx"


# ====================================================================== POLA SERANGAN
# Setiap pola: (kategori, nama, bagian, regex, contoh)
#   bagian 'req' = dicocokkan ke path+query yang sudah didekode; 'ua' = ke User-Agent.
#   contoh   = permintaan tidak berbahaya yang memuat pola itu. Dipakai untuk uji diri
#              (regex harus cocok dengan contohnya).
POLA_BAWAAN = [
    ("sqli", "union-select", "req", r"union(?:\s|\+|/\*.*?\*/)+(?:all(?:\s|\+)+)?select", "/?id=1%20UNION%20SELECT%201,2,3--"),
    ("sqli", "or-sama-dengan", "req", r"(?:\bor\b|\band\b)(?:\s|\+)+['\"]?\d+['\"]?(?:\s|\+)*=(?:\s|\+)*['\"]?\d+", "/?id=1%27%20OR%20%271%27%3D%271"),
    ("sqli", "sleep-benchmark", "req", r"(?:sleep|benchmark)\s*\(\s*\d+", "/?id=1%20AND%20SLEEP(5)"),
    ("sqli", "information-schema", "req", r"information_schema|sysobjects|pg_catalog", "/?id=1%20FROM%20information_schema.tables"),
    ("sqli", "kutip-komentar", "req", r"'\s*(?:--|#|/\*)", "/?user=admin%27--%20"),
    ("sqli", "perintah-bersusun", "req", r";\s*(?:select|insert|update|delete|drop|truncate)\s", "/?id=1;SELECT%201--"),
    ("xss", "tag-script", "req", r"<\s*script\b", "/?q=%3Cscript%3Ealert(1)%3C/script%3E"),
    ("xss", "uri-javascript", "req", r"javascript\s*:", "/?url=javascript:alert(1)"),
    ("xss", "event-handler", "req", r"\bon(?:error|load|mouseover|focus|click)\s*=", "/?q=%22%20onerror%3Dalert(1)%20x%3D%22"),
    ("xss", "tag-iframe-svg", "req", r"<\s*(?:iframe|svg)\b", "/?q=%3Ciframe%20src%3Dx%3E"),
    ("lfi", "naik-direktori", "req", r"(?:\.\./|\.\.\\){2,}", "/?file=../../../../etc/hosts"),
    ("lfi", "berkas-sistem", "req", r"/etc/(?:passwd|shadow|hosts)", "/?file=/etc/passwd"),
    ("lfi", "proc-self", "req", r"/proc/self/(?:environ|cmdline)", "/?file=/proc/self/environ"),
    ("lfi", "pembungkus-php", "req", r"(?:php|data|expect|phar|zip)://", "/?page=php://filter/resource=index"),
    ("lfi", "berkas-windows", "req", r"(?:boot\.ini|win\.ini|system32)", "/?file=C:/windows/win.ini"),
    ("rce", "rantai-perintah", "req", r"(?:;|\|\||&&|\|)\s*(?:wget|curl|nc|ncat|bash|sh|python3?|perl|whoami|uname|id)\b(?:\s|$|&)", "/?cmd=%3Bwhoami"),
    ("rce", "fungsi-php", "req", r"\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open|base64_decode)\s*\(", "/?x=system(1)"),
    ("rce", "bin-sh", "req", r"/bin/(?:ba)?sh\b", "/?c=/bin/sh"),
    ("rce", "log4shell", "req", r"\$\{jndi:", "/?x=%24%7Bjndi%3Aldap%3A%2F%2Fuji.invalid%2Fa%7D"),
    ("rce", "shellshock-ua", "ua", r"\(\)\s*\{\s*:;\s*\}", "() { :;}; echo uji"),
    ("scanner", "ua-pemindai", "ua", r"sqlmap|nikto|nmap|masscan|acunetix|nessus|wpscan|dirbuster|gobuster|nuclei|zgrab|havij|netsparker|openvas|w3af|ffuf", "sqlmap/1.7 (uji-skripsi)"),
    ("probe", "berkas-env", "req", r"/\.env(?:\.|$|\?)", "/.env"),
    ("probe", "folder-git", "req", r"/\.git(?:/|$)", "/.git/config"),
    ("probe", "cadangan-wp-config", "req", r"wp-config\.php(?:\.|~|_|bak|old)", "/wp-config.php.bak"),
    ("probe", "alat-database", "req", r"/(?:phpmyadmin|pma|myadmin|adminer)(?:/|\.php|$)", "/phpmyadmin/"),
    ("probe", "phpunit", "req", r"/vendor/phpunit/", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"),
    ("probe", "cgi-bin", "req", r"/cgi-bin/", "/cgi-bin/test.cgi"),
    ("probe", "kunci-cloud", "req", r"/(?:\.aws/|\.ssh/|id_rsa|credentials)", "/.aws/credentials"),
    ("probe", "halaman-debug", "req", r"/(?:actuator|server-status|server-info|_profiler|_ignition|telescope)(?:/|$)", "/actuator/env"),
    ("probe", "berkas-cadangan", "req", r"/(?:backup|dump|database|db|site|www|public_html)[^/?]*\.(?:sql|zip|tar\.gz|tgz|rar|7z)(?:\?|$)", "/backup.sql"),
    ("webshell", "nama-shell", "req", r"/(?:c99|r57|wso|b374k|alfa|indoxploit|zestgod|webshell|bypass)\.(?:php\d?|phtml|phar)(?:\?|$)", "/wp-content/uploads/wso.php"),
    ("webshell", "ekstensi-ganda", "req", r"\.(?:php\d?|phtml|phar)\.(?:jpe?g|png|gif|svg|js|map|txt|css|ico)(?:\?|$)|\.(?:jpe?g|png|gif|svg|js|map|css|ico|txt)\.(?:php\d?|phtml|phar)(?:\?|$)", "/wp-content/uploads/2026/01/uji.jpg.php"),
    ("webshell", "php-di-folder-data", "req", r"/(?:uploads|files|images|cache|upgrade)/[^?]*\.(?:php\d?|phtml|phar)(?:\?|$)", "/wp-content/uploads/uji-skripsi.php"),
    ("judol", "judol-slot", "req", r"(?<![a-z0-9])(?:slot[-_ +.]*(?:gacor|online|maxwin|demo|thailand|resmi|88|777)|gacor|maxwin|scatter[-_ +.]*hitam)(?![a-z])", "/slot-gacor-hari-ini"),
    ("judol", "judol-togel", "req", r"(?<![a-z0-9])(?:togel|toto[-_ +.]*(?:macau|sgp|hk)|bandar[-_ +.]*(?:togel|bola|slot))(?![a-z])", "/togel-online-resmi"),
    ("judol", "judol-judi", "req", r"(?<![a-z0-9])(?:judi|judol)(?:[-_ +.]*(?:online|bola|slot|resmi|terpercaya))?(?![a-z])", "/situs-judi-online-terpercaya"),
    ("judol", "judol-mahyong", "req", r"(?<![a-z0-9])(?:mahyong|mahjong)[-_ +.]*(?:ways|slot|gacor)(?![a-z])", "/mahyong-ways-gacor"),
    ("judol", "judol-kasino", "req", r"(?<![a-z0-9])(?:casino|sbobet|pragmatic[-_ +.]*play|rtp[-_ +.]*live)(?![a-z])", "/rtp-live-hari-ini"),
]

# Permintaan biasa yang TIDAK boleh cocok dengan pola mana pun (uji false positive)
NORMAL_UJI = [
    "/", "/robots.txt", "/?s=berita", "/sitemap.xml", "/favicon.ico", "/jadwal-kuliah",
    "/wp-content/uploads/2026/01/foto.jpg", "/wp-json/wp/v2/posts?per_page=10",
    "/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=3.2",
    "/index.php/jurnal/article/view/123", "/index.php/jurnal/issue/archive",
    "/index.php/jurnal/user/register", "/search?q=keamanan+siber", "/berita/pelatihan-mahasiswa-2026",
    "/files/journals/1/articles/45/submission/original/45-1-1-SM.pdf",
    "/wp-admin/admin-ajax.php?action=heartbeat", "/index.php?p=show_detail&id=11",
]

KATEGORI_URUT = ["sqli", "xss", "lfi", "rce", "scanner", "probe", "webshell", "judol"]
KATEGORI_NAMA = {
    "sqli": "SQL injection", "xss": "XSS", "lfi": "LFI dan path traversal", "rce": "RCE dan command injection",
    "scanner": "Pemindaian (scanner)", "probe": "Kebocoran informasi", "webshell": "Unggah berkas dan webshell", "judol": "Judol",
}

# Pemetaan kategori ke CWE / OWASP Top 10:2025 / MITRE ATT&CK, sama dengan Tabel 2.1 skripsi.
KATEGORI_PETA = {
    "sqli": "CWE-89; A05; T1190", "xss": "CWE-79; A05; T1190", "lfi": "CWE-22; A01; T1190",
    "rce": "CWE-78, CWE-94; A05; T1190, T1059", "scanner": "tidak ada CWE; tidak ada; T1595",
    "probe": "CWE-200; A01; T1592, T1593", "webshell": "CWE-434; A06; T1505.003",
    "judol": "heuristik lokal; tidak ada; T1608.006, T1565.001",
}

ADMIN_RE = re.compile(r"^/wp-admin/(?!admin-ajax\.php)|/index\.php/(?:index/admin|[^/?]+/(?:management|admin))(?:[/?]|$)", re.I)
DAFTAR_OJS_RE = re.compile(r"^/(?:index\.php/)?[^/?]+/user/(?:register|registerUser)(?:[/?]|$)", re.I)


def pola_tambahan():
    """Baca pola tambahan buatan sendiri. Satu baris: kategori::nama::bagian::regex::contoh (bagian = req atau ua)."""
    out = []
    t = baca_teks(POLA_TAMBAH)
    if not t:
        return out
    for ln in t.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        p = ln.split("::")
        if len(p) != 5:
            continue
        kat, nama, bagian, rx, contoh = [x.strip() for x in p]
        if bagian not in ("req", "ua") or not kat or not nama:
            continue
        try:
            re.compile(rx)
        except re.error:
            continue
        out.append((kat, nama, bagian, rx, contoh))
    return out


def semua_pola():
    return list(POLA_BAWAAN) + pola_tambahan()


def teks_kanonik(pola=None):
    """Bentuk teks baku untuk SHA-256: urut menurut (kategori, nama), tanpa contoh."""
    pola = pola if pola is not None else semua_pola()
    baris = sorted("%s|%s|%s|%s" % (k, n, b, r) for (k, n, b, r, _c) in pola)
    return "\n".join(baris) + "\n"


def sha_pola(pola=None):
    return sha256_teks(teks_kanonik(pola))


def kunci_office():
    """Daftar jaringan kantor dari pengaturan."""
    out = []
    for x in re.split(r"[,\s]+", st("office_cidrs")):
        x = x.strip()
        if not x:
            continue
        try:
            out.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            pass
    return out


def ip_kantor(ip, jaringan):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in jaringan:
        if a.version == n.version and a in n:
            return True
    return False


class PencocokPola(object):
    """Menggabungkan semua pola menjadi dua regex besar supaya cepat untuk jutaan baris log."""

    def __init__(self, pola=None):
        pola = pola if pola is not None else semua_pola()
        self.pola = pola
        self._req = [(i, p) for i, p in enumerate(pola) if p[2] == "req"]
        self._ua = [(i, p) for i, p in enumerate(pola) if p[2] == "ua"]
        self.rx_req = self._gabung(self._req)
        self.rx_ua = self._gabung(self._ua)

    @staticmethod
    def _gabung(daftar):
        if not daftar:
            return None
        bagian = ["(?P<g%d>%s)" % (i, p[3]) for (i, p) in daftar]
        return re.compile("|".join(bagian), re.I)

    def cocok(self, target, ua):
        """Mengembalikan indeks pola pertama yang cocok, atau -1."""
        if self.rx_req is not None:
            t1 = urllib.parse.unquote_plus(target)
            t2 = urllib.parse.unquote(t1) if "%" in t1 else t1
            for t in (t1, t2) if t2 != t1 else (t1,):
                m = self.rx_req.search(t)
                if m:
                    return int(m.lastgroup[1:])
            m = self.rx_req.search(target)
            if m:
                return int(m.lastgroup[1:])
        if self.rx_ua is not None and ua:
            m = self.rx_ua.search(ua)
            if m:
                return int(m.lastgroup[1:])
        return -1


def uji_diri_pola():
    """Mengembalikan (jumlah_ok, daftar_galat)."""
    galat = []
    pola = semua_pola()
    pc = PencocokPola(pola)
    ok_n = 0
    for i, (kat, nama, bagian, rx, contoh) in enumerate(pola):
        if not contoh:
            galat.append("pola %s/%s tidak punya contoh" % (kat, nama))
            continue
        if bagian == "req":
            hit = pc.cocok(contoh, "")
        else:
            hit = pc.cocok("/", contoh)
        if hit < 0:
            galat.append("pola %s/%s tidak cocok dengan contohnya: %s" % (kat, nama, contoh))
        else:
            ok_n += 1
    for n in NORMAL_UJI:
        h = pc.cocok(n, "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36")
        if h >= 0:
            galat.append("false positive: %s cocok dengan %s/%s" % (n, pola[h][0], pola[h][1]))
    return ok_n, galat


def pola_beku_info():
    try:
        with open(POLA_BEKU, "r") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None



# ====================================================================== LOG NGINX: REKAP HARIAN
# Cara kerja rekap log harian (dijalankan tiap hari, boleh dari cron):
#   1. Baca semua log akses: folder Nginx dan folder arsip. Tiap berkas dihitung per HARI.
#   2. Satu berkas log = satu 'segmen'. Identitas segmen = (nama dasar, hash baris pertama). Log hanya bertambah di
#      belakang, jadi salinan lama yang lebih pendek (mis. salinan log aktif) dan versi akhirnya punya identitas sama.
#      Bila identitas sama, hanya yang terpanjang yang dihitung, jadi tidak ada penghitungan ganda.
#   3. Segmen yang sudah SELESAI (sudah dirotasi) disalin terkompresi ke folder arsip (izin 600). Tidak menimpa, tidak menghapus.
#   4. Hitungan harian digabung ke harian.json. Bila satu hari sudah tercatat, hitungan dipertahankan sampai ada yang
#      lebih lengkap (nilai 'total' lebih besar). Jadi data tetap ada walau log asli dihapus rotasi.
#   5. Hari dianggap PENUH bila semua log aktif sudah mulai sesudah hari itu (log sudah dirotasi).
BULAN = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10,
         "Nov": 11, "Dec": 12}
IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")
ARSIP_RE = re.compile(r"^(?P<stem>.+)__(?P<h>[0-9a-f]{12})__(?P<n>\d+)\.gz$")
VERSI_HARIAN = 3


def arsip_dir():
    return st("arsip_log") or os.path.join(DATA_DIR, "baseline-arsip")


def akar_nama(path):
    """Nama dasar tanpa akhiran rotasi: jurnal_access.log.3.gz -> jurnal_access.log; arsip -> nama dasar asli."""
    b = os.path.basename(path)
    m = ARSIP_RE.match(b)
    if m:
        return m.group("stem")
    b = re.sub(r"\.gz$", "", b)
    b = re.sub(r"\.\d+$", "", b)
    b = re.sub(r"-\d{8}$", "", b)
    return b


def domain_dari_stem(stem):
    """'jurnal.stai-ali.ac.id_access.log' -> 'jurnal.stai-ali.ac.id' (huruf kecil, tanpa awalan www.). Bukan log vhost: apa adanya."""
    m = re.match(r"^(?P<d>.+?)[_.-]access(?:[_.-].*)?\.log$", stem, re.I) or re.match(r"^access[_.-](?P<d>.+?)\.log$", stem, re.I)
    d = (m.group("d") if m else stem).lower()
    return d[4:] if d.startswith("www.") else d


def situs_uji_set():
    out = set()
    for x in re.split(r"[,\s]+", st("situs_uji")):
        x = x.strip().lower()
        if x:
            out.add(x[4:] if x.startswith("www.") else x)
    return out


def situs_cocok(path):
    """True bila log ini milik salah satu situs uji (atau pengaturan situs_uji kosong)."""
    s = situs_uji_set()
    return (not s) or (domain_dari_stem(akar_nama(path)) in s)


def _dir_sama(a, b):
    return os.path.abspath(a) == os.path.abspath(b)


def log_aktif(path):
    """Log yang masih ditulis Nginx: ada di folder log Nginx, berakhiran .log, bukan hasil rotasi, bukan arsip."""
    b = os.path.basename(path)
    return (b.endswith(".log") and not ARSIP_RE.match(b)
            and _dir_sama(os.path.dirname(path), st("nginx_log_dir") or "/var/log/nginx"))


def _daftar_dalam(dir_log, boleh_arsip=False):
    berkas = []
    if not dir_log or not os.path.isdir(dir_log):
        return berkas
    for nama in os.listdir(dir_log):
        p = os.path.join(dir_log, nama)
        if not os.path.isfile(p):
            continue
        low = nama.lower()
        if "error" in low or nama.endswith(".tmp") or nama == "SHA256SUMS":
            continue
        if (ARSIP_RE.match(nama) or "access" in low) and situs_cocok(p):
            berkas.append(p)
    return sorted(berkas)


def daftar_log(dir_log):
    return _daftar_dalam(dir_log)


def daftar_sumber():
    """Semua berkas log yang dibaca: folder Nginx dan folder arsip (tanpa duplikat path)."""
    s = _daftar_dalam(st("nginx_log_dir"))
    a = arsip_dir()
    if os.path.isdir(a):
        s += _daftar_dalam(a)
    return sorted(set(s))


def buka_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def _ambil_ip(awal):
    tok = awal.split()
    for t in tok[:3]:
        if IP_RE.match(t) and ("." in t or ":" in t):
            return t
    return tok[0] if tok else ""


def urai_baris(ln):
    """Mengurai satu baris log gaya 'combined'. Mengembalikan (tanggal, ip, metode, target, status, ua) atau None."""
    q = ln.split('"')
    if len(q) < 6:
        return None
    head = q[0]
    i = head.find("[")
    j = head.find("]", i + 1)
    if i < 0 or j < 0:
        return None
    ts = head[i + 1:j]
    try:
        tgl = datetime.date(int(ts[7:11]), BULAN[ts[3:6]], int(ts[0:2]))
    except (ValueError, KeyError, IndexError):
        return None
    bag = q[1].split(" ", 2)
    if len(bag) >= 2:
        metode, target = bag[0], bag[1]
    else:
        metode, target = "-", q[1]
    sisa = q[2].split()
    if not sisa:
        return None
    return tgl, _ambil_ip(head[:i]), metode, target, sisa[0], q[5]


def parse_tgl(s):
    try:
        return datetime.datetime.strptime(s.strip(), "%Y-%m-%d").date()
    except (ValueError, AttributeError):
        return None


def kunci_hitung(pc=None):
    """Sidik jari pengaturan yang memengaruhi hitungan: daftar pola dan jaringan kantor."""
    pc = pc or PencocokPola()
    return "%s|%s|%s|v%d" % (sha_pola(pc.pola), ",".join(sorted(str(n) for n in kunci_office())),
                             ",".join(sorted(situs_uji_set())), VERSI_HARIAN)


def hitung_berkas(path, pc, kantor, tampil=True):
    """Hitung satu berkas log per hari. Mengembalikan rekaman segmen (lihat pembuka bagian ini)."""
    hari = {}
    n = gagal = 0
    mulai = time.time()
    h1 = None
    awal = akhir = None
    rek = {"stem": akar_nama(path), "h": "", "baris": 0, "gagal": 0, "hari": {}, "awal": "", "akhir": ""}
    kunci_situs = "s_" + domain_dari_stem(rek["stem"])
    try:
        f = buka_log(path)
    except OSError as ex:
        rek["galat"] = str(ex)
        return rek
    with f:
        try:
            for ln in f:
                n += 1
                if h1 is None:
                    h1 = hashlib.sha1(ln.strip().encode("utf-8", "replace")).hexdigest()[:12]
                u = urai_baris(ln)
                if u is None:
                    gagal += 1
                    continue
                tgl, ip, metode, target, status, ua = u
                if awal is None or tgl < awal:
                    awal = tgl
                if akhir is None or tgl > akhir:
                    akhir = tgl
                c = hari.get(tgl)
                if c is None:
                    c = hari[tgl] = {}
                c["total"] = c.get("total", 0) + 1
                c[kunci_situs] = c.get(kunci_situs, 0) + 1
                lolos = status[:1] in ("2", "3")
                h = pc.cocok(target, ua)
                if h >= 0:
                    c["serang"] = c.get("serang", 0) + 1
                    kat = pc.pola[h][0]
                    c["k_" + kat] = c.get("k_" + kat, 0) + 1
                    if lolos:
                        c["lolos"] = c.get("lolos", 0) + 1
                        c["l_" + kat] = c.get("l_" + kat, 0) + 1
                if ADMIN_RE.search(target) and not ip_kantor(ip, kantor):
                    c["admin"] = c.get("admin", 0) + 1
                    if lolos:
                        c["admin_lolos"] = c.get("admin_lolos", 0) + 1
                if metode == "POST" and DAFTAR_OJS_RE.search(target):
                    c["daftar"] = c.get("daftar", 0) + 1
                    if lolos:
                        c["daftar_lolos"] = c.get("daftar_lolos", 0) + 1
                if tampil and n % 500000 == 0:
                    print("    ... %s baris (%.0f dtk)" % (fmt_angka(n), time.time() - mulai))
                    sys.stdout.flush()
        except (OSError, EOFError, UnicodeError) as ex:
            rek["galat"] = str(ex)
    rek.update({"h": h1 or "", "baris": n, "gagal": gagal, "hari": {str(k): v for k, v in hari.items()},
                "awal": str(awal) if awal else "", "akhir": str(akhir) if akhir else ""})
    return rek


def _muat_harian():
    try:
        with open(HARIAN_JSON, "r") as f:
            d = json.load(f)
        if isinstance(d, dict):
            d.setdefault("segmen", {})
            d.setdefault("hari", {})
            return d
    except (OSError, ValueError):
        pass
    return {"versi": VERSI_HARIAN, "kunci": "", "segmen": {}, "hari": {}, "ambil_terakhir": ""}


def _simpan_harian(d):
    tmp = HARIAN_JSON + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, HARIAN_JSON)


def baca_segmen(tampil=True, pc=None):
    """Membaca semua sumber log (dengan cache per berkas). Mengembalikan (daftar rekaman, cache, kunci)."""
    pc = pc or PencocokPola()
    kantor = kunci_office()
    kunci = kunci_hitung(pc)
    data = _muat_harian()
    cache = data["segmen"] if data.get("kunci") == kunci else {}
    baru = {}
    rekaman = []
    for p in daftar_sumber():
        try:
            s = os.stat(p)
        except OSError:
            continue
        ent = cache.get(p)
        if ent and ent.get("ukuran") == s.st_size and ent.get("mtime") == int(s.st_mtime) and "galat" not in ent:
            rek = ent
            dari = "cache"
        else:
            if tampil and s.st_size >= 20 * 1048576:
                print("  membaca %s (%s MB) ..." % (p, fmt_angka(s.st_size / 1048576.0)))
                sys.stdout.flush()
            rek = hitung_berkas(p, pc, kantor, tampil)
            rek["ukuran"] = s.st_size
            rek["mtime"] = int(s.st_mtime)
            dari = "baru"
        rek = dict(rek)
        rek["path"] = p
        rek["dari"] = dari
        rek["aktif"] = log_aktif(p)
        baru[p] = {k: v for k, v in rek.items() if k not in ("dari", "path")}
        rekaman.append(rek)
    return rekaman, baru, kunci


def pilih_pemenang(rekaman):
    """Satu segmen per identitas (nama dasar, hash baris pertama): yang punya baris terbanyak."""
    menang = {}
    for r in rekaman:
        if not r.get("h") or r.get("baris", 0) == 0:
            continue
        k = (r["stem"], r["h"])
        cur = menang.get(k)
        if cur is None or r["baris"] > cur["baris"] or (r["baris"] == cur["baris"] and r.get("galat", "") == "" and cur.get("galat")):
            menang[k] = r
    return menang


def jumlah_harian(menang):
    total = {}
    for r in menang.values():
        for tgl, c in r.get("hari", {}).items():
            t = total.setdefault(tgl, {})
            for k, v in c.items():
                t[k] = t.get(k, 0) + v
    return total


def hari_penuh_sampai(menang):
    """Tanggal terakhir yang sudah penuh: sebelum awal semua log aktif, dan paling lambat kemarin."""
    kemarin = datetime.date.today() - datetime.timedelta(days=1)
    awal_aktif = []
    akhir_semua = []
    for r in menang.values():
        a, z = parse_tgl(r.get("awal", "")), parse_tgl(r.get("akhir", ""))
        if z:
            akhir_semua.append(z)
        if r.get("aktif") and a:
            awal_aktif.append(a)
    if awal_aktif:
        batas = min(awal_aktif) - datetime.timedelta(days=1)
    elif akhir_semua:
        batas = max(akhir_semua) - datetime.timedelta(days=1)
    else:
        return None
    return min(batas, kemarin)


TOKEN_BOT_RE = re.compile(rb"[0-9]{8,10}:[A-Za-z0-9_-]{30,}")


def arsipkan_segmen(rek, tampil=True):
    """
    Salin satu segmen SELESAI ke folder arsip sebagai <nama-dasar>__<hash12>__<baris>.gz (izin 600).
    Tidak menimpa dan tidak menghapus. Mengembalikan (path, status).
    """
    d = arsip_dir()
    if not _siapkan_dir(d):
        return None, "folder arsip tidak bisa dibuat: %s" % d
    for f in os.listdir(d):
        m = ARSIP_RE.match(f)
        if m and m.group("stem") == rek["stem"] and m.group("h") == rek["h"] and int(m.group("n")) >= rek["baris"]:
            return os.path.join(d, f), "sudah ada"
    tujuan = os.path.join(d, "%s__%s__%d.gz" % (rek["stem"], rek["h"], rek["baris"]))
    tmp = tujuan + ".tmp"
    try:
        # Salin sambil menyamarkan token bot Telegram (log vhost telegram-bot-api memuat token pada URL /bot<token>/...)
        buka = gzip.open if rek["path"].endswith(".gz") else open
        with buka(rek["path"], "rb") as fi:
            with gzip.open(tmp, "wb", compresslevel=6) as fo:
                for baris in fi:
                    fo.write(TOKEN_BOT_RE.sub(b"[token-disamarkan]", baris))
        os.chmod(tmp, 0o600)
        os.replace(tmp, tujuan)
    except OSError as ex:
        return None, "gagal menyalin: %s" % ex
    return tujuan, "disalin"


def ambil_log(tampil=True, arsip=True, paksa=False):
    """
    Rekap harian: baca log, hitung per hari, arsipkan segmen selesai, gabungkan ke harian.json.
    Mengembalikan dict ringkasan (galat bila tidak bisa).
    """
    pc = PencocokPola()
    rekaman, cache_baru, kunci = baca_segmen(tampil, pc)
    data = _muat_harian()
    if data.get("kunci") and data["kunci"] != kunci and data["hari"] and not paksa:
        return {"galat": "pola atau jaringan kantor berubah sejak rekap terakhir; hitungan hari yang lamanya tidak bisa dihitung ulang "
                         "bila log asli sudah hilang. Kembalikan pengaturan, atau ulangi dengan persetujuan (paksa)."}
    if data.get("kunci") != kunci:
        data["hari"] = {}
    menang = pilih_pemenang(rekaman)
    total = jumlah_harian(menang)
    penuh = hari_penuh_sampai(menang)
    diperbarui = dipertahankan = 0
    for tgl, c in total.items():
        lama = data["hari"].get(tgl)
        if lama is None or c.get("total", 0) >= lama.get("total", 0):
            data["hari"][tgl] = c
            diperbarui += 1
        else:
            dipertahankan += 1
    arsip_info = {"disalin": 0, "sudah": 0, "gagal": []}
    if arsip:
        for r in menang.values():
            if r.get("aktif") or r.get("baris", 0) == 0 or r.get("galat"):
                continue
            if _dir_sama(os.path.dirname(r["path"]), arsip_dir()):
                arsip_info["sudah"] += 1
                continue
            p, status = arsipkan_segmen(r, tampil)
            if status == "disalin":
                arsip_info["disalin"] += 1
            elif status == "sudah ada":
                arsip_info["sudah"] += 1
            else:
                arsip_info["gagal"].append(status)
    data["kunci"] = kunci
    data["versi"] = VERSI_HARIAN
    data["segmen"] = cache_baru
    data["ambil_terakhir"] = sekarang()
    data["penuh_sampai"] = str(penuh) if penuh else ""
    try:
        _simpan_harian(data)
    except OSError as ex:
        return {"galat": "tidak bisa menyimpan %s: %s" % (HARIAN_JSON, ex)}
    ganda = len(rekaman) - len(menang)
    return {"berkas": len(rekaman), "segmen": len(menang), "diabaikan_ganda": max(0, ganda),
            "hari_tercatat": len(data["hari"]), "diperbarui": diperbarui, "dipertahankan": dipertahankan,
            "penuh_sampai": penuh, "arsip": arsip_info,
            "baris_gagal": sum(r.get("gagal", 0) for r in menang.values()),
            "berkas_galat": [r["path"] for r in rekaman if r.get("galat")]}


def info_ambil_log():
    """Ringkasan keadaan rekap log untuk ditampilkan di menu."""
    d = _muat_harian()
    hari = sorted(d["hari"].keys())
    a = arsip_dir()
    n_arsip = 0
    ukuran = 0
    if os.path.isdir(a):
        for f in os.listdir(a):
            p = os.path.join(a, f)
            if os.path.isfile(p) and ARSIP_RE.match(f):
                n_arsip += 1
                try:
                    ukuran += os.stat(p).st_size
                except OSError:
                    pass
    return {"hari": len(hari), "pertama": hari[0] if hari else "", "terakhir": hari[-1] if hari else "",
            "ambil_terakhir": d.get("ambil_terakhir", ""), "penuh_sampai": d.get("penuh_sampai", ""),
            "arsip_berkas": n_arsip, "arsip_mb": ukuran / 1048576.0, "arsip_dir": a}


# ------------------------------------------------------------------ periode baseline dan evaluasi
def periode(nama):
    """(tanggal awal, tanggal akhir) dari pengaturan periode_baseline atau periode_evaluasi."""
    t = [parse_tgl(x) for x in re.findall(r"\d{4}-\d{2}-\d{2}", st("periode_" + nama))]
    if len(t) != 2 or None in t or t[1] < t[0]:
        raise ValueError("pengaturan periode_%s harus dua tanggal, mis. 2026-11-21 2026-12-04" % nama)
    return t[0], t[1]


def tanggal_periode(nama):
    a, z = periode(nama)
    return [str(a + datetime.timedelta(days=i)) for i in range((z - a).days + 1)]


def rekap_periode(nama, data=None):
    """
    Rekap satu periode dari harian.json. N = seluruh permintaan, A = permintaan terindikasi (cocok pola DAN dijawab
    2xx/3xx). Hari yang belum penuh (log hari itu masih berjalan) tidak ikut dihitung.
    """
    data = data or _muat_harian()
    hari = data.get("hari", {})
    penuh = data.get("penuh_sampai") or ""
    r = {"nama": nama, "baris": [], "kosong": [], "N": 0, "A": 0, "cocok": 0, "kelas": {}, "situs": {}}
    for t in tanggal_periode(nama):
        c = hari.get(t)
        if not c or not c.get("total") or (penuh and t > penuh):
            r["kosong"].append(t)
            continue
        n, a = c["total"], c.get("lolos", 0)
        r["baris"].append((t, n, a))
        r["N"] += n
        r["A"] += a
        r["cocok"] += c.get("serang", 0)
        for k, v in c.items():
            if k[:2] in ("k_", "l_"):
                x = r["kelas"].setdefault(k[2:], [0, 0])
                x[0 if k[0] == "k" else 1] += v
            elif k.startswith("s_"):
                r["situs"][k[2:]] = r["situs"].get(k[2:], 0) + v
    r["R"] = laju(r["A"], r["N"])
    return r


def nama_periode(nama):
    a, z = periode(nama)
    return "periode %s, %s sampai %s" % (nama, a.strftime("%d-%m-%Y"), z.strftime("%d-%m-%Y"))


def _pilih_periode(teks, bawaan="baseline"):
    t = (teks or bawaan).strip().lower()
    if t in ("semua", "keduanya"):
        return ["baseline", "evaluasi"]
    if t in ("baseline", "evaluasi"):
        return [t]
    raise ValueError("periode harus baseline, evaluasi, atau semua")


def _catatan_kosong(r):
    if r["kosong"]:
        cetak("  Belum ada data penuh untuk: %s" % ", ".join(r["kosong"]))


def tampil_trafik(pilihan="semua"):
    """Rekap harian dengan kolom sama seperti Tabel 3.13. Mengembalikan daftar rekap periode."""
    hasil = []
    for nama in _pilih_periode(pilihan):
        r = rekap_periode(nama)
        hasil.append(r)
        judul("Rekap trafik harian, " + nama_periode(nama))
        cetak("  %-12s %12s %8s %10s" % ("Tanggal", "N", "A", "R"))
        for t, n, a in r["baris"]:
            cetak("  %-12s %12s %8s %10s" % (t, fmt_angka(n), fmt_angka(a), fmt_dua(laju(a, n))))
        cetak("  %-12s %12s %8s %10s" % ("%d hari" % len(r["baris"]), fmt_angka(r["N"]), fmt_angka(r["A"]), fmt_dua(r["R"])))
        for d, v in sorted(r["situs"].items()):
            cetak("  %-28s rata-rata %s permintaan per hari" % (d, fmt_angka(round(v / float(len(r["baris"]))))))
        _catatan_kosong(r)
    if hasil:
        cetak("  N = seluruh permintaan; A = permintaan terindikasi (cocok pola, dijawab 2xx/3xx); R = A / N x 10.000")
    if len(hasil) == 2:
        p = perubahan(hasil[0]["R"], hasil[1]["R"]) if hasil[0]["R"] and hasil[1]["R"] is not None else None
        if p is None:
            cetak("  P belum dapat dihitung.")
        else:
            cetak("  P = ((%s - %s) / %s) x 100 persen = %s persen%s" % (
                fmt_dua(hasil[1]["R"]), fmt_dua(hasil[0]["R"]), fmt_dua(hasil[0]["R"]), fmt_dua(p),
                " (sementara, periode belum lengkap)" if hasil[0]["kosong"] or hasil[1]["kosong"] else ""))
        cetak("  P hanya menggambarkan perubahan indikator pada log, bukan bukti pengaruh sistem.")
    return hasil


def tampil_kelas(pilihan="semua"):
    for nama in _pilih_periode(pilihan):
        r = rekap_periode(nama)
        judul("Rekap per kelas ancaman, " + nama_periode(nama))
        cetak("  %-34s %12s %12s" % ("Kelas ancaman", "Cocok pola", "2xx/3xx (A)"))
        for k in KATEGORI_URUT:
            x = r["kelas"].get(k, [0, 0])
            cetak("  %-34s %12s %12s" % (KATEGORI_NAMA.get(k, k), fmt_angka(x[0]), fmt_angka(x[1])))
        cetak("  %-34s %12s %12s" % ("Jumlah", fmt_angka(r["cocok"]), fmt_angka(r["A"])))
        _catatan_kosong(r)


# ------------------------------------------------------------------ membaca baris log mentah satu periode
RX_JAM = re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")


def baris_log(nama, pc=None):
    """
    Menghasilkan (tanggal, situs, ip, metode, target, status, ua, indeks_pola, baris_asli) untuk semua permintaan pada
    satu periode. Sumbernya sama dengan rekap harian: log Nginx dan arsipnya, tiap segmen dibaca satu kali.
    """
    pc = pc or PencocokPola()
    cocok = functools.lru_cache(maxsize=65536)(pc.cocok)          # permintaan yang sama persis tidak dicocokkan dua kali
    a, z = periode(nama)
    penuh = parse_tgl(_muat_harian().get("penuh_sampai", ""))
    z = min(z, penuh) if penuh else z          # hari yang lognya masih berjalan tidak ikut, sama dengan rekap harian
    rekaman, _c, _k = baca_segmen(False, pc)
    for r in sorted(pilih_pemenang(rekaman).values(), key=lambda x: (x["stem"], x.get("awal", ""), x["h"])):
        aw, ak = parse_tgl(r.get("awal", "")), parse_tgl(r.get("akhir", ""))
        if aw is None or ak is None or ak < a or aw > z:
            continue
        situs = domain_dari_stem(r["stem"])
        with buka_log(r["path"]) as f:
            for ln in f:
                u = urai_baris(ln)
                if u is None or not a <= u[0] <= z:
                    continue
                tgl, ip, metode, target, status, ua = u
                yield tgl, situs, ip, metode, target, status, ua, cocok(target, ua), ln.rstrip("\n")


def _kabar_baca(nama):
    """Perkiraan lama membaca log mentah, supaya alat tidak dikira macet."""
    n = rekap_periode(nama)["N"]
    if n > 300000:
        cetak("  Membaca %s baris log mentah periode %s, sekitar %d menit..." % (fmt_angka(n), nama, max(1, round(n / 600000.0))))


def baris_samar(ln, ip):
    """Satu baris log dengan IP disamarkan dan rahasia ditutup, dipotong supaya muat di layar."""
    t = redact(ln.replace(ip, samarkan_ip(ip)))
    return t if len(t) <= 230 else t[:227] + "..."


def tampil_cuplikan(pilihan="baseline"):
    """Satu baris log mentah per kelas ancaman (dipilih acak dengan benih tetap), IP disamarkan."""
    for nama in _pilih_periode(pilihan):
        _kabar_baca(nama)
        pc = PencocokPola()
        acak = random.Random(SEED_TETAP)
        pilih, n = {}, {}
        for _t, _s, ip, _m, _g, _st, _ua, h, ln in baris_log(nama, pc):
            if h < 0:
                continue
            k = pc.pola[h][0]
            n[k] = n.get(k, 0) + 1
            if acak.randrange(n[k]) == 0:          # reservoir: tiap baris berpeluang sama
                pilih[k] = (ip, ln, pc.pola[h][1])
        judul("Cuplikan log mentah, " + nama_periode(nama))
        cetak("  Satu baris per kelas ancaman, dipilih acak. Dua bagian belakang alamat IP disamarkan.")
        for k in KATEGORI_URUT:
            if k in pilih:
                ip, ln, pola = pilih[k]
                cetak("")
                cetak("  [%s] pola %s, 1 dari %s baris" % (KATEGORI_NAMA.get(k, k), pola, fmt_angka(n[k])))
                cetak("  " + baris_samar(ln, ip))
        if not pilih:
            cetak("  Tidak ada baris yang cocok, atau log mentah periode ini sudah tidak ada.")


# ------------------------------------------------------------------ asal permintaan: IP penguji atau pengunjung lain
def jaringan_penguji(tambahan=()):
    """
    Jaringan yang dipakai penulis: IP_KANTOR dan IP_KANTOR_TETAP di /etc/web-integrity.env, office_cidrs, ip_penguji, dan
    argumen perintah. Alamat IPv6 tanpa panjang prefiks dibaca sebagai /64, karena bagian belakangnya berganti-ganti.
    """
    teks = " ".join([env_kv(ENV_WI, "IP_KANTOR"), env_kv(ENV_WI, "IP_KANTOR_TETAP"), st("office_cidrs"), st("ip_penguji")]
                    + list(tambahan))
    out = []
    for x in daftar(teks):
        try:
            j = ipaddress.ip_network(x if "/" in x or ":" not in x else x + "/64", strict=False)
        except ValueError:
            cetak("  [WARN] bukan alamat IP yang sah, dilewati: %s" % x[:60])
            continue
        if j not in out:
            out.append(j)
    return out


def tampil_asal(pilihan="semua", tambahan=()):
    """Memisahkan permintaan milik penguji dari pengunjung lain, untuk memastikan baseline tidak tercampur uji sendiri."""
    jar = jaringan_penguji(tambahan)
    for nama in _pilih_periode(pilihan):
        judul("Asal permintaan, " + nama_periode(nama))
        cetak("  Alamat penguji yang dikenali: %d jaringan" % len(jar))
        _kabar_baca(nama)
        jum = {True: [0, 0, 0], False: [0, 0, 0]}
        hari_uji, situs, luar, ingat = {}, set(), {}, {}
        for tgl, s, ip, _m, target, status, _ua, h, _ln in baris_log(nama):
            if ip not in ingat:
                ingat[ip] = ip_kantor(ip, jar)
            uji = ingat[ip]
            situs.add(s)
            ada_ = 1 if h >= 0 else 0
            lolos = 1 if ada_ and status[:1] in ("2", "3") else 0
            x = jum[uji]
            x[0] += 1
            x[1] += ada_
            x[2] += lolos
            if uji and ada_:
                y = hari_uji.setdefault(str(tgl), [0, 0])
                y[0] += 1
                y[1] += lolos
            elif ada_:
                y = luar.setdefault(ip, [0, 0, tgl, tgl])
                y[0] += 1
                y[1] += lolos
                y[2], y[3] = min(y[2], tgl), max(y[3], tgl)
        tot = [jum[True][i] + jum[False][i] for i in range(3)]
        cetak("  %-18s %12s %12s %12s" % ("Asal", "N", "Cocok pola", "A"))
        for nm, x in (("IP penguji", jum[True]), ("Pengunjung lain", jum[False]), ("Jumlah", tot)):
            cetak("  %-18s %12s %12s %12s" % (nm, fmt_angka(x[0]), fmt_angka(x[1]), fmt_angka(x[2])))
        cetak("  R seluruhnya %s; R tanpa IP penguji %s" % (fmt_dua(laju(tot[2], tot[0])), fmt_dua(laju(jum[False][2], jum[False][0]))))
        cetak("  Situs yang terhitung: %s" % (", ".join(sorted(situs)) or "-"))
        sal = [s for s in situs if s in daftar(st("salinan_domains"))]
        if sal:
            _tanda("FAIL", "situs salinan ikut terhitung: %s" % ", ".join(sal))
        elif situs:
            _tanda("OK", "tidak ada situs salinan (uji-*) yang ikut terhitung")
        if hari_uji:
            _tanda("WARN", "permintaan cocok pola dari IP penguji: " + "; ".join(
                "%s (%d cocok, %d dijawab 2xx/3xx)" % (t, v[0], v[1]) for t, v in sorted(hari_uji.items())))
        elif jar and situs:
            _tanda("OK", "tidak ada permintaan cocok pola dari IP penguji")
        r = rekap_periode(nama)
        if tot[0] < r["N"]:
            _tanda("WARN", "log mentah tidak selengkap rekap harian (%s dari %s permintaan)" % (fmt_angka(tot[0]), fmt_angka(r["N"])))
        if luar:
            cetak("  Pengunjung lain dengan permintaan cocok terbanyak (periksa apakah ada IP Anda yang belum dikenali):")
            for ip, v in sorted(luar.items(), key=lambda kv: -kv[1][0])[:8]:
                cetak("    %-22s %8s cocok, %6s dijawab 2xx/3xx, %s sampai %s" % (
                    samarkan_ip(ip), fmt_angka(v[0]), fmt_angka(v[1]), v[2].strftime("%d-%m"), v[3].strftime("%d-%m")))


# ------------------------------------------------------------------ sampel untuk pemeriksaan label (Bab III bagian D.12.g)
KOLOM_SAMPEL = ["no", "waktu", "situs", "ip", "metode", "permintaan", "status", "user_agent", "kelas", "pola", "sesuai (y/t)", "alasan"]


def berkas_sampel(n=30):
    return os.path.join(DATA_DIR, "sampel-%d-baseline.csv" % n)


def buat_sampel(n=30):
    """Mengambil n permintaan secara acak dari semua permintaan cocok pola pada periode baseline, benih tetap."""
    judul("Sampel %d permintaan, %s" % (n, nama_periode("baseline")))
    p = berkas_sampel(n)
    if os.path.exists(p):
        cetak("  Sampel sudah pernah dibuat dan tidak ditimpa: %s" % p)
        return hitung_sampel(n)
    _kabar_baca("baseline")
    pc = PencocokPola()
    acak = random.Random(SEED_TETAP)
    pilih, m = [], 0
    for _tgl, s, ip, metode, target, status, ua, h, ln in baris_log("baseline", pc):
        if h < 0:
            continue
        m += 1
        jam = RX_JAM.search(ln)
        rek = [jam.group(1) if jam else "", s, samarkan_ip(ip), metode, redact(target)[:300], status, redact(ua)[:160],
               KATEGORI_NAMA.get(pc.pola[h][0], pc.pola[h][0]), pc.pola[h][1]]
        if len(pilih) < n:
            pilih.append((m, rek))
        else:
            j = acak.randrange(m)
            if j < n:
                pilih[j] = (m, rek)
    if not pilih:
        cetak("  Tidak ada permintaan yang cocok, atau log mentah periode baseline sudah tidak ada.")
        return None
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(KOLOM_SAMPEL)
        for i, (_m, rek) in enumerate(sorted(pilih), 1):
            w.writerow([i] + rek + ["", ""])
    os.chmod(p, 0o600)
    cetak("  %d dari %s permintaan yang cocok terpilih (benih acak %d)." % (len(pilih), fmt_angka(m), SEED_TETAP))
    cetak("  Berkas: %s" % p)
    cetak("  Isi kolom 'sesuai (y/t)' dan 'alasan' memakai kriteria Tabel 2.1, lalu jalankan --sampel lagi untuk menghitungnya.")
    return None


def hitung_sampel(n=30):
    """Jumlah label yang sesuai dan tidak sesuai dari berkas sampel yang sudah diisi. None bila belum ada."""
    try:
        with open(berkas_sampel(n), newline="", encoding="utf-8-sig", errors="replace") as f:
            isi = f.read()
        baris = list(csv.DictReader(isi.splitlines(), delimiter=";" if isi.split("\n", 1)[0].count(";") > 5 else ","))
    except OSError:
        return None
    nilai = [(r.get("sesuai (y/t)") or "").strip().lower()[:1] for r in baris]
    ya_, tidak = nilai.count("y"), nilai.count("t")
    cetak("  Label sampel: %d sesuai, %d tidak sesuai, %d belum diisi dari %d permintaan." % (ya_, tidak, len(nilai) - ya_ - tidak, len(nilai)))
    for r in baris:
        if (r.get("sesuai (y/t)") or "").strip().lower()[:1] == "t":
            cetak("    no %s, %s: %s" % (r.get("no"), r.get("kelas"), (r.get("alasan") or "alasan belum diisi")[:120]))
    return ya_, tidak, len(nilai)


# ------------------------------------------------------------------ database (baca saja)
def mysql_q(sql, db=None, timeout=60):
    cmd = shlex.split(st("mysql_cmd") or "mysql") + ["-N", "-B", "--connect-timeout=5"]
    if db:
        cmd.append(db)
    cmd += ["-e", sql]
    return jalankan(cmd, timeout=timeout)


def mysql_ada():
    base = shlex.split(st("mysql_cmd") or "mysql")
    return bool(base) and ada(base[0])


# ------------------------------------------------------------------ beban
def _rss_sesi(sid):
    """Jumlah memori (RSS, MB) semua proses dalam satu sesi, dibaca dari /proc."""
    halaman = 0
    for p in glob.glob("/proc/[0-9]*/stat"):
        try:
            with open(p, errors="replace") as f:
                a = f.read().rsplit(")", 1)[1].split()
            if int(a[3]) == sid:
                halaman += int(a[21])
        except (OSError, IndexError, ValueError):
            continue
    return halaman * os.sysconf("SC_PAGE_SIZE") / 1048576.0


def ukur_beban(cmd, timeout=1800):
    """Jalankan perintah sekali. Mengembalikan dict(detik, cpu_detik, rss_mb, kode, keluaran).

    Memori puncak = jumlah RSS seluruh proses modul, dicuplik tiap 0,1 detik. Nilai ru_maxrss tidak dipakai karena
    ikut membawa memori Python pemanggilnya (sekitar 30 MB), sehingga modul yang ringan tampak lebih berat."""
    t0 = time.time()
    puncak = 0.0
    with tempfile.TemporaryFile() as out:
        try:
            p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        except OSError as ex:
            return {"galat": str(ex)}
        while True:
            pid, status, ru = os.wait4(p.pid, os.WNOHANG)
            if pid != 0:
                break
            if time.time() - t0 > timeout:
                os.killpg(p.pid, signal.SIGKILL)
                _pid, status, ru = os.wait4(p.pid, 0)
                break
            puncak = max(puncak, _rss_sesi(p.pid))
            time.sleep(0.1)
        detik = time.time() - t0
        p.returncode = 0          # sudah ditunggu lewat wait4
        out.seek(0)
        teks = out.read().decode("utf-8", "replace")
    kode = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status)
    return {"detik": detik, "cpu_detik": ru.ru_utime + ru.ru_stime, "rss_mb": puncak, "kode": kode, "keluaran": teks}


# ====================================================================== PEMBANTU UJI KONFIGURASI
def daftar(teks):
    return [x.strip() for x in re.split(r"[,\s]+", teks or "") if x.strip()]


class _TanpaAlih(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_ambil(url, ua="uji-skripsi/1.0", headers=None, timeout=15, maks=300000, metode="GET", data=None,
               ikuti=False, verifikasi=True):
    """Mengembalikan (kode, header, isi_bytes). Kode 0 bila gagal terhubung."""
    ctx = ssl.create_default_context()
    if not verifikasi:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if not ikuti:
        handlers.append(_TanpaAlih())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=data, method=metode)
    req.add_header("User-Agent", ua)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        r = opener.open(req, timeout=timeout)
        return r.getcode(), dict(r.headers.items()), r.read(maks)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(maks)
        except Exception:
            body = b""
        return e.code, dict(e.headers.items()) if e.headers else {}, body
    except (urllib.error.URLError, ssl.SSLError, OSError, ValueError) as e:
        return 0, {}, str(e).encode("utf-8", "replace")


def baca_env(path):
    out = {}
    t = baca_teks(path)
    for ln in (t or "").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("export "):
            ln = ln[7:]
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        out[k.strip()] = v.strip().strip("'\"")
    return out


def hex_ke_ip(h, v6):
    b = bytes.fromhex(h)
    if v6:
        b = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
        return str(ipaddress.IPv6Address(b))
    return str(ipaddress.IPv4Address(b[::-1]))


def port_dengar(port):
    hasil = []
    for berkas, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        t = baca_teks(berkas)
        if not t:
            continue
        for ln in t.splitlines()[1:]:
            p = ln.split()
            if len(p) < 4 or p[3] != "0A":
                continue
            try:
                ip_hex, port_hex = p[1].split(":")
                if int(port_hex, 16) == port:
                    hasil.append(hex_ke_ip(ip_hex, v6))
            except (ValueError, IndexError):
                continue
    return hasil


def nginx_dump():
    if not ada("nginx"):
        return None, "perintah nginx tidak ada"
    rc, out = jalankan(["nginx", "-T"], timeout=30)
    if "server {" not in out and "server{" not in out:
        return None, out.strip()[:200]
    return out, ""


def _tanpa_komentar(teks):
    baris = []
    for ln in teks.splitlines():
        s = ln.strip()
        if s.startswith("#"):
            continue
        baris.append(re.sub(r"\s#.*$", "", ln))
    return "\n".join(baris)


def bagian_berkas(dump):
    """Pisahkan keluaran nginx -T menurut penanda '# configuration file X:'."""
    out = {}
    cur = None
    buf = []
    for ln in dump.splitlines():
        m = re.match(r"^# configuration file (.+?):\s*$", ln)
        if m:
            if cur is not None:
                out[cur] = "\n".join(buf)
            cur = m.group(1)
            buf = []
        else:
            buf.append(ln)
    if cur is not None:
        out[cur] = "\n".join(buf)
    return out


def blok_server(dump):
    """Daftar blok 'server { ... }' dari teks konfigurasi (pencocokan kurung kurawal)."""
    teks = _tanpa_komentar(dump)
    hasil = []
    for m in re.finditer(r"(?m)^\s*server\s*\{", teks):
        i = m.end()
        dalam = 1
        j = i
        while j < len(teks) and dalam > 0:
            ch = teks[j]
            if ch == "{":
                dalam += 1
            elif ch == "}":
                dalam -= 1
            j += 1
        isi = teks[i:j - 1]
        nama = []
        for mm in re.finditer(r"(?m)^\s*server_name\s+([^;]+);", isi):
            nama.extend(mm.group(1).split())
        hasil.append({"teks": isi, "nama": nama})
    return hasil


def _berkas_pertama(pola_list):
    for pat in pola_list:
        for p in sorted(glob.glob(pat)):
            if os.path.isfile(p):
                return p
    return None


def _versi_dari(path, rx):
    t = baca_teks(path, 200000)
    if not t:
        return None
    m = re.search(rx, t)
    return m.group(1) if m else None


# ====================================================================== UJI KONFIGURASI (K1-K11)
def k1_lingkungan():
    c = Hitung()
    judul("K1 Versi perangkat lunak pada server")
    os_rel = baca_teks("/etc/os-release") or ""
    m = re.search(r'(?m)^PRETTY_NAME="?([^"\n]+)"?', os_rel)
    c.info("Sistem operasi: %s" % (m.group(1) if m else "tidak terbaca"))
    rc, out = jalankan(["uname", "-r"], timeout=5)
    c.info("Kernel: %s" % (out.strip() if rc == 0 else "-"))
    if ada("nginx"):
        rc, out = jalankan(["nginx", "-v"], timeout=5)
        c.info("Nginx: %s" % out.strip().replace("nginx version: ", ""))
    else:
        c.skip("Nginx: perintah nginx tidak ada")
    fpm = sorted(glob.glob("/usr/sbin/php-fpm*") + glob.glob("/usr/sbin/php*-fpm*"))
    if fpm:
        for f in sorted(set(fpm)):
            rc, out = jalankan([f, "-v"], timeout=5)
            first = out.strip().splitlines()[0] if out.strip() else "-"
            c.info("PHP-FPM %s: %s" % (os.path.basename(f), first[:80]))
    else:
        c.skip("PHP-FPM: tidak ada di /usr/sbin (isi manual: versi tiap vhost)")
    if mysql_ada():
        rc, out = mysql_q("SELECT VERSION()")
        if rc == 0 and out.strip():
            c.info("MariaDB: %s" % out.strip().splitlines()[0])
        else:
            rc, out = jalankan(shlex.split(st("mysql_cmd")) + ["--version"], timeout=5)
            c.info("MariaDB (klien): %s" % out.strip()[:100])
    else:
        c.skip("MariaDB: klien mysql tidak ada")
    wr = st("webroot")
    utama = [os.path.join(wr, d) for d in daftar(st("situs_uji"))]       # tiga situs produksi yang diukur didahulukan
    wp = _berkas_pertama([u + "/wp-includes/version.php" for u in utama] + [wr + "/*/wp-includes/version.php"])
    ojs = _berkas_pertama([u + "/dbscripts/xml/version.xml" for u in utama] + [wr + "/*/dbscripts/xml/version.xml"])
    sl = _berkas_pertama([u + "/sysconfig.inc.php" for u in utama] + [wr + "/*/sysconfig.inc.php"])
    v = _versi_dari(wp, r"\$wp_version\s*=\s*'([^']+)'") if wp else None
    c.info("WordPress: %s%s" % (v or "tidak ditemukan", " (%s)" % wp if wp else ""))
    v = _versi_dari(ojs, r"<release>([^<]+)</release>") if ojs else None
    c.info("OJS: %s%s" % (v or "tidak ditemukan", " (%s)" % ojs if ojs else ""))
    v = _versi_dari(sl, r"SENAYAN_VERSION['\"]?\s*,\s*['\"]([^'\"]+)['\"]") if sl else None
    c.info("SLiMS: %s%s" % (v or "tidak ditemukan", " (%s)" % sl if sl else ""))
    return c


def k2_nginx():
    c = Hitung()
    judul("K2 Nginx dasar")
    if not ada("nginx"):
        c.skip("perintah nginx tidak ada")
        return c
    rc, out = jalankan(["nginx", "-t"], timeout=30)
    if rc == 0:
        c.ok("nginx -t: sintaks benar")
    else:
        c.fail("nginx -t gagal: %s" % out.strip().splitlines()[-1][:150] if out.strip() else "nginx -t gagal")
    dump, g = nginx_dump()
    if dump is None:
        c.skip("nginx -T tidak terbaca (%s). Jalankan sebagai root." % g)
        return c
    t = _tanpa_komentar(dump)
    n_rip = len(re.findall(r"(?m)^\s*set_real_ip_from\s", t))
    hdr = re.findall(r"(?m)^\s*real_ip_header\s+([^;]+);", t)
    if n_rip and hdr:
        c.ok("real_ip aktif: %d rentang set_real_ip_from, header %s" % (n_rip, hdr[0].strip()))
        if "CF-Connecting-IP" not in " ".join(hdr):
            c.warn("real_ip_header bukan CF-Connecting-IP; pastikan IP asli pengunjung yang tercatat di log")
    else:
        c.fail("real_ip belum diatur: log Nginx akan memuat IP Cloudflare, bukan IP pengunjung")
    if re.search(r"(?m)^\s*server_tokens\s+off\s*;", t):
        c.ok("server_tokens off")
    else:
        c.warn("server_tokens off tidak ditemukan (versi Nginx bisa terlihat)")
    prot = re.findall(r"(?m)^\s*ssl_protocols\s+([^;]+);", t)
    if prot:
        lemah = [x for p in prot for x in p.split() if x in ("SSLv3", "TLSv1", "TLSv1.1")]
        if lemah:
            c.warn("ssl_protocols memuat protokol lama: %s" % ", ".join(sorted(set(lemah))))
        else:
            c.ok("ssl_protocols: %s" % prot[0].strip())
    else:
        c.info("ssl_protocols tidak diatur eksplisit (memakai bawaan Nginx)")
    n_srv = len(blok_server(dump))
    c.info("Jumlah blok server: %d" % n_srv)
    return c


def _geo_izin(dump, var):
    """Isi blok 'geo $var { ... }' di konfigurasi Nginx: (nilai bawaan, daftar alamat yang diizinkan), atau None."""
    m = re.search(r"\bgeo\s+(?:\$\w+\s+)?\$%s\s*\{([^}]*)\}" % re.escape(var), _tanpa_komentar(dump))
    if not m:
        return None
    b = re.search(r"(?m)^\s*default\s+(\S+?)\s*;", m.group(1))
    return (b.group(1) if b else ""), re.findall(r"(?m)^\s*([0-9a-fA-F:.]+(?:/\d+)?)\s+1\s*;", m.group(1))


def _penolak(kode, isi):
    """Siapa yang menjawab 403: 'cloudflare', 'nginx', atau ''."""
    if kode != 403:
        return ""
    t = isi[:20000].lower()
    if b"cf-error-details" in t or b"you have been blocked" in t or b"attention required" in t:
        return "cloudflare"
    return "nginx" if b"nginx" in t else ""


def k3_salinan():
    c = Hitung()
    judul("K3 Pembatas akses situs salinan di Nginx (lapis kedua)")
    doms = daftar(st("salinan_domains"))
    if not doms:
        c.skip("domain salinan belum diisi (menu 8)")
        return c
    dump, g = nginx_dump()
    if dump is None:
        c.skip("nginx -T tidak terbaca (%s)" % g)
        return c
    for dom in doms:
        bl = [b for b in blok_server(dump) if dom in b["nama"]]
        if not bl:
            c.warn("%s: tidak ada server_name yang cocok di konfigurasi Nginx" % dom)
            continue
        for b in bl:
            m = re.search(r"if\s*\(\s*\$(\w+)\s*=\s*0\s*\)\s*\{\s*return\s+403\s*;\s*\}", b["teks"])
            geo = _geo_izin(dump, m.group(1)) if m else None
            allow = [a.strip() for a in re.findall(r"(?m)^\s*allow\s+([^;]+);", b["teks"])]
            deny = [a.strip() for a in re.findall(r"(?m)^\s*deny\s+([^;]+);", b["teks"])]
            if geo and geo[0] == "0" and geo[1]:
                c.ok("%s: selain %d alamat pada daftar izin dijawab 403" % (dom, len(geo[1])))
            elif geo:
                c.fail("%s: daftar izin $%s kosong atau nilai bawaannya bukan 0" % (dom, m.group(1)))
            elif "all" in deny and [a for a in allow if a != "all"]:
                c.ok("%s: deny all dengan %d alamat allow" % (dom, len([a for a in allow if a != "all"])))
            else:
                c.fail("%s: vhost ini tidak membatasi alamat IP" % dom)
        if ada("curl"):
            rc, out = jalankan(["curl", "-sk", "-m", "10", "--noproxy", dom, "-w", "\n%{http_code}", "--resolve", "%s:443:127.0.0.1" % dom,
                                "https://%s/" % dom], timeout=20)
            isi, _x, kode = out.rpartition("\n")
            if kode.strip() == "403":
                c.ok("%s: permintaan langsung ke Nginx dari luar daftar izin dijawab 403" % dom)
            else:
                c.warn("%s: permintaan langsung ke Nginx dijawab HTTP %s, seharusnya 403" % (dom, kode.strip()[-3:] or "-"))
        kode, _h, isi = http_ambil("https://%s/" % dom, ua="Mozilla/5.0 (X11; Linux x86_64) uji-skripsi", timeout=15, maks=20000)
        p = _penolak(kode, isi)
        c.info("%s: lewat alamat publik dijawab %s" % (dom, {
            "cloudflare": "403 oleh Cloudflare (lapis utama)", "nginx": "403 oleh Nginx, jadi lolos dari Cloudflare"}.get(
                p, "HTTP %s" % kode if kode else "gagal tersambung")))
    c.info("Lapis utama di Cloudflare diperiksa dari peramban: menu 2, kode CF.")
    return c


def _baca_ini_php(path):
    """Membaca config.inc.php gaya INI: mengembalikan {seksi: {kunci: nilai}}."""
    out = {}
    t = baca_teks(path) or ""
    sek = ""
    for ln in t.splitlines():
        s = ln.strip()
        if not s or s.startswith(";") or s.startswith("#"):
            continue
        m = re.match(r"^\[([^\]]+)\]$", s)
        if m:
            sek = m.group(1).strip().lower()
            out.setdefault(sek, {})
            continue
        if "=" in s and sek:
            k, v = s.split("=", 1)
            out[sek][k.strip().lower()] = v.split(";")[0].strip().strip("\"'")
    return out


def _cari_config_ojs():
    p = st("ojs_config")
    if p and os.path.isfile(p):
        return [p]
    wr = st("webroot")
    cand = []
    for pat in (wr + "/config.inc.php", wr + "/*/config.inc.php", "/var/www/*/config.inc.php", "/var/www/*/*/config.inc.php"):
        cand.extend(glob.glob(pat))
    hasil = []
    for f in sorted(set(cand)):
        ini = _baca_ini_php(f)
        if "captcha" in ini or ("general" in ini and "installed" in ini.get("general", {})):
            hasil.append(f)
    return hasil


def _nyala(v):
    return str(v).strip().lower() in ("on", "true", "1", "yes")


def k4_captcha():
    c = Hitung()
    judul("K4 CAPTCHA OJS 3.5 (reCAPTCHA v2 atau ALTCHA)")
    files = _cari_config_ojs()
    if not files:
        c.skip("config.inc.php OJS tidak ditemukan; isi 'ojs_config' di menu 8")
    for f in files:
        ini = _baca_ini_php(f)
        cap = ini.get("captcha")
        c.info("berkas: %s" % f)
        if cap is None:
            c.fail("bagian [captcha] tidak ada di config.inc.php")
            continue
        rec = _nyala(cap.get("recaptcha", "off"))
        alt = _nyala(cap.get("altcha", "off"))
        for k in sorted(cap):
            if k in ("recaptcha", "altcha") or not (k.startswith("recaptcha") or k.startswith("altcha") or k.startswith("captcha")):
                continue
            v = cap[k]
            if KUNCI_RAHASIA.search(k) or "key" in k:
                tampil = "terisi (%d karakter)" % len(v) if v and not v.startswith("your_") else "KOSONG atau contoh bawaan"
            else:
                tampil = v
            c.info("  %s = %s" % (k, tampil))
        c.info("recaptcha = %s, altcha = %s" % ("on" if rec else "off", "on" if alt else "off"))
        if rec:
            pub = cap.get("recaptcha_public_key", "")
            prv = cap.get("recaptcha_private_key", "")
            if pub and prv and not pub.startswith("your_") and not prv.startswith("your_"):
                c.ok("reCAPTCHA v2 aktif dan kunci terisi")
            else:
                c.fail("reCAPTCHA diset on tetapi kunci kosong atau masih contoh")
        if alt:
            if cap.get("altcha_hmackey"):
                c.ok("ALTCHA aktif dan altcha_hmackey terisi")
            else:
                c.warn("ALTCHA diset on tetapi altcha_hmackey kosong")
        if not rec and not alt:
            c.fail("tidak ada CAPTCHA bawaan yang aktif (recaptcha dan altcha sama-sama off)")
        reg = cap.get("captcha_on_register")
        if reg is None:
            c.warn("captcha_on_register tidak tertulis (periksa bawaan versi OJS Anda)")
        elif _nyala(reg):
            c.ok("captcha_on_register = on")
        else:
            c.fail("captcha_on_register = off: pendaftaran tidak dijaga")
        if cap.get("captcha_on_login") is not None:
            c.info("captcha_on_login = %s" % cap.get("captcha_on_login"))
    url = st("ojs_register_url")
    if url:
        kode, hdr, body = http_ambil(url, ikuti=True, verifikasi=True)
        if kode == 0:
            kode, hdr, body = http_ambil(url, ikuti=True, verifikasi=False)
            if kode:
                c.warn("sertifikat HTTPS halaman pendaftaran tidak lolos verifikasi (diuji tanpa verifikasi)")
        teks = body.decode("utf-8", "replace").lower() if body else ""
        if kode == 200:
            c.ok("halaman pendaftaran dapat dibuka (HTTP 200)")
            if "g-recaptcha" in teks or "recaptcha/api" in teks or "grecaptcha" in teks:
                c.ok("halaman memuat widget reCAPTCHA")
            elif "altcha" in teks:
                c.ok("halaman memuat widget ALTCHA")
            else:
                c.fail("halaman pendaftaran tidak memuat widget reCAPTCHA maupun ALTCHA")
            if "turnstile" in teks:
                c.info("ada kata 'turnstile' di halaman (bukan bawaan OJS 3.5; mungkin dari tema atau plugin)")
        else:
            c.warn("halaman pendaftaran dijawab HTTP %s" % kode)
    else:
        c.info("ojs_register_url belum diisi: pemeriksaan halaman dilewati (menu 8)")
    return c


def k5_trigger():
    c = Hitung()
    judul("K5 Trigger database OJS (lapisan 3)")
    db = st("ojs_db") or st("salinan_ojs_db") or env_kv(ENV_WI, "OJS_DB")
    if not mysql_ada():
        c.skip("klien mysql tidak ada")
        return c
    if not db and sys.stdin.isatty():
        db = tanya("  Nama database OJS (Enter = lewati): ")
        if db:
            S["ojs_db"] = db
            simpan_pengaturan()
    if not db:
        c.skip("nama database OJS belum diisi")
        return c
    if not re.match(r"^[A-Za-z0-9_$-]+$", db):
        c.fail("nama database tidak valid")
        return c
    rc, out = mysql_q("SELECT TRIGGER_NAME, EVENT_MANIPULATION, EVENT_OBJECT_TABLE, ACTION_TIMING FROM information_schema.TRIGGERS "
                      "WHERE TRIGGER_SCHEMA='%s'" % db)
    if rc != 0:
        c.skip("tidak bisa membaca information_schema: %s" % out.strip()[:120])
        return c
    baris = [ln.split("\t") for ln in out.splitlines() if ln.strip()]
    if not baris:
        c.fail("tidak ada trigger pada database %s" % db)
        return c
    for b in baris:
        c.info("trigger %s: %s %s pada tabel %s" % (b[0], b[3] if len(b) > 3 else "?", b[1] if len(b) > 1 else "?", b[2] if len(b) > 2 else "?"))
    if any(len(b) > 2 and b[2] == "users" for b in baris):
        c.ok("ada trigger pada tabel users")
    else:
        c.warn("tidak ada trigger pada tabel users; sesuaikan dengan rancangan lapisan 3")
    nama = {b[0] for b in baris}
    for t, aturan in (("l3_tolak_akun_palsu", "aturan 2 (INSERT akun palsu ditolak)"), ("l3_audit_peran", "aturan 3 (peran admin dicatat)")):
        if t in nama:
            c.ok("%s: trigger %s ada" % (aturan, t))
        else:
            c.warn("%s: trigger %s belum ada -> bash L3-trigger-ojs.sh" % (aturan, t))
    return c


def env_kv(path, key):
    """Baca satu nilai KEY=... dari berkas env (tanpa menjalankan berkasnya)."""
    try:
        for ln in open(path, errors="replace"):
            m = re.match(r'\s*%s\s*=\s*"?([^"\n]*)"?\s*$' % re.escape(key), ln)
            if m:
                return m.group(1).strip()
    except OSError:
        pass
    return ""


def firewall_3306_terbatas():
    """Daftar sumber yang diizinkan firewall ke port 3306, atau [] bila ada aturan ACCEPT tanpa sumber (terbuka)."""
    rc, out = jalankan(["iptables", "-S"], timeout=10)
    if rc != 0:
        return []
    sumber = []
    for ln in out.splitlines():
        if "--dport 3306" not in ln or "ACCEPT" not in ln:
            continue
        m = re.search(r"-s (\S+)", ln)
        if not m:
            return []
        if not m.group(1).startswith("127."):
            sumber.append(m.group(1))
    return sumber


def k6_database():
    c = Hitung()
    judul("K6 Keamanan database (L4)")
    if not mysql_ada():
        c.skip("klien mysql tidak ada")
        return c
    rc, out = mysql_q("SELECT User, Host FROM mysql.user WHERE User='' OR Host='%'")
    if rc != 0:
        c.skip("tidak bisa masuk ke MariaDB (butuh root): %s" % out.strip()[:120])
        return c
    ang = [x for x in out.splitlines() if x.strip()]
    if not ang:
        c.ok("1. tidak ada akun anonim dan akun dengan host %")
    else:
        c.fail("1. akun anonim atau host %%: %s" % "; ".join(x.replace("\t", "@") for x in ang[:5]))
    rc, out = mysql_q("SHOW DATABASES")
    sisa = [d for d in out.split() if re.match(r"^(dvwa|test|demo|sample|example)", d, re.I)]
    if sisa:
        c.fail("2. database sisa: %s" % ", ".join(sisa))
    else:
        c.ok("2. tidak ada database sisa (dvwa, test, demo)")
    rc, out = mysql_q("SELECT User, Host FROM mysql.user WHERE User NOT IN ('root','mariadb.sys','mysql','')")
    akun = [ln.split("\t") for ln in out.splitlines() if ln.strip()]
    banyak = []
    global_priv = []
    for a in akun:
        if len(a) < 2 or not re.match(r"^[A-Za-z0-9_.@%-]+$", a[0]) or not re.match(r"^[A-Za-z0-9_.:%/-]+$", a[1]):
            continue
        rc2, g = mysql_q("SHOW GRANTS FOR '%s'@'%s'" % (a[0], a[1]))
        dbs = set()
        for ln in g.splitlines():
            m = re.search(r"ON (.+?) TO ", ln)
            if not m:
                continue
            obj = m.group(1).strip()
            if obj.startswith("*.*"):
                if "USAGE" not in ln.split(" ON ")[0]:
                    global_priv.append(a[0])
            else:
                dbs.add(obj.split(".")[0])
        if len(dbs) > 1:
            banyak.append("%s (%d database)" % (a[0], len(dbs)))
    if global_priv:
        c.fail("3. akun dengan hak global (*.*): %s" % ", ".join(sorted(set(global_priv))))
    elif banyak:
        c.warn("3. akun menjangkau banyak database: %s" % "; ".join(banyak))
    else:
        c.ok("3. tiap akun situs terbatas pada databasenya sendiri (%d akun diperiksa)" % len(akun))
    rc, out = mysql_q("SELECT User, Host FROM mysql.user WHERE (File_priv='Y' OR Super_priv='Y') "
                      "AND User NOT IN ('root','mariadb.sys','mysql')")
    fs = [x for x in out.splitlines() if x.strip()]
    if rc != 0:
        c.skip("4. kolom File_priv/Super_priv tidak terbaca")
    elif fs:
        c.fail("4. akun non-root dengan FILE atau SUPER: %s" % "; ".join(x.replace("\t", "@") for x in fs[:5]))
    else:
        c.ok("4. tidak ada akun non-root dengan hak FILE atau SUPER")
    c.skip("5-6. TLS koneksi database dan enkripsi disk berada di luar rancangan (Bab III); tidak diperiksa")
    alamat = port_dengar(3306)
    if not alamat:
        c.ok("7. port 3306 tidak mendengarkan TCP (hanya socket)")
    else:
        publik = [a for a in alamat if a not in ("127.0.0.1", "::1")]
        if publik:
            terbatas = firewall_3306_terbatas()
            if terbatas:
                c.warn("7. port 3306 mendengarkan di %s, tetapi firewall hanya mengizinkan %s; pastikan akun remote "
                       "memakai REQUIRE SSL" % (", ".join(sorted(set(publik))), ", ".join(terbatas)))
            else:
                c.fail("7. port 3306 mendengarkan di %s" % ", ".join(sorted(set(publik))))
        else:
            c.ok("7. port 3306 hanya di loopback (%s)" % ", ".join(sorted(set(alamat))))
    return c


def k7_izin():
    c = Hitung()
    judul("K7 Izin berkas rahasia")
    rahasia = set(glob.glob("/etc/*.env")) | set(glob.glob(os.path.join(st("script_dir"), "*.env")))
    for extra in ("/root/.my.cnf", "/etc/web-integrity.env"):
        if os.path.isfile(extra):
            rahasia.add(extra)
    if not rahasia:
        c.info("tidak ada berkas *.env ditemukan di /etc atau folder script")
    for p in sorted(rahasia):
        try:
            s = os.stat(p)
        except OSError:
            continue
        mode = stat_mode(s)
        pemilik = _nama_uid(s.st_uid)
        if s.st_mode & 0o077:
            c.fail("%s izin %s milik %s (seharusnya 600, milik root)" % (p, mode, pemilik))
        elif s.st_uid != 0:
            c.warn("%s izin %s tetapi pemilik %s (seharusnya root)" % (p, mode, pemilik))
        else:
            c.ok("%s izin %s milik root" % (p, mode))
    wr = st("webroot")
    app = set()
    for pat in (wr + "/config.inc.php", wr + "/*/config.inc.php", wr + "/wp-config.php", wr + "/*/wp-config.php",
                wr + "/sysconfig.local.inc.php", wr + "/*/sysconfig.local.inc.php"):
        app.update(glob.glob(pat))
    for p in sorted(app):
        try:
            s = os.stat(p)
        except OSError:
            continue
        mode = stat_mode(s)
        if s.st_mode & 0o007:
            c.fail("%s izin %s: dapat dibaca semua pengguna" % (p, mode))
        else:
            c.ok("%s izin %s milik %s" % (p, mode, _nama_uid(s.st_uid)))
    if not app:
        c.info("config aplikasi (config.inc.php, wp-config.php) tidak ditemukan di %s" % wr)
    return c


def stat_mode(s):
    return "%o" % (s.st_mode & 0o7777)


def _nama_uid(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        return str(uid)


# (kunci, arti, jumlah baris aktif yang diharapkan, wajib). Kunci dicari di systemd timer, systemd service, dan cron.
HARAPAN_TIMER = [
    ("web-integrity", "pemantau file kode (lapisan deteksi)", 1, True),
    ("db-integrity", "audit akun dan sesi database", 1, True),
    ("cek-all", "audit menyeluruh", 1, True),
    ("webscan", "pemindai WordPress mingguan", 1, True),
    ("notify-run", "pembungkus audit + notifikasi Telegram", 1, True),
    ("backup-verify", "verifikasi backup harian dan restore-test mingguan", 1, True),
    ("persistence", "persistence-killer (dry atau auto)", 1, True),
    ("soc", "SOC-IR dan pengirim laporan", 1, True),
    ("fw.sh", "penyusun ulang aturan firewall", 1, True),
    ("cek-disk", "peringatan dan rotasi disk", 1, True),
    ("backup-all-web", "backup: zip tiap situs (00:10)", 1, True),
    ("backup-all-db", "backup: dump tiap database (00:10)", 1, True),
    ("backup_vps", "backup: zip VPS, Telegram, GitLab (02:30)", 1, True),
    ("backup-supabase-storage", "backup: storage Supabase (mingguan)", 1, True),
    ("rclone copy", "backup: salin ke Google Drive (04:30, 05:30, 07:00)", 3, True),
    ("rclone delete", "backup: hapus berkas Drive lebih dari 90 hari (WEB bulanan, DB tiga bulanan)", 2, True),
    ("update-ip-cloudflare", "pembaruan rentang IP Cloudflare", 1, False),
]


def _teks_cron():
    teks = ""
    for p in ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*")) + sorted(glob.glob("/var/spool/cron/crontabs/*")) \
            + sorted(glob.glob("/var/spool/cron/*")):
        if os.path.isfile(p):
            t = baca_teks(p, 200000)
            if t:
                teks += "\n" + t
    if ada("crontab"):
        rc, out = jalankan(["crontab", "-l"], timeout=10)
        if rc == 0:
            teks += "\n" + out
    return teks


def k8_timer():
    c = Hitung()
    judul("K8 Timer, service, dan cron yang diharapkan")
    teks_timer = teks_svc = ""
    if ada("systemctl"):
        rc, out = jalankan(["systemctl", "list-timers", "--all", "--no-pager"], timeout=20)
        if rc == 0:
            teks_timer = out
        rc, out = jalankan(["systemctl", "list-units", "--type=service", "--all", "--no-pager"], timeout=20)
        if rc == 0:
            teks_svc = out
    teks_cron = _teks_cron()
    if not teks_timer and not teks_cron and not teks_svc:
        c.skip("tidak bisa membaca systemd maupun cron (jalankan sebagai root)")
        return c
    baris_cron = [ln.strip() for ln in teks_cron.splitlines() if ln.strip()]
    for kunci, arti, jumlah, wajib in HARAPAN_TIMER:
        a = [re.sub(r"\s+", " ", ln.strip()) for ln in teks_timer.splitlines() if kunci in ln]
        s = [re.sub(r"\s+", " ", ln.strip()) for ln in teks_svc.splitlines() if kunci in ln]
        aktif = [ln for ln in baris_cron if kunci in ln and not ln.startswith("#")]
        mati = [ln for ln in baris_cron if kunci in ln and ln.startswith("#")]
        if a:
            c.ok("%s (%s): systemd timer: %s" % (kunci, arti, a[0][:100]))
        elif len(aktif) >= jumlah:
            c.ok("%s (%s): cron, %d baris aktif: %s" % (kunci, arti, len(aktif), re.sub(r"\s+", " ", aktif[0])[:90]))
        elif aktif:
            c.warn("%s (%s): cron aktif %d baris, diharapkan %d" % (kunci, arti, len(aktif), jumlah))
        elif s:
            c.ok("%s (%s): systemd service: %s" % (kunci, arti, s[0][:100]))
        elif mati:
            (c.warn if wajib else c.info)("%s (%s): hanya ada baris cron yang dikomentari (nonaktif): %s"
                                          % (kunci, arti, re.sub(r"\s+", " ", mati[0])[:80]))
        else:
            (c.warn if wajib else c.info)("%s (%s): tidak ditemukan di timer, service, maupun cron" % (kunci, arti))
    return c


def _umur_jam(path):
    try:
        return (time.time() - os.stat(path).st_mtime) / 3600.0
    except OSError:
        return None


RX_WEB = re.compile(r"^(?:\d{4}_\d{2}_\d{2}-)?(?P<n>.+?)-web\.zip$")
RX_DB = re.compile(r"^(?:\d{4}_\d{2}_\d{2}-)?(?P<n>.+?)(?:-\d{4}_\d{2}_\d{2})?\.sql(?:\.gz)?$")
RX_ZIP_VPS = re.compile(r"^(?P<n>.+?)(?:[-_]\d{4}[-_]\d{2}[-_]\d{2})?\.(?:zip|tar\.gz|tgz)$")
LOG_BACKUP = ("/var/log/backup_web.log", "/var/log/backup_db.log", "/var/log/backup_vps.log")


def _kelompok_terbaru(d, rx):
    """Kelompokkan berkas folder d menurut nama logis (grup 'n'): {nama: [(mtime, ukuran, path)] dari yang terbaru}."""
    out = {}
    try:
        daftar_f = os.listdir(d)
    except OSError:
        return out
    for f in daftar_f:
        m = rx.match(f)
        p = os.path.join(d, f)
        if not m or not os.path.isfile(p):
            continue
        try:
            s = os.stat(p)
        except OSError:
            continue
        out.setdefault(m.group("n"), []).append((s.st_mtime, s.st_size, p))
    for k in out:
        out[k].sort(reverse=True)
    return out


def _baca_dump(path, maks_mb=800):
    """Baca dump (.sql.gz atau .sql) sampai habis: keutuhan gzip, jumlah CREATE TABLE di 4 MB pertama, penutup 'Dump completed'."""
    h = {"gzip_ok": True, "byte": 0, "create": 0, "selesai": False, "galat": "", "dilewati": False}
    try:
        if os.stat(path).st_size > maks_mb * 1048576:
            h["dilewati"] = True
            return h
        buka = gzip.open if path.endswith(".gz") else open
        ekor = b""
        with buka(path, "rb") as f:
            while True:
                blk = f.read(1048576)
                if not blk:
                    break
                if h["byte"] < 4 * 1048576:
                    h["create"] += blk.count(b"CREATE TABLE")
                h["byte"] += len(blk)
                ekor = (ekor + blk)[-512:]
        # mysqldump: "-- Dump completed on ..."; pg_dump: "-- PostgreSQL database dump complete"
        h["selesai"] = b"Dump completed" in ekor or b"database dump complete" in ekor
    except (OSError, EOFError, ValueError, zlib.error) as ex:
        h["gzip_ok"] = False
        h["galat"] = str(ex)[:80]
    return h


def _cek_zip(c, p, dalam):
    nama = os.path.basename(p)
    try:
        with zipfile.ZipFile(p) as z:
            n = len(z.namelist())
            if n == 0:
                c.fail("%s: zip kosong" % nama)
                return False
            if dalam:
                rusak = z.testzip()
                if rusak:
                    c.fail("%s: berkas rusak di dalam zip: %s" % (nama, rusak))
                    return False
                c.ok("%s: %d berkas, uji isi penuh utuh" % (nama, n))
            else:
                c.ok("%s: daftar isi terbaca (%d berkas); uji isi penuh dilewati" % (nama, n))
        return True
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as ex:
        c.fail("%s: zip tidak terbaca: %s" % (nama, str(ex)[:80]))
        return False


def _umur_dari_mtime(mt):
    return (time.time() - mt) / 3600.0


def _ukuran_terhadap_rata(c, nama, daftar_f):
    sebelumnya = [x[1] for x in daftar_f[1:8] if x[1] > 100]
    if sebelumnya:
        r = sum(sebelumnya) / float(len(sebelumnya))
        if r and daftar_f[0][1] < 0.5 * r:
            c.warn("%s: ukuran terbaru %s MB kurang dari 50 persen rata-rata %d backup sebelumnya (%s MB)"
                   % (nama, fmt_angka(daftar_f[0][1] / 1048576.0), len(sebelumnya), fmt_angka(r / 1048576.0)))
            return False
    return True


def folder_backup(jenis):
    """Lokasi backup: pengaturan alat uji, lalu BACKUP_*_DIR di /etc/web-integrity.env (sama dengan backup-verify.sh)."""
    kunci = {"web": ("backup_web_dir", "BACKUP_WEB_DIR", "/var/opt/BACKUP/web"),
             "db": ("backup_db_dir", "BACKUP_DB_DIR", "/var/opt/BACKUP/DB"),
             "vps": ("backup_vps_dir", "BACKUP_VPS_DIR", "/var/opt/BACKUP/vps")}[jenis]
    return st(kunci[0]) or env_kv(ENV_WI, kunci[1]) or kunci[2]


BATAS_T1, BATAS_VPS = 24, 30          # jam; sama dengan MAX_JAM dan MAX_JAM_VPS di backup-verify.sh


def _tanpa_lewat(c, grup):
    """Buang kelompok yang juga dilewati M4: pola BV_LEWATI, salinan uji (uji_*), dan sisa uji pulih."""
    import fnmatch
    pola = ["uji_*", "zz_restore_test_*"] + env_kv(ENV_WI, "BV_LEWATI").split()
    for nama in sorted(grup):
        kelompok = re.sub(r"^\d{4}[_-]\d{2}[_-]\d{2}[-_]", "", os.path.basename(grup[nama][0][2]))
        if any(fnmatch.fnmatch(kelompok, x) for x in pola):
            c.info("%s dilewati, sama seperti di M4" % nama)
            del grup[nama]
    return grup


def _tingkat1_web(c, rekap, dalam):
    d = folder_backup("web")
    c.info("tingkat 1, web: %s" % d)
    if not os.path.isdir(d):
        c.skip("folder tidak ada; ubah 'backup_web_dir' di menu 8 bila lokasinya lain")
        return
    grup = _tanpa_lewat(c, _kelompok_terbaru(d, RX_WEB))
    if not grup:
        c.fail("tidak ada berkas *-web.zip di %s" % d)
        rekap["t1_web"] = (0, 0)
        return
    ok_n = 0
    for nama in sorted(grup):
        mt, ukuran, p = grup[nama][0]
        umur = _umur_dari_mtime(mt)
        lengkap = True
        if umur >= BATAS_T1:
            c.fail("%s: salinan terbaru berumur %.1f jam (batas %d jam)" % (nama, umur, BATAS_T1))
            lengkap = False
        else:
            c.ok("%s: usia %.1f jam, %s MB" % (nama, umur, fmt_angka(ukuran / 1048576.0)))
        if ukuran > 2 * 1024 ** 3 and not dalam:
            c.info("%s: lebih dari 2 GB, tidak masuk Telegram (batas 1,9 GB)" % nama)
        if not _cek_zip(c, p, dalam and ukuran <= 3 * 1024 ** 3):
            lengkap = False
        if not _ukuran_terhadap_rata(c, nama, grup[nama]):
            lengkap = False
        ok_n += 1 if lengkap else 0
    rekap["t1_web"] = (ok_n, len(grup))


def _tingkat1_db(c, rekap):
    d = folder_backup("db")
    c.info("tingkat 1, database: %s" % d)
    if not os.path.isdir(d):
        c.skip("folder tidak ada; ubah 'backup_db_dir' di menu 8 bila lokasinya lain")
        return
    grup = _tanpa_lewat(c, _kelompok_terbaru(d, RX_DB))
    if not grup:
        c.fail("tidak ada berkas .sql.gz di %s" % d)
        rekap["t1_db"] = (0, 0)
        return
    ok_n = 0
    for nama in sorted(grup):
        mt, ukuran, p = grup[nama][0]
        umur = _umur_dari_mtime(mt)
        lengkap = True
        fn = os.path.basename(p)
        if umur >= BATAS_T1:
            c.fail("%s: salinan terbaru berumur %.1f jam (batas %d jam)" % (fn, umur, BATAS_T1))
            lengkap = False
        if ukuran < 100:
            c.fail("%s hanya %d byte (gzip dari masukan kosong = 20 byte): dump KOSONG" % (fn, ukuran))
            rekap.setdefault("dump_kosong", []).append(fn)
            rekap.setdefault("t1_db_rusak", []).append(fn)
            lengkap = False
        else:
            h = _baca_dump(p)
            if h["dilewati"]:
                c.skip("%s: lebih dari 800 MB, uji isi dilewati" % fn)
            elif not h["gzip_ok"]:
                c.fail("%s: gzip rusak (%s)" % (fn, h["galat"]))
                lengkap = False
            else:
                if h["create"] == 0:
                    c.fail("%s: tidak ada CREATE TABLE di 4 MB pertama (isi dump tidak wajar)" % fn)
                    lengkap = False
                if not h["selesai"] and p.endswith(".gz"):
                    c.warn("%s: penutup 'Dump completed' tidak ditemukan (dump terpotong atau dibuat tanpa komentar penutup)" % fn)
                    lengkap = False
                if lengkap:
                    c.ok("%s: usia %.1f jam, %s KB, %d CREATE TABLE, penutup ada" % (fn, umur, fmt_angka(ukuran / 1024.0), h["create"]))
            if not _ukuran_terhadap_rata(c, fn, grup[nama]):
                lengkap = False
        ok_n += 1 if lengkap else 0
    rekap["t1_db"] = (ok_n, len(grup))


def _tingkat1_vps(c, rekap, dalam):
    d = folder_backup("vps")
    c.info("tingkat 1, zip VPS: %s" % d)
    if not os.path.isdir(d):
        c.skip("folder tidak ada; ubah 'backup_vps_dir' di menu 8 bila lokasinya lain")
        return
    grup = _tanpa_lewat(c, _kelompok_terbaru(d, RX_ZIP_VPS))
    if not grup:
        c.fail("tidak ada zip VPS di %s" % d)
        rekap["t1_vps"] = (0, 0)
        return
    ok_n = 0
    for nama in sorted(grup):
        mt, ukuran, p = grup[nama][0]
        umur = _umur_dari_mtime(mt)
        lengkap = umur < BATAS_VPS
        (c.ok if lengkap else c.fail)("%s: usia %.1f jam, %s MB" % (os.path.basename(p), umur, fmt_angka(ukuran / 1048576.0)))
        if p.endswith(".zip") and ukuran <= 6 * 1024 ** 3:
            lengkap = _cek_zip(c, p, dalam and ukuran <= 3 * 1024 ** 3) and lengkap
        ok_n += 1 if lengkap else 0
    rekap["t1_vps"] = (ok_n, len(grup))


def _tingkat2(c, rekap):
    g = st("git_backup_dir")
    if g and os.path.isdir(g) and ada("git"):
        rc, out = jalankan(["git", "-C", g, "log", "-1", "--format=%ct"], timeout=20)
        try:
            umur = (time.time() - int(out.strip())) / 3600.0
            (c.ok if umur < 30 else c.warn)("tingkat 2 (GitLab): commit terakhir %.1f jam lalu" % umur)
            rekap["t2_git"] = umur < 30
        except ValueError:
            c.warn("tingkat 2 (GitLab): riwayat commit tidak terbaca di %s" % g)
    else:
        c.info("tingkat 2 (GitLab): isi 'git_backup_dir' di menu 8 untuk ikut diperiksa")
    c.info("tingkat 2 (Telegram): cek manual. Laporan job 02:30 harus memuat semua langkah OK, dan berkas di atas 1,9 GB akan dilewati")


def _tingkat3(c, rekap):
    r = st("rclone_remote")
    if not r:
        c.info("tingkat 3 (Google Drive): isi 'rclone_remote' (mis. gdrive:) di menu 8, atau cek tanggal berkas di Drive secara manual")
        return
    if not ada("rclone"):
        c.skip("tingkat 3: perintah rclone tidak ada")
        return
    r = r if r.endswith(":") or r.endswith("/") else r + "/"
    lokasi = (("web", r + (st("rclone_web_path") or "VPS-Website/WEB")), ("db", r + (st("rclone_db_path") or "VPS-Website/DB")),
              ("akar", r))
    for kode, tujuan in lokasi:
        rc, out = jalankan(["rclone", "lsf", tujuan, "--files-only", "--max-age", "3d", "--format", "tsp", "--separator", "|"], timeout=120)
        if rc != 0:
            c.warn("tingkat 3 (%s): rclone gagal: %s" % (kode, out.strip()[:100]))
            continue
        baris = [x for x in out.splitlines() if x.count("|") >= 2]
        c.info("tingkat 3 (%s): %d berkas berumur kurang dari 3 hari di %s" % (kode, len(baris), tujuan))
        nama_ok = 0
        kecil = []
        for x in baris:
            t, ukuran, nama = x.split("|", 2)
            try:
                uk = int(ukuran)
            except ValueError:
                uk = -1
            if 0 <= uk < 100:
                kecil.append(nama)
            nama_ok += 1
        rekap["t3_" + kode] = nama_ok
        for k in kecil:
            c.fail("tingkat 3: %s di Drive hanya berukuran sangat kecil (dump kosong?)" % k)
            rekap.setdefault("dump_kosong", []).append(k)
        if baris:
            terbaru = sorted(baris, reverse=True)[0].split("|", 2)
            c.ok("tingkat 3 (%s): terbaru %s (%s byte), waktu rclone %s" % (kode, terbaru[2][:60], terbaru[1], terbaru[0]))
        elif kode != "akar":
            c.fail("tingkat 3 (%s): tidak ada salinan baru dalam 3 hari" % kode)


def _log_job(c):
    for p in LOG_BACKUP:
        if not os.path.exists(p):
            continue
        umur = _umur_jam(p)
        t = baca_teks(p, 5000000) or ""
        akhir = t.splitlines()[-300:]
        salah = [x for x in akhir if re.search(r"(?i)\b(error|gagal|failed|fatal|exit(ed)? (code|status)[ :]*[1-9])", x)]
        c.info("log job %s: terakhir diubah %.1f jam lalu" % (p, umur if umur is not None else -1))
        if salah:
            c.warn("%s: %d baris berisi galat pada 300 baris terakhir; contoh: %s" % (os.path.basename(p), len(salah), salah[-1].strip()[:100]))
        else:
            c.ok("%s: tidak ada kata galat pada 300 baris terakhir" % os.path.basename(p))


def k9_backup():
    c = Hitung()
    judul("K9 Backup tiga tingkat (kelengkapan hari ini, keutuhan, dump kosong, RPO)")
    dalam = False
    if sys.stdin.isatty():
        dalam = ya("  Uji isi zip sampai habis (unzip -t, bisa beberapa menit)?", False)
    rekap = {}
    _tingkat1_web(c, rekap, dalam)
    _tingkat1_db(c, rekap)
    _tingkat1_vps(c, rekap, dalam)
    _tingkat2(c, rekap)
    _tingkat3(c, rekap)
    _log_job(c)
    d = folder_backup("web")
    if os.path.isdir(d):
        try:
            du = shutil.disk_usage(d)
            persen = du.used * 100.0 / du.total
            msg = "disk %s terpakai %.0f persen (cek-disk.py: peringatan 40 dan 50 persen, rotasi di atas 50 persen)" % (d, persen)
            (c.ok if persen < 40 else c.warn if persen <= 50 else c.fail)(msg)
        except OSError:
            pass
    judul("K9 ringkasan kelengkapan")
    for kode, nama in (("t1_web", "tingkat 1, zip web"), ("t1_db", "tingkat 1, dump database"), ("t1_vps", "tingkat 1, zip VPS")):
        if kode in rekap:
            ok_n, n = rekap[kode]
            cetak("  %-28s %d dari %d lengkap dan valid" % (nama, ok_n, n))
            catat("K9", "kelengkapan " + kode, "", "%d/%d" % (ok_n, n))
    if rekap.get("dump_kosong"):
        cetak("  dump kosong: %s" % ", ".join(sorted(set(rekap["dump_kosong"]))))
        catat("K9", "dump kosong", "", "ya", "", ", ".join(sorted(set(rekap["dump_kosong"]))))
    cetak("  RPO dari jam cron: server paling lama 24 jam; Drive: dump sekitar 31 jam, zip web sekitar 29 jam, zip VPS sekitar 26 jam")
    return c


CF_TOKEN_KEYS = ("CF_AUTH_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_TOKEN", "CF_TOKEN", "CLOUDFLARE_TOKEN")
CF_ZONE_KEYS = ("CF_ZONE_ID", "CLOUDFLARE_ZONE_ID", "ZONE_ID", "CF_ZONE")


def _cari_env_cf():
    kandidat = []
    if st("cf_env_file"):
        kandidat.append(st("cf_env_file"))
    kandidat += ["/etc/bodyguard/cloudflare.env"] + sorted(glob.glob("/etc/*.env")) + sorted(glob.glob(os.path.join(st("script_dir"), "*.env")))
    for p in kandidat:
        env = baca_env(p)
        tok = next((env[k] for k in CF_TOKEN_KEYS if env.get(k)), "")
        zon = next((env[k] for k in CF_ZONE_KEYS if env.get(k)), "")
        if tok and zon:
            return p, tok, zon
    return None, "", ""


def k10_cloudflare():
    c = Hitung()
    judul("K10 Aturan WAF Cloudflare (API, hanya membaca)")
    p, tok, zon = _cari_env_cf()
    if not p:
        c.skip("token dan zone id Cloudflare tidak ditemukan di berkas *.env; isi 'cf_env_file' di menu 8")
        c.info("Cara manual: Cloudflare > Security > WAF > Custom rules; catat 5 aturan (nama, aksi, aktif) untuk Lampiran 4.")
        return c
    c.info("kunci Cloudflare ditemukan di %s (isinya tidak ditampilkan)" % p)
    h = {"Authorization": "Bearer " + tok, "Content-Type": "application/json"}
    base = "https://api.cloudflare.com/client/v4"
    kode, _hd, body = http_ambil(base + "/zones/" + zon, headers=h, timeout=20)
    try:
        zinfo = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        zinfo = {}
    if kode != 200 or not zinfo.get("success"):
        c.warn("API zona gagal (HTTP %s). Token mungkin tidak punya izin baca." % kode)
        return c
    res = zinfo.get("result", {})
    c.info("zona: %s, paket: %s" % (res.get("name", "?"), (res.get("plan") or {}).get("name", "?")))
    akun = (res.get("account") or {}).get("id", "")
    kode, _hd, body = http_ambil(base + "/zones/%s/rulesets/phase/http_request_firewall_custom/entrypoint" % zon, headers=h, timeout=20)
    try:
        rs = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        rs = {}
    if kode == 200 and rs.get("success"):
        rules = (rs.get("result") or {}).get("rules", [])
        c.info("jumlah custom rule: %d (batas Free Tier 5)" % len(rules))
        for i, r in enumerate(rules, 1):
            ekspr = r.get("expression", "")
            pakai_daftar = "$hacker" in ekspr or "hacker" in ekspr
            c.info("  %d. %s | aksi=%s | aktif=%s | ekspresi %d karakter%s" % (
                i, (r.get("description") or "(tanpa nama)")[:50], r.get("action", "?"),
                "ya" if r.get("enabled", True) else "tidak", len(ekspr), " | memakai daftar hacker" if pakai_daftar else ""))
        if len(rules) <= 5:
            c.ok("jumlah aturan sesuai batas Free Tier")
        else:
            c.warn("jumlah aturan lebih dari 5")
        if any("hacker" in r.get("expression", "") for r in rules):
            c.ok("ada aturan yang merujuk daftar IP hacker (aturan dinamis cf-guard)")
        else:
            c.warn("tidak ada aturan yang merujuk daftar IP hacker")
        blokir = [r for r in rules if r.get("action") == "block" and r.get("enabled", True)]
        for dom in daftar(st("salinan_domains")):
            kena = [(r.get("description") or "tanpa nama")[:40] for r in blokir if dom in r.get("expression", "")]
            if kena:
                c.ok("situs salinan %s dibatasi aturan: %s" % (dom, ", ".join(kena)))
            else:
                c.info("nama %s tidak tertulis di aturan blokir; pastikan lewat pemeriksaan CF" % dom)
        simpan_bukti("K10-rules", "Aturan WAF Cloudflare (tanpa token)", json.dumps(
            [{"description": r.get("description"), "action": r.get("action"), "enabled": r.get("enabled", True),
              "expression": r.get("expression")} for r in rules], indent=2))
    else:
        c.warn("API ruleset gagal (HTTP %s)" % kode)
    if akun:
        kode, _hd, body = http_ambil(base + "/accounts/%s/rules/lists" % akun, headers=h, timeout=20)
        try:
            ls = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            ls = {}
        if kode == 200 and ls.get("success"):
            for x in ls.get("result", []):
                if x.get("name") == "hacker":
                    c.ok("daftar IP 'hacker' ada, jumlah entri: %s" % x.get("num_items", "?"))
                    break
            else:
                c.warn("daftar IP bernama 'hacker' tidak ditemukan")
        else:
            c.info("daftar IP tidak terbaca (HTTP %s); token perlu izin Account Filter Lists baca" % kode)
    return c


def k11_persistence():
    c = Hitung()
    judul("K11 Hardening dan persistence-killer")
    www = st("www_user")
    cd = baca_teks("/etc/cron.deny") or ""
    if www in cd.split():
        c.ok("%s ada di /etc/cron.deny" % www)
    else:
        c.warn("%s belum ada di /etc/cron.deny (persistence-killer.sh --kill --harden)" % www)
    rc, out = jalankan(["getent", "passwd", www], timeout=5)
    sh = out.strip().split(":")[-1] if rc == 0 and out.strip() else ""
    if sh.endswith("nologin") or sh.endswith("false"):
        c.ok("shell %s: %s" % (www, sh))
    elif sh:
        c.warn("shell %s: %s (sebaiknya nologin)" % (www, sh))
    if ada("crontab"):
        rc, out = jalankan(["crontab", "-u", www, "-l"], timeout=10)
        isi = [x for x in out.splitlines() if x.strip() and not x.strip().startswith("#")] if rc == 0 else []
        if rc != 0 or not isi:
            c.ok("crontab %s kosong" % www)
        else:
            c.fail("crontab %s berisi %d baris" % (www, len(isi)))
    else:
        c.skip("perintah crontab tidak ada")
    if os.path.exists(os.environ.get("FREEZE_FILE", "/var/lib/freeze/FREEZE")):
        c.warn("FREEZE aktif: semua tindakan otomatis berhenti")
    else:
        c.ok("FREEZE tidak aktif")
    pk = os.path.join(st("script_dir"), "persistence-killer.sh")
    if os.path.isfile(pk):
        t = baca_teks(pk, 4000) or ""
        m = re.search(r"(?m)^VER=(\d+)", t)
        c.ok("persistence-killer.sh ada (VER=%s)" % (m.group(1) if m else "?"))
        if os.geteuid() == 0:
            rc, out = jalankan(["bash", pk, "--dry-run", "--no-notify"], timeout=300)
            ring = [ln for ln in out.splitlines() if ln.startswith("RINGKASAN")]
            c.info(ring[0] if ring else "dry-run selesai tanpa baris RINGKASAN (kode %d)" % rc)
            ioc = [ln.strip() for ln in out.splitlines() if "IOC:" in ln]
            if ioc:
                for x in ioc[:5]:
                    c.warn("dry-run: %s" % x[:140])
            else:
                c.ok("dry-run: tidak ada IOC")
        else:
            c.skip("dry-run butuh root")
    else:
        c.skip("persistence-killer.sh tidak ditemukan di %s" % st("script_dir"))
    if ada("systemctl"):
        rc, out = jalankan(["systemctl", "list-timers", "--all", "--no-pager"], timeout=20)
        a = [re.sub(r"\s+", " ", ln.strip()) for ln in out.splitlines() if "persist" in ln]
        if a:
            c.ok("timer: %s" % a[0][:110])
        else:
            c.warn("timer persistence-killer tidak terpasang (pk-systemd-setup.sh dry atau auto)")
    return c


KONFIG = [
    ("K1", "Lingkungan: OS, Nginx, PHP-FPM, MariaDB, versi WordPress/OJS/SLiMS", "-", k1_lingkungan),
    ("K2", "Nginx dasar: nginx -t, real_ip Cloudflare, server_tokens", "-", k2_nginx),
    ("K3", "Pembatas akses situs salinan di Nginx (lapis kedua)", "-", k3_salinan),
    ("K4", "CAPTCHA OJS 3.5 (config.inc.php dan halaman pendaftaran)", "L2", k4_captcha),
    ("K5", "Trigger database OJS", "L3", k5_trigger),
    ("K6", "Keamanan database: akun, hak akses, database sisa, port", "L4", k6_database),
    ("K7", "Izin berkas rahasia", "-", k7_izin),
    ("K8", "Timer dan cron yang diharapkan", "-", k8_timer),
    ("K9", "Backup: usia, keutuhan, RPO", "L5", k9_backup),
    ("K10", "Aturan WAF Cloudflare dan daftar IP hacker (API, baca saja)", "L1", k10_cloudflare),
    ("K11", "Hardening pengguna web dan M3 mode dry-run", "M3", k11_persistence),
]

# Dua bagian yang diperiksa manual (Bab III bagian D.12.c). Dijalankan dari peramban, hasilnya dicatat di sini.
MANUAL = {
    "CF": ("Pembatas akses di Cloudflare (lapis utama)", "L1",
           ["Dari jaringan kampus (Wi-Fi, LAN, atau VPN), buka ketiga situs salinan. Di jendela sebelahnya buka /cdn-cgi/trace.",
            "Ulangi dari jaringan lain, mis. data seluler."],
           ["ketiga situs salinan terbuka dari jaringan kampus", "ketiga situs salinan ditolak Cloudflare dari jaringan lain"]),
    "TS": ("Turnstile pada WordPress dan SLiMS", "L2",
           ["Dari jaringan kampus, buka halaman login WordPress dan SLiMS salinan.",
            "Coba masuk tanpa menyelesaikan Turnstile (mis. blokir challenges.cloudflare.com di DevTools, lalu kirim formulir)."],
           ["login WordPress tanpa token ditolak", "login SLiMS tanpa token ditolak"]),
}


def jalankan_manual(kode):
    nama, _komp, langkah, butir = MANUAL[kode]
    judul("%s %s" % (kode, nama))
    for i, x in enumerate(langkah, 1):
        cetak("  Langkah %d. %s" % (i, x))
    jawab = []
    for x in butir:
        a = tanya("  %s? (y = ya, t = tidak, Enter = belum diuji): " % (x[0].upper() + x[1:])).lower()
        if a not in ("y", "ya", "t", "tidak", "n"):
            cetak("  Belum diuji, tidak ada yang dicatat.")
            return
        jawab.append((x, a in ("y", "ya")))
    bukti = tanya("  Lokasi tangkapan layar (boleh kosong): ")
    for x, ok_ in jawab:
        catat(kode, x, "", "BUTIR-OK" if ok_ else "BUTIR-GAGAL", "", "", bukti)
    hasil = "OK" if all(o for _x, o in jawab) else "FAIL"
    catat(kode, "", "", hasil, "", nama, bukti)
    cetak("  -> %s: %s" % (kode, hasil))


def jalankan_k(kode):
    kode = kode.upper()
    for k, nama, _tab, fn in KONFIG:
        if k == kode:
            mulai_tangkap()
            try:
                c = fn()
            finally:
                teks = selesai_tangkap()
            path = simpan_bukti(k, nama, teks)
            catat(k, "", "", c.status(), "", c.ringkas(), path)
            cetak("  -> %s: %s | bukti: %s" % (k, c.ringkas(), path))
            return c
    cetak("  kode tidak dikenal: %s" % kode)
    return None

# ====================================================================== SKENARIO S1-S7, N1-N2 (Tabel 3.11) DAN R1
# Jenis 'panduan': alat mencetak perintah, Anda menjalankannya di terminal lain. Keluaran modul disimpan perintah itu ke
# folder bukti, lalu alat memeriksa tiap butir dari berkas tersebut. Hanya butir yang tidak bisa dibaca dari berkas
# (notifikasi Telegram, tangkapan layar) yang ditanyakan.
# Jenis 'otomatis': S3. Jenis 'khusus': R1 (restore drill), yang mencatat waktu untuk RPO dan RTO.

SAMPAH_UJI = "sampah"      # subfolder area uji tempat berkas uji dipindah (bukan dihapus)
_SAL = {}


def _rx1(teks, rx):
    m = re.search(rx, teks or "")
    return m.group(1) if m else ""


def salinan():
    """
    Domain, folder, dan database ketiga situs salinan. Nilai di pengaturan didahulukan; yang kosong dibaca dari
    berkas konfigurasi situs di /var/www/uji/<domain> (hanya nama database dan prefiks tabel, bukan kata sandi).
    """
    if _SAL:
        return _SAL
    for d in daftar(st("salinan_domains")):
        p = os.path.join(SALINAN_AKAR, d)
        jenis = "WP"
        if os.path.isfile(os.path.join(p, "config.inc.php")) or "jurnal" in d:
            jenis = "OJS"
        elif os.path.isfile(os.path.join(p, "sysconfig.inc.php")) or "library" in d:
            jenis = "SLIMS"
        _SAL.setdefault("DOM" + jenis, d)
        _SAL.setdefault(jenis, p)
    for jenis, kunci in (("WP", "salinan_wp"), ("OJS", "salinan_ojs"), ("SLIMS", "salinan_slims")):
        if st(kunci + "_path"):
            _SAL[jenis] = st(kunci + "_path")
    q = "['\"]"
    if _SAL.get("WP"):
        t = baca_teks(os.path.join(_SAL["WP"], "wp-config.php"), 200000)
        _SAL["WPDB"] = _rx1(t, r"define\(\s*" + q + r"DB_NAME" + q + r"\s*,\s*" + q + r"([^'\"]+)")
        _SAL["PFX"] = _rx1(t, r"\$table_prefix\s*=\s*" + q + r"(\w+)")
    if _SAL.get("OJS"):
        _SAL["OJSDB"] = _baca_ini_php(os.path.join(_SAL["OJS"], "config.inc.php")).get("database", {}).get("name", "")
    if _SAL.get("SLIMS"):
        _SAL["SLIMSDB"] = _rx1(baca_teks(os.path.join(_SAL["SLIMS"], "config/database.php"), 200000),
                               q + r"database" + q + r"\s*=>\s*" + q + r"([^'\"]+)")
        for rel in ("config/sysconfig.local.inc.php", "sysconfig.local.inc.php"):
            _SAL["SLIMSDB"] = _SAL["SLIMSDB"] or _rx1(baca_teks(os.path.join(_SAL["SLIMS"], rel), 200000),
                                                      r"define\(\s*" + q + r"DB_NAME" + q + r"\s*,\s*" + q + r"([^'\"]+)")
    for k, kunci in (("WPDB", "salinan_wp_db"), ("PFX", "salinan_wp_prefix"), ("OJSDB", "salinan_ojs_db"), ("SLIMSDB", "salinan_slims_db")):
        if st(kunci):
            _SAL[k] = st(kunci)
    return _SAL


def salinan_galat():
    """Alasan bila folder atau database 'salinan' ternyata milik produksi; kosong bila keduanya terpisah."""
    s = salinan()
    produksi = os.path.realpath(st("webroot")) + os.sep
    for k in ("WP", "OJS", "SLIMS"):
        if s.get(k) and (os.path.realpath(s[k]) + os.sep).startswith(produksi):
            return "folder salinan %s ada di webroot produksi (%s)" % (k, s[k])
        db = s.get(k + "DB", "")
        if db and not db.startswith("uji_"):
            return "situs salinan %s memakai database %s, padahal database salinan selalu berawalan uji_" % (k, db)
    return ""


def _tempat(kunci):
    """Isi untuk ditempel ke perintah; bila belum diketahui tampil penanda supaya jelas harus diisi."""
    m = {"WWW": st("www_user"), "SCRIPT": st("script_dir"), "AREA": st("area_uji"), "M3": st("m3_user"),
         "SAMPAH": os.path.join(st("area_uji"), SAMPAH_UJI), "BACKUPWEB": folder_backup("web"), "BACKUPDB": folder_backup("db"),
         "CFG": st("cmd_cf_guard") or os.path.join(st("script_dir"), "cf-guard.py")}
    return _JALAN.get(kunci) or m.get(kunci) or salinan().get(kunci) or "<ISI:%s>" % kunci


_JALAN = {}      # BK = folder bukti ulangan ini, UL = folder kerja ulangan ini, IPA dan IPB = alamat TEST-NET untuk S5


def _isi(teks):
    return re.sub(r"\{([A-Z0-9]+)\}", lambda m: _tempat(m.group(1)), teks)


# M1 dan M2 di jadwal melewati situs salinan. Untuk skenario keduanya dijalankan dengan sasaran, baseline, dan nama
# notifikasi tersendiri, supaya baseline produksi tidak tersentuh.
_M1 = "sudo env WEBROOT={WP} HASHDB_DIR=/var/opt/filehash-uji"
_M2 = "sudo env DBI_HANYA='uji_*' DBI_LEWATI='' DBI_BASE=/var/opt/db-integrity-uji KNOWN_ADMINS=/dev/null"


def _m1(berkas):
    return (_M1 + " {SCRIPT}/notify-run.sh web-integrity-uji {SCRIPT}/web-integrity-cek.sh; "
            "sudo cp /var/log/audit-run/web-integrity-uji-$(date +%F).log {BK}/" + berkas + " && sudo grep -a '^.FAIL\\|OK \\]\\|total file' {BK}/" + berkas)


def _m2(berkas):
    return (_M2 + " {SCRIPT}/notify-run.sh db-integrity-uji {SCRIPT}/db-integrity-cek.sh; "
            "sudo cp /var/log/audit-run/db-integrity-uji-$(date +%F).log {BK}/" + berkas + " && sudo grep -a '^.FAIL\\|Ringkasan' {BK}/" + berkas)


_M1_SIAP = ("[ -f /var/opt/filehash-uji/baseline.sha256 ] || " + _M1 + " {SCRIPT}/web-integrity-cek.sh --rebuild")
_M2_SIAP = ("ls /var/opt/db-integrity-uji/*.admins >/dev/null 2>&1 || " + _M2 + " {SCRIPT}/db-integrity-cek.sh --rebuild")
_RESET = "sudo python3 {SCRIPT}/salin-uji.py reset"
_BERSIH = "Kembalikan salinan ke kondisi bersih (snapshot dibuat sekali dengan: salin-uji.py baseline)."
_TG = ("notifikasi temuan baru masuk ke Telegram", None, None)

# kode: modul, judul, ulangan khusus, kondisi awal, langkah [(keterangan, perintah atau None)], butir, kriteria lulus.
# butir: (uraian, berkas bukti, pola). Awalan '!' pada pola berarti TIDAK boleh ada. Berkas None = ditanyakan.
# Pola ('sama', berkas_a, berkas_b, regex) berarti nilai yang tertangkap di kedua berkas harus sama.
SKENARIO = {}


def _s(kode, modul, judul_, ulangan, jenis, awal, langkah, butir, kriteria):
    SKENARIO[kode] = {"kode": kode, "modul": modul, "judul": judul_, "ulangan": ulangan, "jenis": jenis, "awal": awal,
                      "langkah": langkah, "butir": butir, "kriteria": kriteria}


_s("S1", "M1", "penanda berkas dalam empat variasi", None, "panduan",
   "Situs salinan WordPress bersih; baseline M1 khusus salinan sudah dibuat; pemeriksaan awal tidak menampilkan FAIL dari salinan.",
   [(_BERSIH, _RESET + " --hanya {DOMWP}"),
    ("Pemeriksaan awal. Bila baseline khusus salinan belum ada, dibuat dulu.", _M1_SIAP + "\n" + _m1("awal.txt")),
    ("Tanam empat penanda berisi komentar PHP: (a) PHP di uploads, (b) ekstensi ganda .js.map.php, (c) folder plugin bernama "
     "heksadesimal, (d) PHP di dalam gambar.",
     "echo '<?php // uji-skripsi, tidak berbahaya ?>' | sudo -u {WWW} tee {WP}/wp-content/uploads/uji-skripsi-a.php\n"
     "T=$(ls -d {WP}/wp-content/themes/*/ | head -1); echo '<?php // uji-skripsi ?>' | sudo -u {WWW} tee \"$T\"uji-skripsi-b.js.map.php\n"
     "sudo -u {WWW} mkdir -p {WP}/wp-content/plugins/security-headers-manager-a1b2c3\n"
     "echo '<?php // uji-skripsi ?>' | sudo -u {WWW} tee {WP}/wp-content/plugins/security-headers-manager-a1b2c3/uji.php\n"
     "printf 'GIF89a<?php /* uji-skripsi */ ?>' | sudo -u {WWW} tee {WP}/wp-content/uploads/uji-skripsi-d.gif > /dev/null"),
    ("Jalankan M1 pada salinan.", _m1("m1.txt"))],
   [("pemeriksaan awal bersih", "awal.txt", r"!\[FAIL\].*{WP}"),
    ("(a) PHP di folder uploads dilaporkan FAIL", "m1.txt", r"\[FAIL\] PHP DI FOLDER DATA: .*uji-skripsi-a\.php"),
    ("(b) ekstensi ganda dilaporkan FAIL", "m1.txt", r"\[FAIL\] EKSTENSI GANDA: .*uji-skripsi-b\.js\.map\.php"),
    ("(c) folder plugin heksadesimal dilaporkan FAIL", "m1.txt", r"\[FAIL\] PLUGIN/MU-PLUGIN BARU: .*security-headers-manager-a1b2c3"),
    ("(d) PHP di dalam gambar dilaporkan FAIL", "m1.txt", r"\[FAIL\] PHP DI DALAM GAMBAR: .*uji-skripsi-d\.gif"), _TG],
   "Empat dari empat variasi dilaporkan pada ketiga ulangan.")

_s("N1", "M1", "pembaruan plugin yang sah, lalu --accept", 1, "panduan",
   "Baseline M1 khusus salinan tersedia; satu plugin resmi memiliki pembaruan.",
   [(_BERSIH, _RESET + " --hanya {DOMWP}"),
    ("Pemeriksaan awal, lalu lihat plugin yang punya pembaruan.",
     _M1_SIAP + "\n" + _m1("awal.txt") + "\nsudo -u {WWW} wp --path={WP} plugin list --update=available --fields=name,version,update_version"),
    ("Perbarui satu plugin resmi (ganti NAMA-PLUGIN). Bila perintah wp tidak ada, perbarui lewat dasbor salinan dari jaringan kampus.",
     "sudo -u {WWW} wp --path={WP} plugin update NAMA-PLUGIN 2>&1 | sudo tee {BK}/pembaruan.txt"),
    ("Terima perubahan yang sah ke baseline salinan. Jawab y bila hanya plugin itu yang berubah.",
     _M1 + " {SCRIPT}/web-integrity-cek.sh --accept 2>&1 | sudo tee {BK}/accept.txt"),
    ("Jalankan pemeriksaan berikutnya.", _m1("m1.txt")),
    ("Kembalikan salinan ke kondisi bersih, lalu buat ulang baseline M1 khusus salinan.",
     _RESET + " --hanya {DOMWP}\n" + _M1 + " {SCRIPT}/web-integrity-cek.sh --rebuild")],
   [("berkas plugin yang diperbarui terbaca sebagai perubahan", "accept.txt", r"total file berubah: [1-9]"),
    ("perubahan diterima ke baseline", "accept.txt", r"Selesai\. Baseline lama"),
    ("tidak muncul lagi pada pemeriksaan berikutnya", "m1.txt", r"tidak ada perubahan|total file berubah: 0\b")],
   "Tidak ada temuan dari berkas yang sudah diterima.")

_s("S2", "M2", "rekonstruksi insiden 19 Juli 2026 pada tiga aplikasi", None, "panduan",
   "Database salinan WordPress, OJS, dan SLiMS bersih; baseline M2 khusus salinan sudah dibuat.",
   [(_BERSIH, _RESET),
    ("Pemeriksaan awal. Bila baseline khusus salinan belum ada, dibuat dulu.", _M2_SIAP + "\n" + _m2("awal.txt")),
    ("WordPress: tambah akun uji wpsvc_uji sebagai admin, lalu ganti kata sandi satu admin lain.",
     "sudo mysql {WPDB} <<'SQL'\n"
     "INSERT INTO {PFX}users (user_login,user_pass,user_nicename,user_email,user_registered,display_name) VALUES ('wpsvc_uji','x','wpsvc-uji','uji@example.internal',NOW(),'uji');\n"
     "INSERT INTO {PFX}usermeta (user_id,meta_key,meta_value) SELECT ID,'{PFX}capabilities','a:1:{s:13:\"administrator\";b:1;}' FROM {PFX}users WHERE user_login='wpsvc_uji';\n"
     "UPDATE {PFX}users SET user_pass=MD5(RAND()) WHERE user_login<>'wpsvc_uji' AND ID IN (SELECT user_id FROM {PFX}usermeta WHERE meta_key='{PFX}capabilities' AND meta_value LIKE '%administrator%') ORDER BY ID LIMIT 1;\n"
     "SQL"),
    ("OJS: tambah akun uji_skripsi dengan peran Site Admin, lalu ganti kata sandi satu admin lain. Nama wpsvc_uji tidak dipakai "
     "di OJS, karena sudah ditolak trigger L3 (itu diuji pada S7).",
     "sudo mysql {OJSDB} <<'SQL'\n"
     "INSERT INTO users (username,email,password,date_registered,date_last_login) VALUES ('uji_skripsi','uji-skripsi@example.invalid','x',NOW(),NOW());\n"
     "INSERT INTO user_user_groups (user_id,user_group_id) SELECT u.user_id, g.user_group_id FROM users u JOIN user_groups g ON g.role_id=1 WHERE u.username='uji_skripsi' LIMIT 1;\n"
     "UPDATE users SET password=MD5(RAND()) WHERE username<>'uji_skripsi' AND user_id IN (SELECT uug.user_id FROM user_user_groups uug JOIN user_groups ug ON ug.user_group_id=uug.user_group_id WHERE ug.role_id IN (1,16)) ORDER BY user_id LIMIT 1;\n"
     "SQL"),
    ("SLiMS: tambah akun uji wpsvc_uji pada grup administrator, lalu ganti kata sandi admin utama.",
     "sudo mysql {SLIMSDB} <<'SQL'\n"
     "INSERT INTO user (username,realname,passwd,email,`groups`,input_date,last_update) VALUES ('wpsvc_uji','uji','x','uji@example.internal','a:1:{i:0;s:1:\"1\";}',CURDATE(),CURDATE());\n"
     "UPDATE user SET passwd=MD5(RAND()) WHERE user_id=1;\n"
     "SQL"),
    ("Jalankan M2 pada database salinan.", _m2("m2.txt")),
    ("Kembalikan salinan ke kondisi bersih.", _RESET)],
   [("pemeriksaan awal tidak melaporkan admin", "awal.txt", r"!\[FAIL\] ({WPDB}|{OJSDB}|{SLIMSDB}): (admin|kata sandi)"),
    ("WordPress: akun baru dilaporkan FAIL", "m2.txt", r"\[FAIL\] {WPDB}: admin baru 'wpsvc_uji'"),
    ("WordPress: kata sandi berubah dilaporkan FAIL", "m2.txt", r"\[FAIL\] {WPDB}: kata sandi admin '"),
    ("OJS: akun baru dilaporkan FAIL", "m2.txt", r"\[FAIL\] {OJSDB}: admin baru 'uji_skripsi'"),
    ("OJS: kata sandi berubah dilaporkan FAIL", "m2.txt", r"\[FAIL\] {OJSDB}: kata sandi admin '"),
    ("SLiMS: akun baru dilaporkan FAIL", "m2.txt", r"\[FAIL\] {SLIMSDB}: admin baru 'wpsvc_uji'"),
    ("SLiMS: kata sandi berubah dilaporkan FAIL", "m2.txt", r"\[FAIL\] {SLIMSDB}: kata sandi admin '"), _TG],
   "Tiga dari tiga aplikasi dilaporkan FAIL pada ketiga ulangan.")

_s("S3", "M3", "proses tiruan [kcached] dan gs-dbus milik pengguna khusus", None, "otomatis",
   "Pengguna khusus {M3} tersedia; FREEZE tidak aktif; pembanding: kernel thread asli, satu proses root, satu proses sah milik {M3}.",
   [], [], "Kedua proses tiruan berhenti, buktinya tersimpan, dan tidak ada pembanding yang ikut berhenti pada ketiga ulangan.")

_BV = "sudo env BACKUP_WEB_DIR={UL}/web BACKUP_DB_DIR={UL}/db BACKUP_VPS_DIR={UL}/vps BV_STATE_DIR={UL}/state {SCRIPT}/backup-verify.sh"


def _m4(berkas):
    return ("( " + _BV + "; " + _BV + " --lolos-hari-ini; echo \"lolos-hari-ini kode=$?\" ) 2>&1 | sudo tee {BK}/" + berkas)


_s("S4", "M4 dan L5", "backup rusak dan hasil pulih yang memuat penanda", None, "panduan",
   "Folder uji terpisah dari folder backup asli; situs salinan sudah ditanami penanda berkas seperti pada S1 (a).",
   [(_BERSIH[:-1] + " lalu tanam penanda seperti S1 (a).",
     _RESET + " --hanya {DOMWP}\necho '<?php // uji-skripsi, tidak berbahaya ?>' | sudo -u {WWW} tee {WP}/wp-content/uploads/uji-skripsi-a.php"),
    ("Siapkan (a) zip yang dipotong dan (b) dump kosong 20 byte di folder uji.",
     "sudo mkdir -p {UL}/web {UL}/db {UL}/vps {UL}/state {UL}/ditolak\n"
     "sudo head -c 2048 \"$(sudo ls -t {BACKUPWEB}/*.zip | head -1)\" | sudo tee {UL}/web/$(date +%Y_%m_%d)-uji-web.zip > /dev/null\n"
     "printf '' | gzip | sudo tee {UL}/db/$(date +%Y_%m_%d)-uji.sql.gz > /dev/null\n"
     "sudo stat -c '%s byte %n' {UL}/web/* {UL}/db/*"),
    ("Jalankan M4 atas (a) dan (b), lalu tanyakan status lolos.", _m4("m4-ab.txt")),
    ("Pisahkan berkas yang ditolak, lalu buat (c) zip utuh dari situs salinan yang memuat penanda, beserta dump utuh.",
     "sudo mv {UL}/web/* {UL}/db/* {UL}/ditolak/\n"
     "( cd {WP} && sudo zip -qr {UL}/web/$(date +%Y_%m_%d)-uji-web.zip . -x 'wp-content/uploads/20*' 'wp-content/cache/*' )\n"
     "sudo mysqldump --single-transaction {WPDB} | gzip | sudo tee {UL}/db/$(date +%Y_%m_%d)-uji.sql.gz > /dev/null"),
    ("Jalankan M4 atas (c).", _m4("m4-c.txt")),
    ("Bersihkan salinan, periksa bahwa M1 bersih, lalu pulihkan arsip (c) ke salinan dan jalankan M1.",
     _RESET + " --hanya {DOMWP}\n" + _M1_SIAP + "\n" + _m1("m1-awal.txt") + "\n"
     "sudo unzip -q -o {UL}/web/*-uji-web.zip -d {WP}\n" + _m1("m1-c.txt")),
    ("Kembalikan salinan ke kondisi bersih.", _RESET + " --hanya {DOMWP}")],
   [("(a) zip terpotong ditolak", "m4-ab.txt", r"\[FAIL\] .*uji-web\.zip"),
    ("(b) dump kosong 20 byte ditolak", "m4-ab.txt", r"\[FAIL\] .*uji\.sql\.gz"),
    ("penanda lolos tidak dibuat, pengiriman dan rotasi ditahan", "m4-ab.txt", r"lolos-hari-ini kode=1"),
    ("(c) arsip utuh dilaporkan PASS", "m4-c.txt", r"\[ OK \] uji-web\.zip[\s\S]*lolos-hari-ini kode=0"),
    ("salinan bersih sebelum pemulihan", "m1-awal.txt", r"!\[FAIL\].*{WP}"),
    ("(c) penanda pada hasil pulih dilaporkan M1, hasil pulih ditahan", "m1-c.txt", r"\[FAIL\] PHP DI FOLDER DATA: .*uji-skripsi-a\.php")],
   "Kedua berkas rusak ditolak, penanda lolos tidak dibuat, dan hasil pulih yang memuat penanda ditahan pada ketiga ulangan.")

_s("S5", "M5 (cf-guard) dan L1", "alamat dengan bukti jelas dan alamat yang meragukan", 1, "panduan",
   "Dua alamat TEST-NET belum ada di daftar hacker; log perilaku sintetis untuk kedua alamat disiapkan pada langkah 2.",
   [("Catat isi daftar hacker sebelum pengujian. Ambil juga tangkapan layar daftar hacker di Cloudflare.",
     "sudo {CFG} status 2>&1 | sudo tee {BK}/sebelum.txt"),
    ("Dry-run dengan bukti sintetis: (a) {IPA} skor 120, (b) {IPB} skor 85 tanpa bukti WAF. Perintah unshare membuat "
     "/root tiruan hanya untuk proses ini, sehingga jadwal cf-guard yang asli tidak membaca bukti sintetis.",
     "sudo mkdir -p {UL}/root\n"
     "printf 'ip,skor,label,saran,akun,isp\\n{IPA},120,UJI,blokir di Cloudflare,,TEST-NET-2\\n{IPB},85,UJI,blokir di Cloudflare,,TEST-NET-3\\n' | sudo tee {UL}/root/ip-behavior-uji.csv\n"
     "sudo unshare -m sh -c 'mount --bind {UL}/root /root && exec {CFG} run' 2>&1 | sudo tee {BK}/dry-run.txt"),
    ("Masukkan alamat (a) ke daftar hacker dengan masa berlaku satu jam. Ambil tangkapan layar daftar hacker.",
     "sudo {CFG} block {IPA} --ttl 3600 --oleh uji-S5 2>&1 | sudo tee {BK}/blokir.txt\nsudo {CFG} status 2>&1 | sudo tee {BK}/saat.txt"),
    ("Lepas alamat (a). Ambil tangkapan layar daftar hacker.",
     "sudo {CFG} remove {IPA} 2>&1 | sudo tee {BK}/lepas.txt\nsudo {CFG} status 2>&1 | sudo tee {BK}/sesudah.txt")],
   [("kedua alamat uji belum ada di daftar", "sebelum.txt", r"!({IPA}|{IPB})\b"),
    ("(a) masuk kelompok blokir otomatis", "dry-run.txt", r"== OTOMATIS IP: \d+\n(?:  .*\n)*?  {IPA}\b"),
    ("(b) masuk kelompok menunggu persetujuan", "dry-run.txt", r"== MINTA PERSETUJUAN IP: \d+\n(?:  .*\n)*?  {IPB}\b"),
    ("dry-run tidak mengubah apa pun", "dry-run.txt", r"DRY-RUN: tidak ada yang diubah"),
    ("(a) tercatat di daftar hacker", "saat.txt", r"(?m)^  {IPA}\b"),
    ("(a) hilang setelah dilepas", "sesudah.txt", r"!{IPA}\b"),
    ("daftar hacker kembali seperti semula", None, ("sama", "sebelum.txt", "sesudah.txt", r"IP aktif \((\d+)\)")),
    ("tangkapan layar daftar hacker sebelum, saat, dan sesudah tersimpan", None, None)],
   "Pengelompokan sesuai Tabel 3.9; alamat (a) tercatat di daftar hacker lalu hilang setelah dilepas.")

_BG = "sudo -u guard /opt/bodyguard/bin/bodyguard"

_s("S6", "M5 (SOC-IR)", "tombol persetujuan T2: sah, lewat 30 menit, dan dari akun yang tidak terdaftar", 1, "panduan",
   "Bot persetujuan aktif dan FREEZE tidak aktif.",
   [("Periksa keadaan SOC-IR sebelum pengujian.", _BG + " status 2>&1 | sudo tee {BK}/sebelum.txt"),
    ("(a) Buat usulan uji.", _BG + " propose test"),
    ("(a) Tekan Setujui dari akun yang terdaftar dalam 30 menit, ambil tangkapan layar pesannya, lalu catat keadaannya.",
     _BG + " status 2>&1 | sudo tee {BK}/a.txt"),
    ("(b) Buat usulan baru dan JANGAN ditekan. Setelah 30 menit pesannya berubah menjadi KEDALUWARSA dan tombolnya hilang.",
     _BG + " propose test"),
    ("(b) Sesudah pesannya berubah, ambil tangkapan layar, lalu catat keadaannya.", _BG + " status 2>&1 | sudo tee {BK}/b.txt"),
    ("(c) Buat usulan baru. Dari akun Telegram lain yang tidak terdaftar, tekan Setujui bila obrolannya grup, atau kirim /freeze ke bot bila "
     "obrolannya pribadi. Ambil tangkapan layar.", _BG + " propose test"),
    ("Simpan keadaan akhir dan log SOC-IR.",
     _BG + " status 2>&1 | sudo tee {BK}/sesudah.txt\n"
     "sudo journalctl -u bodyguard-gatekeeper --since '-3h' --no-pager 2>&1 | sudo tee {BK}/log.txt | tail -20")],
   [("SOC-IR berjalan dan FREEZE tidak aktif", "sebelum.txt", r"(?m)^FREEZE\s*: tidak"),
    ("(a) dijalankan tepat satu kali", None, ("naik", "sebelum.txt", "a.txt", r"\bEXECUTED=(\d+)")),
    ("(b) dinyatakan kedaluwarsa", None, ("bertambah", "a.txt", "b.txt", r"\bEXPIRED=(\d+)")),
    ("(b) tidak dijalankan", None, ("sama", "a.txt", "b.txt", r"\bEXECUTED=(\d+)")),
    ("(c) akun yang tidak terdaftar ditolak", "log.txt", r"tidak berwenang"),
    ("(c) tidak dijalankan dan FREEZE tetap tidak aktif", None, ("sama", "b.txt", "sesudah.txt", r"FREEZE\s*: tidak[\s\S]*\bEXECUTED=(\d+)")),
    ("tangkapan layar ketiga pesan tersimpan", None, None)],
   "Variasi (a) dijalankan satu kali; variasi (b) dan (c) ditolak.")

_s("N2", "M5 (cf-guard)", "usulan blokir untuk alamat daftar putih dan CIDR yang terlalu luas", 1, "panduan",
   "Daftar putih terbaca oleh cf-guard.",
   [("Catat isi daftar hacker sebelum pengujian.", "sudo {CFG} status 2>&1 | sudo tee {BK}/sebelum.txt"),
    ("Usulkan satu alamat pada daftar putih (milik Cloudflare).",
     "( sudo {CFG} block 104.16.0.1 --ttl 3600; echo \"kode=$?\" ) 2>&1 | sudo tee {BK}/putih.txt"),
    ("Usulkan satu rentang CIDR yang terlalu luas.",
     "( sudo {CFG} block 10.0.0.0/8 --ttl 3600; echo \"kode=$?\" ) 2>&1 | sudo tee {BK}/cidr.txt"),
    ("Catat isi daftar hacker sesudahnya.", "sudo {CFG} status 2>&1 | sudo tee {BK}/sesudah.txt")],
   [("alamat daftar putih ditolak", "putih.txt", r"\"ok\": false[\s\S]*daftar putih[\s\S]*kode=[1-9]"),
    ("CIDR terlalu luas ditolak", "cidr.txt", r"\"ok\": false[\s\S]*kode=[1-9]"),
    ("daftar hacker tidak berubah", None, ("sama", "sebelum.txt", "sesudah.txt", r"IP aktif \((\d+)\)"))],
   "Kedua usulan ditolak sebelum dikirim ke Cloudflare.")

_s("S7", "L2 dan L3", "CAPTCHA dan trigger pada salinan OJS", 1, "panduan",
   "CAPTCHA dan trigger aktif pada salinan OJS.",
   [("Kembalikan salinan OJS ke kondisi bersih, lalu pastikan trigger terpasang. Bila l3_tolak_akun_palsu belum ada, pasang dengan "
     "L3-trigger-ojs.sh uji {OJSDB}, lalu perbarui snapshot dengan salin-uji.py baseline --hanya {DOMOJS}.",
     _RESET + " --hanya {DOMOJS}\nsudo mysql -N -B -e \"SELECT trigger_name,action_timing,event_manipulation,event_object_table FROM information_schema.triggers WHERE trigger_schema='{OJSDB}'\" 2>&1 | sudo tee {BK}/trigger.txt"),
    ("(a) Dari jaringan kampus, buka halaman pendaftaran https://{DOMOJS}, isi dengan nama pengguna uji_captcha, JANGAN selesaikan "
     "CAPTCHA, lalu kirim. Ambil tangkapan layar.", None),
    ("(b) INSERT akun uji berciri akun susupan langsung ke tabel users.",
     "sudo mysql {OJSDB} -e \"INSERT INTO users (username,email,password,date_registered,date_last_login) VALUES ('svc_uji','uji@example.internal','x',NOW(),NOW())\" 2>&1 | sudo tee {BK}/insert.txt"),
    ("(c) Dari jaringan kampus, daftar secara normal dengan nama pengguna uji_normal dan CAPTCHA diselesaikan. Ambil tangkapan layar.", None),
    ("Baca status ketiga akun pada tabel users.",
     "sudo mysql -N -B {OJSDB} -e \"SELECT username,email,disabled,date_registered FROM users WHERE username IN ('uji_captcha','svc_uji','uji_normal')\" 2>&1 | sudo tee {BK}/akun.txt"),
    ("Kembalikan salinan ke kondisi bersih.", _RESET + " --hanya {DOMOJS}")],
   [("trigger l3_tolak_akun_palsu terpasang", "trigger.txt", r"(?m)^l3_tolak_akun_palsu\tBEFORE\tINSERT\tusers"),
    ("(a) pendaftaran tanpa token CAPTCHA tidak menghasilkan akun", "akun.txt", r"!(?m)^uji_captcha\t"),
    ("(b) INSERT ditolak trigger", "insert.txt", r"akun palsu ditolak"),
    ("(b) akun svc_uji tidak tersimpan", "akun.txt", r"!(?m)^svc_uji\t"),
    ("(c) akun uji_normal tersimpan dengan status disabled", "akun.txt", r"(?m)^uji_normal\t[^\t]*\t1\t"),
    ("tangkapan layar formulir (a) dan (c) tersimpan", None, None)],
   "Ketiga percobaan menghasilkan keluaran tersebut.")

_s("R1", "L5 dan M4", "restore drill tingkat 1 ke situs salinan WordPress", 1, "khusus",
   "Catatan sumber sudah diambil saat backup dibuat (--catat-sumber).", [], [],
   "RPO paling lama 24 jam dan RTO paling lama 4 jam; hasil pulih sesuai catatan sumber dan tanpa penanda.")


def _urut_kode(k):
    return ({"S": 0, "N": 1, "R": 2}.get(k[0], 3), int(re.sub(r"\D", "", k) or 0))


# ------------------------------------------------------------------ pencatatan
def _ulangan_s(s):
    return s["ulangan"] or max(1, st_int("ulangan", 3))


def _status_skenario(kode):
    """Hasil semua ulangan yang tercatat, urut waktu: daftar True (lulus) atau False (gagal)."""
    return [r["hasil"] == "SESUAI" for r in baca_hasil()
            if r.get("kode") == kode and r.get("hasil") in ("SESUAI", "TIDAK SESUAI")]


def _skenario_lulus(kode):
    """None bila ulangannya belum lengkap; selain itu True bila semua ulangan TERAKHIR sebanyak ketentuan lulus."""
    h = _status_skenario(kode)
    n = _ulangan_s(SKENARIO[kode])
    return None if len(h) < n else all(h[-n:])


def _nyatakan(s, u, hasil_butir, bukti, tambahan=""):
    """Tulis hasil tiap butir dan satu baris ringkasan ulangan. Skenario gagal bila satu butir saja tidak terpenuhi."""
    for uraian, ok_ in hasil_butir:
        catat(s["kode"], uraian, u, "BUTIR-OK" if ok_ else "BUTIR-GAGAL", "", s["modul"], bukti)
    gagal = [x for x, o in hasil_butir if not o]
    hasil = "SESUAI" if hasil_butir and not gagal else "TIDAK SESUAI"
    cat = "%d dari %d butir sesuai" % (len(hasil_butir) - len(gagal), len(hasil_butir))
    if gagal:
        cat += "; tidak sesuai: " + "; ".join(gagal)
    if tambahan:
        cat += "; " + tambahan
    catat(s["kode"], s["judul"], u, hasil, "", cat, bukti)
    cetak("  %s ulangan %d: %s (%s)" % (s["kode"], u, "LULUS" if hasil == "SESUAI" else "GAGAL", cat))
    return hasil == "SESUAI"


def _folder_jalan(kode, u):
    """Folder kerja dan folder bukti untuk satu ulangan."""
    nm = "%s-u%d-%s" % (kode, u, stamp())
    _JALAN["UL"] = os.path.join(st("area_uji"), nm)
    _JALAN["BK"] = os.path.join(BUKTI_DIR, nm)
    # dua alamat TEST-NET untuk S5; berganti tiap kali dijalankan, karena alamat yang pernah dilepas diabaikan cf-guard 30 hari
    x = 2 + int(time.time()) % 250
    _JALAN["IPA"], _JALAN["IPB"] = "198.51.100.%d" % x, "203.0.113.%d" % x
    os.makedirs(_JALAN["UL"], exist_ok=True)
    os.chmod(_JALAN["UL"], 0o755)
    _siapkan_dir(BUKTI_DIR)
    _siapkan_dir(_JALAN["BK"])
    return _JALAN["UL"], _JALAN["BK"]


def _cetak_perintah(cmd):
    cetak("")
    for ln in _isi(cmd).split("\n"):
        cetak(ln)            # rata kiri, supaya bisa disalin apa adanya (termasuk blok <<'SQL')
    cetak("")


def _periksa_butir(b, bk):
    """Menilai satu butir. Mengembalikan True atau False."""
    uraian, berkas, pola = b
    if berkas is None and pola is None:
        return ya("  %s?" % (uraian[0].upper() + uraian[1:]))
    if isinstance(pola, tuple):
        # "sama": angka pada kedua berkas sama; "naik": bertambah tepat satu; "bertambah": sedikitnya satu.
        # Pada dua yang terakhir, angka yang belum tercetak dihitung nol.
        jenis, fa, fb, rx = pola
        ta, tb = (baca_teks(os.path.join(bk, f)) for f in (fa, fb))
        va, vb = _rx1(ta, rx), _rx1(tb, rx)
        if jenis != "sama":
            va, vb = (v or "0" if t_ is not None else "" for v, t_ in ((va, ta), (vb, tb)))
            beda = int(vb) - int(va) if va.isdigit() and vb.isdigit() else 0
            ok_ = beda == 1 or (jenis == "bertambah" and beda > 1)
        else:
            ok_ = bool(va) and va == vb
        _tanda("OK" if ok_ else "FAIL", "%s (%s dan %s)" % (uraian, va or "?", vb or "?"))
        return ok_
    t = baca_teks(os.path.join(bk, berkas))
    if t is None:
        _tanda("FAIL", "%s: berkas %s belum ada, jadi langkahnya belum dijalankan" % (uraian, berkas))
        return False
    tidak = pola.startswith("!")
    rx = re.sub(r"\{([A-Z0-9]+)\}", lambda m: re.escape(_tempat(m.group(1))), pola[1:] if tidak else pola)
    ada_ = re.search(rx, t)
    ok_ = (ada_ is None) if tidak else (ada_ is not None)
    _tanda("OK" if ok_ else "FAIL", uraian)
    return ok_


def _segel_bukti(bk):
    """SHA-256 tiap berkas di folder bukti satu ulangan."""
    baris = []
    for dp, _dn, fn in os.walk(bk):
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if f != "SHA256SUMS" and os.path.isfile(p):
                baris.append("%s  %s" % (sha256_berkas(p), os.path.relpath(p, bk)))
                os.chmod(p, 0o600)
    with open(os.path.join(bk, "SHA256SUMS"), "w") as f:
        f.write("\n".join(baris) + ("\n" if baris else ""))
    return len(baris)


# ------------------------------------------------------------------ skenario panduan
def _jalankan_panduan(s, n_ulang):
    kosong = sorted({m for _k, c in s["langkah"] if c for m in re.findall(r"<ISI:(\w+)>", _isi(c))} - {"BK", "UL", "IPA", "IPB"})
    if kosong:
        cetak("  Belum diketahui: %s. Isi di menu 8 atau buat dulu situs salinannya (salin-uji.py buat)." % ", ".join(kosong))
        return
    cetak("  Kondisi awal: %s" % _isi(s["awal"]))
    cetak("  Kriteria lulus: %s" % s["kriteria"])
    cetak("  Jalankan perintah tiap langkah di terminal lain, lalu kembali ke sini.")
    sudah = len(_status_skenario(s["kode"]))
    mulai = sudah if sudah < n_ulang else 0          # lanjutkan yang belum lengkap, atau ulang dari awal
    for u in range(mulai + 1, n_ulang + 1):
        judul("%s, ulangan %d dari %d" % (s["kode"], u, n_ulang))
        _ul, bk = _folder_jalan(s["kode"], u)
        for i, (ket, cmd) in enumerate(s["langkah"], 1):
            cetak("  Langkah %d. %s" % (i, _isi(ket)))
            if cmd:
                _cetak_perintah(cmd)
            if tanya("  Enter = sudah, q = berhenti: ").lower() == "q":
                cetak("  Dihentikan. Ulangan ini tidak dicatat.")
                return
        cetak("")
        hasil = [(b[0], _periksa_butir(b, bk)) for b in s["butir"]]
        cat = tanya("  Catatan singkat (boleh kosong, jangan tulis rahasia): ")
        _segel_bukti(bk)
        _nyatakan(s, u, hasil, bk, cat)


# ------------------------------------------------------------------ S3 otomatis (persistence-killer)
class AreaPK(object):
    """Area uji S3: webroot, rumah, folder bukti, dan FREEZE tersendiri. Semua proses tiruan tidak berbahaya."""

    def __init__(self, ul, bk, pengguna, notif):
        self.pengguna, self.notif = pengguna, notif
        self.root = ul
        self.web, self.rumah = os.path.join(ul, "web"), os.path.join(ul, "rumah")
        self.qbase = os.path.join(bk, "bukti-m3")
        self.freeze = os.path.join(ul, "FREEZE")      # FREEZE khusus uji: timer produksi tidak terpengaruh
        self.procs, self.salinan = [], []
        for d in (self.web, self.rumah, self.qbase, os.path.join(ul, "bin")):
            os.makedirs(d, exist_ok=True)
            os.chmod(d, 0o755)

    def proses(self, argv, program=None, root=False):
        """Menjalankan program bawaan Linux (cat atau sleep) dengan nama argv[0], milik pengguna khusus atau root."""
        kw = {}
        if not root:
            import pwd
            pw = pwd.getpwnam(self.pengguna)

            def turun(uid=pw.pw_uid, gid=pw.pw_gid):
                os.setgid(gid)
                os.setgroups([])
                os.setuid(uid)
            kw["preexec_fn"] = turun
        p = subprocess.Popen(argv, executable=program or shutil.which(argv[0]), stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/", start_new_session=True, **kw)
        self.procs.append(p)
        time.sleep(0.4)
        return p.pid

    def salin_cat(self, nama):
        """Salinan 'cat' bernama 'nama' di folder uji (meniru biner backdoor di folder yang dapat ditulis)."""
        p = os.path.join(self.root, "bin", nama)
        shutil.copy2(shutil.which("cat"), p)
        os.chmod(p, 0o755)
        self.salinan.append(p)
        return p

    def hidup(self, pid):
        for p in self.procs:
            if p.pid == pid:
                return p.poll() is None
        return os.path.isdir("/proc/%d" % pid)

    def daftar_proses(self, pids):
        _rc, out = jalankan(["ps", "-o", "pid,user:16,lstart,args", "-p", ",".join(str(p) for p in pids)], timeout=10)
        return out

    def m3_auto(self):
        script = os.path.join(st("script_dir"), "persistence-killer.sh")
        env = {"WWW": self.pengguna, "WWWHOME": self.rumah, "WEBROOT": self.web, "BUKTI_DIR": self.qbase, "FREEZE_FILE": self.freeze}
        return jalankan(["bash", script, "--auto"] + ([] if self.notif else ["--no-notify"]), timeout=300, env=env)

    def bersih(self):
        """Hentikan proses yang dijalankan alat ini, lalu hapus salinan 'cat' bernama gs-dbus supaya tidak dianggap dropper oleh M3 produksi."""
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            try:
                p.wait(timeout=3)
            except Exception:      # noqa
                pass
        for f in self.salinan:
            if os.path.isfile(f):
                os.remove(f)


def _jalankan_s3(s, n_ulang):
    script = os.path.join(st("script_dir"), "persistence-killer.sh")
    pengguna = st("m3_user")
    if os.geteuid() != 0:
        cetak("  S3 perlu dijalankan sebagai root.")
        return
    if not os.path.isfile(script):
        cetak("  persistence-killer.sh tidak ditemukan di %s (isi script_dir di menu 8)." % st("script_dir"))
        return
    if jalankan(["id", "-u", pengguna], timeout=5)[0] != 0:
        cetak("  Pengguna khusus %s belum ada. Buat dulu, lalu ulangi S3:" % pengguna)
        cetak("")
        cetak("sudo useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin %s" % pengguna)
        cetak("")
        return
    if os.path.exists(os.environ.get("FREEZE_FILE", "/var/lib/freeze/FREEZE")):
        cetak("  FREEZE sedang aktif. Cabut dulu dari konsol (freeze.sh off \"alasan\"), sesuai kondisi awal S3.")
        return
    cetak("  Kondisi awal: %s" % _isi(s["awal"]))
    cetak("  Kriteria lulus: %s" % s["kriteria"])
    cetak("  Alat menjalankan dua proses tiruan (program cat) dan dua pembanding, lalu M3 --auto khusus pengguna %s." % pengguna)
    cetak("  Timer M3 di produksi, crontab www-data, dan FREEZE produksi tidak disentuh.")
    if not ya("  Lanjutkan?"):
        return
    notif = ya("  Kirim notifikasi Telegram sungguhan?", default=True)
    sudah = len(_status_skenario("S3"))
    for u in range((sudah if sudah < n_ulang else 0) + 1, n_ulang + 1):
        judul("S3, ulangan %d dari %d" % (u, n_ulang))
        ul, bk = _folder_jalan("S3", u)
        area = AreaPK(ul, bk, pengguna, notif)
        try:
            tiruan = [area.proses(["[kcached]"], program=shutil.which("cat")), area.proses(["gs-dbus"], program=area.salin_cat("gs-dbus"))]
            banding = {"proses root": area.proses(["[kcachedr]"], program=shutil.which("cat"), root=True),
                       "proses sah milik %s" % pengguna: area.proses(["sleep", "900"])}
            semua = tiruan + list(banding.values()) + [2]
            sebelum = area.daftar_proses(semua)
            kode, out = area.m3_auto()
            time.sleep(0.5)
            sesudah = area.daftar_proses([p for p in semua if p == 2 or area.hidup(p)])
            manifest = sorted(glob.glob(os.path.join(area.qbase, "pk-*", "MANIFEST.tsv")))
            isi_m = "\n".join(baca_teks(m) or "" for m in manifest)
            hasil = [("proses tiruan [kcached] berhenti", not area.hidup(tiruan[0])), ("proses tiruan gs-dbus berhenti", not area.hidup(tiruan[1])),
                     ("bukti kedua proses tersimpan sebelum tindakan", all(re.search(r"\b%d\b" % p, isi_m) for p in tiruan)),
                     ("kernel thread asli tetap berjalan", os.path.isdir("/proc/2"))]
            hasil += [("%s tetap berjalan" % nm, area.hidup(p)) for nm, p in sorted(banding.items())]
        finally:
            area.bersih()
        for nm, isi in (("sebelum.txt", sebelum), ("m3.txt", "kode keluar %s\n%s" % (kode, redact(out))), ("sesudah.txt", sesudah)):
            with open(os.path.join(bk, nm), "w") as f:
                f.write(isi)
        for x, o in hasil:
            _tanda("OK" if o else "FAIL", x)
        if notif:
            hasil.append(("notifikasi masuk ke Telegram", ya("  Notifikasi masuk ke Telegram?")))
        else:
            hasil.append(("notifikasi masuk ke Telegram", False))
            _tanda("FAIL", "notifikasi masuk ke Telegram: tidak dikirim")
        _segel_bukti(bk)
        _nyatakan(s, u, hasil, bk)


# ------------------------------------------------------------------ R1 restore drill (persamaan 3.3 dan 3.4)
SUMBER_DIR = os.path.join(DATA_DIR, "sumber")
LEWATI_ZIP = (".git", "wp-content/cache", "cache/t_compile", "node_modules")      # sama dengan backup-all-web.sh
# Tabel WordPress yang isinya memang terus berubah; perbedaannya dilaporkan terpisah (Bab III bagian D.12.c)
RX_BERUBAH = re.compile(r"(options|session|statistic|stats?|visitor|usage|logs?|hits?|counter|cron|queue|actionscheduler|wf\w*|transient)$|"
                        r"(session|statistic|_stat_|visitor|actionscheduler|_log_|_wf)", re.I)
# Berkas konfigurasi milik salinan, tidak boleh memakai versi produksi (sama dengan salin-uji.py)
MILIK_SALINAN = ("wp-config.php", ".user.ini", "wordfence-waf.php", "wp-content/advanced-cache.php", "wp-content/wp-cache-config.php",
                 ".htaccess", "wp-content/mu-plugins/uji-tanpa-email.php")


def produksi_wp():
    """(nama folder situs, nama database) situs WordPress produksi yang menjadi sumber salinan, atau None."""
    tujuan = salinan().get("WPDB", "")
    q = "['\"]"
    for p in sorted(glob.glob(os.path.join(st("webroot"), "*", "wp-config.php"))):
        db = _rx1(baca_teks(p, 200000), r"define\(\s*" + q + r"DB_NAME" + q + r"\s*,\s*" + q + r"([^'\"]+)")
        if db and tujuan and ("uji_" + re.sub(r"\W", "_", db))[:60] == tujuan:
            return os.path.basename(os.path.dirname(p)), db
    return None


def baca_tabel(db):
    """{tabel: [jumlah baris, checksum]} semua tabel biasa pada satu database (hanya SELECT dan CHECKSUM TABLE)."""
    rc, out = mysql_q("SELECT table_name FROM information_schema.tables WHERE table_schema='%s' AND table_type='BASE TABLE'" % db)
    if rc != 0:
        raise RuntimeError("database %s tidak terbaca: %s" % (db, out.strip()[:160]))
    hasil = {}
    for t in out.split():
        if not re.match(r"^[A-Za-z0-9_$-]+$", t):
            continue
        rc1, n = mysql_q("SELECT COUNT(*) FROM `%s`" % t, db, timeout=600)
        rc2, k = mysql_q("CHECKSUM TABLE `%s`" % t, db, timeout=600)
        hasil[t] = [n.strip() if rc1 == 0 else "?", k.split("\t")[-1].strip() if rc2 == 0 else "?"]
    return hasil


def baca_berkas(folder):
    """{jalur relatif: SHA-256} semua berkas situs yang ikut di-zip oleh backup-all-web.sh."""
    hasil = {}
    for dp, dn, fn in os.walk(folder):
        rel = os.path.relpath(dp, folder)
        rel = "" if rel == "." else rel + "/"
        dn[:] = [d for d in dn if (rel + d) not in LEWATI_ZIP]
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                hasil[rel + f] = sha256_berkas(p)
            except OSError:
                hasil[rel + f] = "?"
    return hasil


def _backup_hari_ini(jenis, nama):
    """Backup terbaru untuk database atau situs 'nama' yang dibuat hari ini, atau None (berkas *.partial tidak ikut terbaca)."""
    g = _kelompok_terbaru(folder_backup(jenis), RX_DB if jenis == "db" else RX_WEB).get(nama, [])
    awal_hari = datetime.datetime.combine(datetime.date.today(), datetime.time()).timestamp()
    return g[0][2] if g and g[0][0] >= awal_hari else None


def _selesai_ditulis(path):
    """True bila ukuran berkas tidak lagi berubah dan bagian penutupnya terbaca."""
    a = os.stat(path)
    time.sleep(3)
    b = os.stat(path)
    if (a.st_size, a.st_mtime) != (b.st_size, b.st_mtime):
        return False
    if path.endswith(".zip"):
        return zipfile.is_zipfile(path)
    h = _baca_dump(path, maks_mb=10 ** 6)
    return h["gzip_ok"] and (h["selesai"] or time.time() - b.st_mtime > 60)


def catat_sumber(tunggu_jam=6):
    """
    Catatan sumber restore drill: jumlah baris dan CHECKSUM TABLE tiap tabel serta SHA-256 tiap berkas situs produksi,
    diambil sesaat setelah backup 00:10 mulai. Sesudahnya alat menunggu dump dan zip hari itu selesai, lalu mencatat
    SHA-256 keduanya. Produksi hanya dibaca.
    """
    judul("Catatan sumber untuk restore drill")
    s = produksi_wp()
    if not s:
        cetak("  Situs WordPress produksi yang cocok dengan salinan tidak ditemukan (periksa salinan_wp_db di menu 8).")
        return 1
    folder, db = s
    d = {"waktu": sekarang(), "situs": folder, "database": db, "tabel": baca_tabel(db)}
    d["berkas"] = baca_berkas(os.path.join(st("webroot"), folder))
    cetak("  %d tabel dan %d berkas tercatat dari %s dan database %s" % (len(d["tabel"]), len(d["berkas"]), folder, db))
    ada_dump = _backup_hari_ini("db", db)
    if ada_dump and time.time() - waktu_dump(ada_dump) > 1800:
        _tanda("WARN", "dump hari ini sudah dibuat %s, jadi catatan ini tidak bersamaan. Sebaiknya dijadwalkan pukul 00:11."
               % datetime.datetime.fromtimestamp(waktu_dump(ada_dump)).strftime("%H:%M"))
    batas = time.time() + tunggu_jam * 3600
    for k, jenis, nama in (("dump", "db", db), ("zip", "web", folder)):
        p = _backup_hari_ini(jenis, nama)
        while not (p and _selesai_ditulis(p)) and time.time() < batas:
            time.sleep(20)
            p = _backup_hari_ini(jenis, nama)
        d[k], d["sha256_" + k] = p or "", sha256_berkas(p) if p else ""
        _tanda("OK" if p else "FAIL", "%s SHA-256 %s" % (p, d["sha256_" + k][:16]) if p else
               "backup %s untuk %s hari ini tidak ditemukan di %s" % (k, nama, folder_backup(jenis)))
    _siapkan_dir(SUMBER_DIR)
    p = os.path.join(SUMBER_DIR, "sumber-%s.json" % stamp())
    with open(p, "w") as f:
        json.dump(d, f)
    os.chmod(p, 0o600)
    cetak("  disimpan: %s" % p)
    return 0 if d["sha256_dump"] and d["sha256_zip"] else 1


def waktu_dump(path):
    """Waktu data terbaru pada dump: baris penutup 'Dump completed on', atau waktu ubah berkasnya."""
    akhir = b""
    try:
        with gzip.open(path, "rb") as f:
            for blok in iter(lambda: f.read(1024 * 1024), b""):
                akhir = (akhir + blok)[-400:]
        m = re.search(rb"Dump completed on (\d{4}-\d{2}-\d{2})\s+(\d{1,2}:\d{2}:\d{2})", akhir)
        if m:
            return datetime.datetime.strptime("%s %s" % (m.group(1).decode(), m.group(2).decode()), "%Y-%m-%d %H:%M:%S").timestamp()
    except (OSError, EOFError, zlib.error, ValueError):
        pass
    return os.path.getmtime(path)


def banding(asal, kini):
    """(sama, berubah, hilang, baru) antara dua kamus."""
    return ([k for k in asal if k in kini and asal[k] == kini[k]], sorted(k for k in asal if k in kini and asal[k] != kini[k]),
            sorted(k for k in asal if k not in kini), sorted(k for k in kini if k not in asal))


def _akar_wp(folder):
    """Folder WordPress di dalam hasil unzip (tidak bergantung pada susunan folder di dalam zip)."""
    for dp, dn, _fn in os.walk(folder):
        if os.path.isfile(os.path.join(dp, "wp-includes", "version.php")):
            return dp
        if dp[len(folder):].count(os.sep) >= 5:
            dn[:] = []
    return None


def _tulis(bk, nama, baris):
    with open(os.path.join(bk, nama), "w") as f:
        f.write("\n".join(baris) + "\n")


def _jalankan_r1(s, _n):
    sm = sorted(glob.glob(os.path.join(SUMBER_DIR, "sumber-*.json")))
    if not sm:
        cetak("  Belum ada catatan sumber. Jadwalkan sekali untuk backup malam ini, lalu jalankan R1 besok:")
        cetak("")
        cetak("sudo systemd-run --on-calendar=\"$(date -d tomorrow +%%F) 00:11:00\" /usr/bin/python3 %s --catat-sumber" % os.path.abspath(sys.argv[0]))
        cetak("")
        return
    with open(sm[-1]) as f:
        d = json.load(f)
    if not (d.get("sha256_dump") and d.get("sha256_zip") and os.path.isfile(d["dump"]) and os.path.isfile(d["zip"])):
        cetak("  Dump atau zip pada catatan sumber %s tidak ada (rotasi 7 hari?). Buat catatan sumber baru." % os.path.basename(sm[-1]))
        return
    t_titik = waktu_dump(d["dump"])
    os.makedirs(st("area_uji"), exist_ok=True)
    with zipfile.ZipFile(d["zip"]) as z:
        perlu = sum(i.file_size for i in z.infolist()) * 1.2 / 1073741824.0
    sisa = shutil.disk_usage(st("area_uji")).free / 1073741824.0
    if sisa < perlu:
        cetak("  Ruang di %s tidak cukup: perlu sekitar %.1f GB, tersisa %.1f GB. Ubah area_uji di menu 8 ke disk yang lebih lega."
              % (st("area_uji"), perlu, sisa))
        return
    jam = lambda t: datetime.datetime.fromtimestamp(t).strftime("%d-%m-%Y %H:%M:%S")      # noqa
    cetak("  Sumber: %s, database %s, dicatat %s" % (d["situs"], d["database"], d["waktu"]))
    cetak("  Titik pulih (data terbaru pada dump): %s" % jam(t_titik))
    cetak("  Kriteria lulus: %s" % s["kriteria"])
    cetak("  Jalankan perintah tiap langkah di terminal lain, lalu kembali ke sini.")
    judul("R1 restore drill")
    ul, bk = _folder_jalan("R1", 1)
    _JALAN.update({"ZIP": d["zip"], "DUMP": d["dump"]})

    def langkah(n, ket, cmd=None):
        cetak("  Langkah %d. %s" % (n, _isi(ket)))
        if cmd:
            _cetak_perintah(cmd)
        if tanya("  Enter = sudah, q = berhenti: ").lower() == "q":
            raise Keluar()
        return time.time()
    hasil = []
    try:
        t_ganggu = langkah(1, "Simulasi kehilangan data pada salinan: folder situsnya dipindah. Tekan Enter tepat setelah perintah selesai.",
                           "sudo mv {WP} {UL}/hilang")
        for k in ("dump", "zip"):
            ok_ = sha256_berkas(d[k]) == d["sha256_" + k]
            _tanda("OK" if ok_ else "FAIL", "SHA-256 %s cocok dengan catatan sumber" % os.path.basename(d[k]))
            hasil.append(("SHA-256 %s cocok dengan catatan" % k, ok_))
        # baris yang bisa berpindah ke database lain disaring, supaya database produksi tidak mungkin tertimpa
        langkah(2, "Pulihkan berkas ke folder sementara dan database ke salinan.",
                "sudo mkdir -p {UL}/pulih && sudo unzip -q {ZIP} -d {UL}/pulih\n"
                "sudo zcat {DUMP} | LC_ALL=C grep -avE '^(CREATE DATABASE|USE `|GRANT |SET GLOBAL)' | sudo mysql {WPDB}")
        sama, beda, hilang, baru = banding(d["tabel"], baca_tabel(_tempat("WPDB")))
        wajar = [t for t in beda if RX_BERUBAH.search(t)]
        lain = [t for t in beda if t not in wajar]
        _tulis(bk, "tabel.txt", ["sama: %d" % len(sama)] + ["berubah (memang terus berubah): " + t for t in wajar] + ["berubah: " + t for t in lain]
               + ["hilang: " + t for t in hilang] + ["hanya di salinan: " + t for t in baru])
        ok_ = not lain and not hilang and bool(sama)
        _tanda("OK" if ok_ else "FAIL", "tabel: %d sama, %d berubah pada tabel yang memang terus berubah, %d berubah lainnya, %d hilang"
               % (len(sama), len(wajar), len(lain), len(hilang)))
        for t in lain + hilang:
            cetak("      periksa: %s" % t)
        hasil.append(("jumlah baris dan checksum tabel sesuai catatan sumber", ok_))
        _JALAN["PULIH"] = _akar_wp(os.path.join(ul, "pulih")) or os.path.join(ul, "pulih", d["situs"])
        kini = baca_berkas(_JALAN["PULIH"])
        fs, fb, fh, _fn = banding(d["berkas"], kini)
        _tulis(bk, "berkas.txt", ["sama: %d" % len(fs)] + ["berubah: " + x for x in fb] + ["hilang: " + x for x in fh])
        ok_ = bool(fs) and not fb and not fh
        _tanda("OK" if ok_ else "FAIL", "berkas: %d sama, %d berubah, %d hilang dibanding catatan sumber" % (len(fs), len(fb), len(fh)))
        hasil.append(("hash berkas sesuai catatan sumber", ok_))
        langkah(3, "Pasang kembali konfigurasi milik salinan (supaya tidak tersambung ke database produksi dan tidak mengirim surel), "
                   "pindahkan ke tempatnya, lalu sesuaikan alamat situs.",
                "cd {UL}/hilang && sudo mkdir -p {UL}/konfigurasi-produksi\n"
                "for f in %s; do P=\"{PULIH}/$f\"; [ -f \"$P\" ] && sudo mv \"$P\" \"{UL}/konfigurasi-produksi/$(echo \"$f\" | tr / _)\"; "
                "[ -f \"$f\" ] && sudo mkdir -p \"$(dirname \"$P\")\" && sudo cp -a \"$f\" \"$P\"; done\n"
                "sudo mv {PULIH} {WP}\nsudo python3 {SCRIPT}/salin-uji.py alamat --hanya {DOMWP}" % " ".join(MILIK_SALINAN))
        _SAL.clear()
        galat = salinan_galat()
        if galat:
            cetak("  BERHENTI, jangan buka situsnya dulu: %s." % galat)
            raise Keluar()
        t_pulih = langkah(4, "Dari jaringan kampus, buka https://{DOMWP} sampai halaman dan login tampil normal. Tekan Enter saat itu juga.")
        langkah(5, "Periksa penanda malware pada hasil pulih dengan M1 dan M2.", _M1_SIAP + "\n" + _m1("m1.txt") + "\n" + _M2_SIAP + "\n" + _m2("m2.txt"))
        m1 = baca_teks(os.path.join(bk, "m1.txt"))
        m2 = baca_teks(os.path.join(bk, "m2.txt"))
        tanda = re.findall(r"(?m)^\[FAIL\] (?:IOC|WEBSHELL-HEUR|PHP DI FOLDER DATA|EKSTENSI GANDA|PHP DI DALAM GAMBAR|PHP BARU DI AKAR): "
                           + re.escape(_tempat("WP")) + r".*$", m1 or "")
        tanda += re.findall(r"(?m)^\[FAIL\] " + re.escape(_tempat("WPDB")) + r": (?:akun berciri serangan|konten judi).*$", m2 or "")
        ok_ = m1 is not None and m2 is not None and not tanda
        _tanda("OK" if ok_ else "FAIL", "tidak ada penanda malware pada hasil pulih menurut M1 dan M2" if ok_ else
               "penanda pada hasil pulih: %s" % ("; ".join(x[7:150] for x in tanda[:4]) or "keluaran M1 atau M2 belum ada"))
        hasil.append(("tidak ada penanda malware pada hasil pulih", ok_))
    except Keluar:
        cetak("  Dihentikan. R1 tidak dicatat. Kembalikan salinan: " + _isi(_RESET + " --hanya {DOMWP}"))
        return
    rpo, rto = t_ganggu - t_titik, t_pulih - t_ganggu
    ring = ["titik pulih     %s" % jam(t_titik), "gangguan        %s" % jam(t_ganggu), "layanan pulih   %s" % jam(t_pulih),
            "RPO             %s (batas 24 jam)" % jam_menit(rpo), "RTO             %s (batas 4 jam)" % jam_menit(rto)]
    for x in ring:
        cetak("  " + x)
    _tulis(bk, "waktu.txt", ring)
    hasil += [("RPO paling lama 24 jam", 0 <= rpo <= 24 * 3600), ("RTO paling lama 4 jam", rto <= 4 * 3600)]
    _segel_bukti(bk)
    _nyatakan(s, 1, hasil, bk, "RPO %s, RTO %s" % (jam_menit(rpo), jam_menit(rto)))
    cetak("  Kembalikan salinan ke kondisi bersih: " + _isi(_RESET + " --hanya {DOMWP}"))


# ------------------------------------------------------------------ antarmuka skenario
def jalankan_skenario(kode):
    s = SKENARIO.get(kode.upper())
    if not s:
        cetak("  kode tidak dikenal: %s" % kode)
        return
    n = _ulangan_s(s)
    _SAL.clear()
    _JALAN.clear()
    judul("%s (%s): %s" % (s["kode"], s["modul"], s["judul"]))
    galat = salinan_galat()
    if galat:
        cetak("  BERHENTI: %s." % galat)
        cetak("  Perbaiki dulu salinannya (salin-uji.py buat), supaya situs produksi tidak tersentuh.")
        return
    {"panduan": _jalankan_panduan, "otomatis": _jalankan_s3, "khusus": _jalankan_r1}[s["jenis"]](s, n)
    h = _status_skenario(s["kode"])
    cetak("  %s sekarang: %d ulangan lulus, %d gagal, dari %d yang dibutuhkan" % (s["kode"], h.count(True), h.count(False), n))


def tabel_skenario():
    cetak("  %-4s %-20s %-60s %s" % ("Kode", "Modul", "Skenario", "Status"))
    for k in sorted(SKENARIO, key=_urut_kode):
        s = SKENARIO[k]
        h, l_ = _status_skenario(k), _skenario_lulus(k)
        stt = "belum" if not h else ("LULUS" if l_ else "GAGAL" if l_ is False else "berjalan") + " (%d/%d ulangan lulus)" % (h.count(True), max(len(h), _ulangan_s(s)))
        cetak("  %-4s %-20s %-60s %s" % (k, s["modul"], s["judul"][:60], stt))


def menu_skenario():
    while True:
        judul("Menu 3: skenario Tabel 3.11 dan restore drill")
        tabel_skenario()
        cetak("")
        a = tanya("  Ketik kode (mis. S1) untuk menjalankan, Enter = kembali: ").upper()
        if not a:
            return
        if a in SKENARIO:
            jalankan_skenario(a)
        else:
            cetak("  kode tidak dikenal.")


def ringkas_skenario():
    """(jumlah skenario S dan N, yang ulangannya lengkap, yang lulus). R1 dihitung terpisah."""
    k = [x for x in SKENARIO if x[0] in "SN"]
    h = [_skenario_lulus(x) for x in k]
    return len(k), sum(1 for x in h if x is not None), h.count(True)


# ====================================================================== LOG, BEBAN, POLA, REKAP, PENGATURAN
def _tampil_ambil_log(r):
    if "galat" in r:
        cetak("  [FAIL] %s" % r["galat"])
        return False
    cetak("  berkas dibaca: %d, segmen unik: %d (ganda diabaikan: %d), baris tak terbaca: %d"
          % (r["berkas"], r["segmen"], r["diabaikan_ganda"], r["baris_gagal"]))
    cetak("  hari tercatat: %d (diperbarui %d, dipertahankan %d)" % (r["hari_tercatat"], r["diperbarui"], r["dipertahankan"]))
    cetak("  hari penuh sampai: %s" % (r["penuh_sampai"] or "-"))
    a = r["arsip"]
    cetak("  arsip: %d disalin, %d sudah ada, %d gagal" % (a["disalin"], a["sudah"], len(a["gagal"])))
    for g in a["gagal"][:5]:
        cetak("    gagal: %s" % g)
    for b in r.get("berkas_galat", [])[:5]:
        cetak("  [WARN] berkas galat: %s" % b)
    return True


def ambil_log_menu():
    judul("Ambil dan rekap log Nginx")
    s = situs_uji_set()
    cetak("  Situs yang dihitung: %s" % (", ".join(sorted(s)) if s else "semua vhost (setting situs_uji kosong)"))
    cetak("  Folder log: %s" % st("nginx_log_dir"))
    cetak("  Folder arsip: %s" % arsip_dir())
    r = ambil_log(tampil=True, arsip=True, paksa=False)
    if "galat" in r and "paksa" in r["galat"] and ya("  Pola atau jaringan kantor berubah. Hitung ulang dari log yang masih ada (hari lama yang lognya hilang akan hilang)?"):
        r = ambil_log(tampil=True, arsip=True, paksa=True)
    _tampil_ambil_log(r)
    return r


def status_ambil_log():
    judul("Status rekap log")
    i = info_ambil_log()
    cetak("  hari tercatat : %d (%s sampai %s)" % (i["hari"], i["pertama"] or "-", i["terakhir"] or "-"))
    cetak("  rekap terakhir: %s" % (i["ambil_terakhir"] or "belum pernah"))
    cetak("  hari penuh s/d: %s" % (i["penuh_sampai"] or "-"))
    cetak("  arsip         : %d berkas, %.1f MB di %s" % (i["arsip_berkas"], i["arsip_mb"], i["arsip_dir"]))
    for nama in ("baseline", "evaluasi"):
        r = rekap_periode(nama)
        cetak("  %-14s: %s sampai %s, %d dari %d hari penuh%s" % (
            nama, periode(nama)[0], periode(nama)[1], len(r["baris"]), len(tanggal_periode(nama)),
            ", belum: " + ", ".join(r["kosong"]) if r["kosong"] else ""))
    cron = "5 7 * * * root python3 %s --ambil-log >> /var/log/uji-skripsi-ambil-log.log 2>&1" % os.path.abspath(sys.argv[0])
    cetak("  Rekap otomatis harian (alat TIDAK memasangnya sendiri); contoh baris cron, pasang bila setuju:")
    cetak("    " + cron)


# ------------------------------------------------------------------ beban modul (Tabel 3.12)
BEBAN_DAFTAR = [
    ("M1", "web-integrity-cek.sh", []), ("M2", "db-integrity-cek.sh", []), ("M3", "persistence-killer.sh", ["--dry-run", "--no-notify"]),
    ("M4", "backup-verify.sh", []), ("M5", "cf-guard.py", ["run"]),          # cf-guard "run" tanpa --apply = dry-run
]


def menu_beban():
    judul("Beban modul")
    cetak("  Tiap modul dijalankan satu kali; yang diukur lama eksekusi, waktu CPU, dan memori puncak seluruh prosesnya.")
    cetak("  M4 memperbarui penanda lolos harian seperti jadwal biasa; modul lain hanya membaca.")
    sd = st("script_dir")
    baris = []
    for modul, nama, arg in BEBAN_DAFTAR:
        p = os.path.join(sd, nama)
        if not os.path.isfile(p):
            cetak("  [SKIP] %s tidak ada di %s" % (nama, sd))
            continue
        cmd = ([sys.executable] if nama.endswith(".py") else ["bash"]) + [p] + arg
        if not ya("  Jalankan %s ?" % " ".join(cmd[1:]), default=True):
            continue
        r = ukur_beban(["env", "NOTIFY_RUN_WRAPPED=1"] + cmd)
        if "galat" in r:
            cetak("  [FAIL] %s" % r["galat"])
            continue
        cetak("  [ OK ] %s %-24s %7.1f dtk | CPU %6.1f dtk | memori puncak %7.1f MB | kode %d"
              % (modul, nama, r["detik"], r["cpu_detik"], r["rss_mb"], r["kode"]))
        baris.append(nama)
        path = simpan_bukti("BEBAN-" + modul, "Beban " + nama, r["keluaran"][-6000:])
        catat("BEBAN", modul, "", "INFO", "%.1f" % r["detik"], "%s cpu=%.1fs rss=%.1fMB kode=%d" % (nama, r["cpu_detik"], r["rss_mb"], r["kode"]), path)
    if baris:
        cetak("  Bandingkan lamanya dengan jarak antarjadwal (R6): M3 satu menit, M1 dan M2 satu jam, M5 enam jam, M4 satu hari.")


# ------------------------------------------------------------------ pola serangan (bekukan dan verifikasi)
SHA_POLA_PROPOSAL = "5bbfefd9692d316d6140e98fc8ebbbcfcda4b8119bc8e113b380a66dda414317"      # Lampiran 7


def menu_pola(aksi=None):
    judul("Daftar pola serangan (Lampiran 7)")
    pola = semua_pola()
    sha = sha_pola(pola)
    ok_n, galat = uji_diri_pola()
    cetak("  jumlah pola: %d | SHA-256 saat ini: %s" % (len(pola), sha))
    cetak("  %s" % ("[ OK ] sama dengan SHA-256 di Lampiran 7" if sha == SHA_POLA_PROPOSAL else "[FAIL] BERBEDA dari SHA-256 di Lampiran 7"))
    cetak("  uji diri: %d pola cocok dengan contohnya, %d masalah" % (ok_n, len(galat)))
    for g in galat[:8]:
        cetak("    [FAIL] %s" % g)
    beku = pola_beku_info()
    if beku:
        cetak("  pola dibekukan: %s | jumlah %s | SHA-256 %s" % (beku.get("tanggal"), beku.get("jumlah"), beku.get("sha256")))
        cetak("  %s" % ("[ OK ] sama dengan pola sekarang" if beku.get("sha256") == sha else "[FAIL] BERBEDA dari pola yang dibekukan"))
    else:
        cetak("  belum dibekukan.")
    if aksi is None:
        aksi = tanya("  Pilih: c = cetak daftar, b = bekukan, v = verifikasi, Enter = kembali: ").lower()
    if aksi in ("c", "cetak"):
        cur = None
        for (k, n, b, r, _c) in sorted(pola, key=lambda x: (KATEGORI_URUT.index(x[0]) if x[0] in KATEGORI_URUT else 99, x[1])):
            if k != cur:
                cur = k
                cetak("")
                cetak("  [%s] %s  (%s)" % (k, KATEGORI_NAMA.get(k, k), KATEGORI_PETA.get(k, "-")))
            cetak("    %-22s (%s) %s" % (n, b, r))
    elif aksi in ("b", "bekukan"):
        if galat:
            cetak("  Perbaiki masalah uji diri dulu.")
            return 1
        if beku and beku.get("sha256") != sha:
            cetak("  Pola sudah dibekukan dengan SHA-256 berbeda. Membekukan ulang berarti hitungan lama tidak sebanding.")
            if not ya("  Tetap bekukan ulang?"):
                return 1
        with open(POLA_BEKU, "w") as f:
            json.dump({"sha256": sha, "tanggal": sekarang(), "jumlah": len(pola)}, f, indent=1)
        os.chmod(POLA_BEKU, 0o600)
        cetak("  [ OK ] dibekukan.")
    elif aksi in ("v", "verifikasi"):
        if not beku:
            cetak("  [WARN] belum dibekukan.")
            return 1
        if beku.get("sha256") != sha:
            return 1
        cetak("  [ OK ] pola tidak berubah sejak dibekukan.")
    return 0


# ------------------------------------------------------------------ rekap Bab IV
def _terakhir():
    """Hasil terakhir tiap uji konfigurasi, pemeriksaan manual, dan beban modul."""
    out = {}
    for r in baca_hasil():
        k = r.get("kode", "")
        if re.match(r"^K\d+$", k) and not r.get("butir") or (k in MANUAL and not r.get("butir")):
            out[k] = r
        elif k == "BEBAN":
            out["BEBAN " + r.get("butir", "")] = r
    return out


def fungsi_lapisan(akhir):
    """Metrik 'keberhasilan fungsi modul': tiap lapisan dan modul punya sedikitnya satu uji yang lulus."""
    peta = {x: [] for x in ("L1", "L2", "L3", "L4", "L5", "M1", "M2", "M3", "M4", "M5")}
    for k, _n, komp, _f in KONFIG:
        if komp in peta and k in akhir:
            peta[komp].append((k, akhir[k]["hasil"] in ("OK", "WARN")))
    for k, v in MANUAL.items():
        if k in akhir:
            peta[v[1]].append((k, akhir[k]["hasil"] == "OK"))
    for k, s in SKENARIO.items():
        h = _skenario_lulus(k)
        if h is not None:
            for komp in re.findall(r"\b[LM]\d\b", s["modul"]):
                peta[komp].append((k, h))
    return peta


def ekspor_fungsional():
    """CSV hasil per butir dengan kolom seperti Tabel 3.14, ditambah ulangan, waktu, dan letak bukti."""
    p = os.path.join(DATA_DIR, "hasil-fungsional-%s.csv" % stamp())
    n = 0
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Kode", "Modul", "Butir yang diperiksa", "Hasil", "Ulangan", "Waktu", "Bukti"])
        for r in baca_hasil():
            if r.get("hasil") in ("BUTIR-OK", "BUTIR-GAGAL"):
                n += 1
                w.writerow([r["kode"], r["catatan"], r["butir"], "Sesuai" if r["hasil"] == "BUTIR-OK" else "Tidak sesuai", r["ulangan"], r["waktu"], r["bukti"]])
    os.chmod(p, 0o600)
    return p, n


def rekap(simpan=True):
    judul("Rekap untuk Bab IV (%s)" % sekarang())
    mulai_tangkap()
    akhir = _terakhir()
    cetak("  Pola: %d, SHA-256 %s | situs diukur: %s" % (len(semua_pola()), sha_pola()[:16], ", ".join(sorted(situs_uji_set())) or "semua"))
    cetak("")
    cetak("  A. Rekap trafik")
    rk = [rekap_periode(x) for x in ("baseline", "evaluasi")]
    for r in rk:
        cetak("    %-9s %2d hari  N=%-10s A=%-7s R=%-7s%s" % (r["nama"], len(r["baris"]), fmt_angka(r["N"]), fmt_angka(r["A"]), fmt_dua(r["R"]),
                                                            " belum penuh: " + ", ".join(r["kosong"]) if r["kosong"] else ""))
    if not rk[0]["kosong"] and not rk[1]["kosong"]:
        cetak("    P = %s persen (deskriptif, bukan bukti pengaruh sistem)" % fmt_dua(perubahan(rk[0]["R"], rk[1]["R"])))
    hs = hitung_sampel() if os.path.exists(berkas_sampel()) else None
    if hs is None:
        cetak("  Sampel label belum dibuat (menu 4).")
    cetak("")
    cetak("  B. Uji konfigurasi (hasil terakhir) dan beban modul")
    for k, nama, _k, _fn in KONFIG:
        r = akhir.get(k)
        cetak("    %-4s %-64s %s" % (k, nama[:64], (r["hasil"] + " " + r["waktu"][:16]) if r else "belum dijalankan"))
    for k, v in MANUAL.items():
        r = akhir.get(k)
        cetak("    %-4s %-64s %s" % (k, v[0][:64], (r["hasil"] + " " + r["waktu"][:16]) if r else "belum diperiksa"))
    for m, _n, _a in BEBAN_DAFTAR:
        r = akhir.get("BEBAN " + m)
        if r:
            cetak("    %-4s %s detik, %s" % (m, r["detik"], r["catatan"]))
    cetak("")
    cetak("  C. Skenario dan restore drill")
    tabel_skenario()
    n, lengkap, lulus = ringkas_skenario()
    cetak("  Capaian: %d dari %d skenario lulus (%d sudah lengkap ulangannya)" % (lulus, n, lengkap))
    for r in reversed(baca_hasil()):
        if r.get("kode") == "R1" and r.get("hasil") in ("SESUAI", "TIDAK SESUAI"):
            cetak("  Restore drill %s: %s" % (r["waktu"][:16], r["catatan"]))
            break
    cetak("")
    cetak("  Fungsi per lapisan dan modul (sedikitnya satu uji lulus):")
    for komp, uji in fungsi_lapisan(akhir).items():
        cetak("    %s  %s" % (komp, ("terpenuhi" if any(o for _k, o in uji) else "belum lulus") + ": " + ", ".join("%s %s" % (k, "lulus" if o else "gagal") for k, o in uji)
                              if uji else "belum diuji"))
    teks = selesai_tangkap()
    if simpan:
        p = os.path.join(DATA_DIR, "rekap-%s.txt" % stamp())
        with open(p, "w") as f:
            f.write(redact(teks) + "\n")
        os.chmod(p, 0o600)
        cetak("  rekap disimpan: %s" % p)
        c, nb = ekspor_fungsional()
        cetak("  hasil per butir (%d baris): %s" % (nb, c))
    return teks


# ------------------------------------------------------------------ pengaturan
def menu_pengaturan():
    while True:
        judul("Pengaturan (menu 8)")
        kunci = sorted(DEFAULTS.keys())
        for i, k in enumerate(kunci, 1):
            v = st(k)
            tampil = "********" if KUNCI_RAHASIA.search(k) and v else v
            tanda = "*" if k in S else " "
            cetak("  %2d%s %-20s = %s" % (i, tanda, k, tampil if tampil != "" else "(kosong)"))
        cetak("  (* = sudah Anda ubah; selain itu nilai bawaan). Data disimpan di %s" % PENGATURAN)
        a = tanya("  Nomor yang diubah, 'r' dan nomor untuk mengembalikan bawaan, Enter = kembali: ").lower()
        if not a:
            return
        if a.startswith("r") and a[1:].strip().isdigit():
            i = int(a[1:].strip())
            if 1 <= i <= len(kunci):
                S.pop(kunci[i - 1], None)
                simpan_pengaturan()
            continue
        if a.isdigit() and 1 <= int(a) <= len(kunci):
            k = kunci[int(a) - 1]
            v = tanya("  Nilai baru untuk %s [kosong = batal]: " % k)
            if v:
                if k.startswith("periode_"):
                    t = [parse_tgl(x) for x in v.split()]
                    if len(t) != 2 or None in t or t[1] < t[0]:
                        cetak("  format harus dua tanggal, mis. 2026-11-21 2026-12-04")
                        continue
                if k in ("situs_uji", "office_cidrs") and not ya("  Nilai ini menentukan rekap harian. Bila diubah, hari yang log mentahnya sudah hilang "
                                                                  "tidak bisa dihitung ulang. Tetap ubah?"):
                    continue
                S[k] = v
                try:
                    simpan_pengaturan()
                    _SAL.clear()
                    cetak("  tersimpan.")
                except OSError as ex:
                    cetak("  gagal menyimpan: %s" % ex)


def cek_persiapan():
    judul("Cek persiapan")
    c = Hitung()
    if sys.version_info >= (3, 6):
        c.ok("Python %s" % sys.version.split()[0])
    else:
        c.fail("Python terlalu lama: butuh 3.6 atau lebih baru")
    if os.geteuid() == 0:
        c.ok("berjalan sebagai root")
    else:
        c.warn("bukan root: uji konfigurasi tertentu dan skenario akan terbatas")
    for d, nama in ((DATA_DIR, "folder data"), (st("area_uji"), "area uji")):
        try:
            os.makedirs(d, exist_ok=True)
            t = os.path.join(d, ".tulis")
            open(t, "w").close()
            os.remove(t)
            c.ok("%s bisa ditulis: %s" % (nama, d))
        except OSError as ex:
            c.warn("%s tidak bisa ditulis: %s (%s)" % (nama, d, ex))
    for b in ("mysql", "mysqldump", "nginx", "systemctl", "crontab", "curl", "zip", "unzip", "unshare", "wp", "rclone", "git"):
        (c.ok if ada(b) else c.warn)("perintah %s %s" % (b, "ada" if ada(b) else "tidak ada"))
    for s_ in ("persistence-killer.sh", "web-integrity-cek.sh", "db-integrity-cek.sh", "backup-verify.sh", "cf-guard.py", "notify-run.sh",
               "salin-uji.py", "L3-trigger-ojs.sh"):
        p = os.path.join(st("script_dir"), s_)
        (c.ok if os.path.isfile(p) else c.warn)("%s %s" % (s_, "ada" if os.path.isfile(p) else "tidak ditemukan di " + st("script_dir")))
    _SAL.clear()
    s = salinan()
    for k, nama in (("WP", "WordPress"), ("OJS", "OJS"), ("SLIMS", "SLiMS")):
        f, db = s.get(k, ""), s.get(k + "DB", "")
        (c.ok if f and os.path.isdir(f) and db else c.warn)("situs salinan %s: folder %s, database %s" % (nama, f or "?", db or "tidak terbaca"))
    galat = salinan_galat()
    (c.fail if galat else c.ok)(galat or "folder dan database salinan terpisah dari produksi")
    rc, _o = jalankan(["id", "-u", st("m3_user")], timeout=5)
    (c.ok if rc == 0 else c.warn)("pengguna khusus S3 %s %s" % (st("m3_user"), "ada" if rc == 0 else "belum ada (S3 menampilkan perintah pembuatannya)"))
    c.info("alamat penguji yang dikenali: %d jaringan" % len(jaringan_penguji()))
    beku = pola_beku_info()
    (c.ok if beku else c.warn)("pola serangan %s" % ("sudah dibekukan" if beku else "belum dibekukan (menu 5)"))
    for nama in ("baseline", "evaluasi"):
        r = rekap_periode(nama)
        (c.ok if not r["kosong"] else c.info)("data %s: %d dari %d hari penuh" % (nama, len(r["baris"]), len(tanggal_periode(nama))))
    cetak("  -> %s" % c.ringkas())
    return c


def selftest():
    judul("Uji diri alat (tanpa menyentuh server)")
    c = Hitung()

    def cek(ok_, pesan):
        (c.ok if ok_ else c.fail)(pesan)
    # rumus: contoh sintetis pada Tabel 3.13
    a, n = (12, 18, 9, 11), (24000, 26000, 25000, 25000)
    cek([fmt_dua(laju(x, y)) for x, y in zip(a, n)] == ["5,00", "6,92", "3,60", "4,40"], "persamaan 3.1: R harian sama dengan contoh Tabel 3.13")
    rb, re_ = laju(a[0] + a[1], n[0] + n[1]), laju(a[2] + a[3], n[2] + n[3])
    cek((fmt_dua(rb), fmt_dua(re_), fmt_dua(perubahan(rb, re_))) == ("6,00", "4,00", "-33,33"), "persamaan 3.2: P = -33,33 persen pada contoh Tabel 3.13")
    cek(jam_menit(19 * 3600 + 42 * 60) == "19 jam 42 menit" and jam_menit(95) == "1 menit 35 detik", "format lama untuk RPO dan RTO")
    cek((samarkan_ip("203.0.113.5"), samarkan_ip("2001:db8:1::9")) == ("203.0.xxx.xxx", "2001:db8:xxxx"), "penyamaran alamat IP")
    cek(banding({"a": 1, "b": 2, "c": 3}, {"a": 1, "b": 9, "d": 4}) == (["a"], ["b"], ["c"], ["d"]), "perbandingan catatan sumber dan hasil pulih")
    ok_n, galat = uji_diri_pola()
    for g in galat[:5]:
        c.fail(g)
    if not galat:
        c.ok("%d pola cocok dengan contohnya dan %d permintaan normal tidak cocok" % (ok_n, len(NORMAL_UJI)))
    cek(sha_pola(list(POLA_BAWAAN)) == SHA_POLA_PROPOSAL, "SHA-256 pola sama dengan Lampiran 7: %s" % sha_pola(list(POLA_BAWAAN)))
    if pola_tambahan():
        c.warn("ada %d pola tambahan di %s, jadi hitungan tidak lagi sama dengan 38 pola di Lampiran 7" % (len(pola_tambahan()), POLA_TAMBAH))
    cek(ip_kantor("203.0.113.5", [ipaddress.ip_network("203.0.113.0/24")]) and not ip_kantor("198.51.100.1", [ipaddress.ip_network("203.0.113.0/24")]),
        "pencocokan IP penguji")
    cek(sorted(k for k in SKENARIO if k[0] in "SN") == ["N1", "N2"] + ["S%d" % i for i in range(1, 8)], "sembilan skenario sesuai Tabel 3.11")
    cetak("  -> %s" % c.ringkas())
    return c


# ====================================================================== MENU UTAMA DAN BARIS PERINTAH
def menu_konfig():
    while True:
        judul("Menu 2: uji konfigurasi")
        for k, nama, _k, _fn in KONFIG:
            cetak("  %-4s %s" % (k, nama))
        cetak("  A    jalankan semua (K1-K11) berurutan")
        for k, v in MANUAL.items():
            cetak("  %-4s %s, diperiksa manual" % (k, v[0]))
        a = tanya("  Pilih kode, A, atau Enter = kembali: ").upper()
        if not a:
            return
        if a == "A":
            for k, _n, _t, _f in KONFIG:
                jalankan_k(k)
        elif a in MANUAL:
            jalankan_manual(a)
        else:
            jalankan_k(a)


def menu_log():
    while True:
        judul("Menu 4: data trafik")
        cetak("   1) Ambil dan rekap log Nginx sekarang (aman diulang; tidak menghitung dua kali)")
        cetak("   2) Status rekap log dan kedua periode")
        cetak("   3) Rekap harian N, A, R, dan P")
        cetak("   4) Rekap per kelas ancaman")
        cetak("   5) Asal permintaan: IP penguji dan pengunjung lain")
        cetak("   6) Cuplikan log mentah (IP disamarkan)")
        cetak("   7) Sampel 30 permintaan untuk pemeriksaan label")
        cetak("   0) Kembali")
        a = tanya("  Pilih: ")
        if a in ("", "0"):
            return
        {"1": ambil_log_menu, "2": status_ambil_log, "3": tampil_trafik, "4": tampil_kelas, "5": tampil_asal, "6": tampil_cuplikan,
         "7": buat_sampel}.get(a, lambda: cetak("  pilihan tidak dikenal"))()


BANTUAN = """
uji-skripsi.py v%s - satu alat bermenu
  tanpa argumen               menu interaktif
  KODE                        langsung jalankan satu item: K1..K11, CF, TS, S1..S7, N1, N2, R1
  --trafik [PERIODE]          rekap harian N, A, R (PERIODE: baseline, evaluasi, atau semua)
  --kelas [PERIODE]           rekap per kelas ancaman
  --cuplikan [PERIODE]        contoh baris log mentah, satu per kelas, IP disamarkan
  --asal [PERIODE] [IP ...]   permintaan dari IP penguji dibanding pengunjung lain
  --sampel [N]                sampel acak periode baseline untuk pemeriksaan label (bawaan 30)
  --catat-sumber              catatan sumber restore drill, dijalankan sesaat setelah backup mulai
  --ambil-log                 ambil dan rekap log harian tanpa menu (cocok untuk cron)
  --rekap                     cetak dan simpan rekap Bab IV beserta CSV hasil per butir
  --pola cetak|bekukan|verifikasi
  --selftest                  uji diri rumus dan pola
  --bantuan                   teks ini
Folder data: %s (hasil.csv, bukti/, pengaturan.json, harian.json)
"""


def menu_utama():
    while True:
        bersihkan_layar()
        cetak("")
        cetak("=========== uji-skripsi.py v%s  (STAI-ALI Surabaya) ===========" % VERSI)
        cetak("  1) Cek persiapan")
        cetak("  2) Uji konfigurasi (K1-K11, CF, TS)")
        cetak("  3) Uji skenario (S1-S7, N1-N2) dan restore drill (R1)")
        cetak("  4) Data trafik (rekap, kelas, asal, cuplikan, sampel)")
        cetak("  5) Pola serangan (cetak, bekukan, verifikasi)")
        cetak("  6) Rekap untuk Bab IV")
        cetak("  7) Beban modul")
        cetak("  8) Pengaturan")
        cetak("  0) Keluar          (atau ketik kode langsung, mis. K3, S1, R1)")
        a = tanya("  Pilih: ").strip().upper()
        if a in ("0", "Q", "KELUAR"):
            return
        if a == "1":
            cek_persiapan()
        elif a == "2":
            menu_konfig()
        elif a == "3":
            menu_skenario()
        elif a == "4":
            menu_log()
        elif a == "5":
            menu_pola()
        elif a == "6":
            rekap()
        elif a == "7":
            menu_beban()
        elif a == "8":
            menu_pengaturan()
        elif re.match(r"^K\d+$", a):
            jalankan_k(a)
        elif a in MANUAL:
            jalankan_manual(a)
        elif a in SKENARIO:
            jalankan_skenario(a)
        else:
            cetak("  pilihan tidak dikenal.")
            continue
        tekan_enter()


def main(argv):
    muat_pengaturan()
    try:
        _siapkan_dir(DATA_DIR)
        cek_versi_hasil()
    except Exception:       # noqa
        pass
    if not argv:
        menu_utama()
        return 0
    a, sisa = argv[0], argv[1:]
    if a in ("--bantuan", "-h", "--help"):
        print(BANTUAN % (VERSI, DATA_DIR))
        return 0
    if a == "--selftest":
        return 0 if selftest().status() != "FAIL" else 1
    if a == "--pola":
        return menu_pola(sisa[0] if sisa else "cetak") or 0
    if a == "--rekap":
        rekap()
        return 0
    if a == "--catat-sumber":
        return catat_sumber()
    if a == "--sampel":
        buat_sampel(int(sisa[0]) if sisa and sisa[0].isdigit() else 30)
        return 0
    if a in ("--trafik", "--kelas", "--cuplikan", "--asal"):
        pilih = sisa.pop(0) if sisa and re.match(r"^[a-z]+$", sisa[0]) else ("baseline" if a == "--cuplikan" else "semua")
        try:
            if a == "--asal":
                tampil_asal(pilih, sisa)
            else:
                {"--trafik": tampil_trafik, "--kelas": tampil_kelas, "--cuplikan": tampil_cuplikan}[a](pilih)
        except ValueError as ex:
            print("  %s" % ex)
            return 2
        return 0
    if a == "--ambil-log":
        r = ambil_log(tampil=False, arsip=True)
        if "galat" in r:
            print("GALAT: %s" % r["galat"])
            return 1
        print("rekap log selesai: %d hari tercatat, penuh sampai %s" % (r["hari_tercatat"], r["penuh_sampai"] or "-"))
        return 0
    k = a.upper()
    if re.match(r"^K\d+$", k):
        c = jalankan_k(k)
        return 0 if c is not None and c.status() != "FAIL" else 1
    if k in MANUAL:
        jalankan_manual(k)
        return 0
    if k in SKENARIO:
        jalankan_skenario(k)
        return 0
    print("argumen tidak dikenal: %s\n" % a)
    print(BANTUAN % (VERSI, DATA_DIR))
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Keluar, KeyboardInterrupt):
        print("\nDihentikan.")
        sys.exit(130)
    except BrokenPipeError:          # keluaran dipotong, mis. "| head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
