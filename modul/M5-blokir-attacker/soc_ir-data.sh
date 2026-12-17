#!/usr/bin/env bash
# Salin data TERBARU ke /var/lib/soc_ir/data (root:soc_ir 640). soc_ir tidak pernah membaca sumber asli.
# v2 (25 Nov 2026):
#  - IP kantor dibuang dari data perilaku IP memakai IP_KANTOR SAAT INI (bukan saat ip-report dibuat pagi hari),
#    jadi IP kantor yang baru ditambahkan tidak lagi dilaporkan sebagai mencurigakan.
#  - aksi bodyguard yang ditampilkan hanya 6 jam terakhir (aksi lama, mis. salah tanda yang sudah dibereskan, tidak ikut).
#  - status-sekarang.txt: keadaan langsung saat data disalin (timer, hasil modul terakhir, galat 6 jam, poll cf-guard),
#    karena cek-all.txt hanya dibuat sekali sehari (06:00) dan bisa sudah usang.
# v3 (11 Des 2026):
#  - data perilaku IP untuk AI hanya IP yang aktif 3 hari terakhir (ip-behavior.csv). Data 30 hari diganti ringkasan tren
#    ip-sejarah-30hari.txt, supaya IP yang sudah lama diam tidak lagi muncul sebagai "paling mencurigakan" dan disarankan
#    diblokir (temuan 10 Des: 4 IP berumur 2-3 minggu, salah satunya GPTBot resmi).
#  - ip-behavior.csv diperkaya cek-ip.py --perkaya: kolom terakhir_jam, crawler (diverifikasi ke daftar resmi), dan isp
#    dari whois bila kosong (AbuseIPDB hanya mengisi IP yang dicurigai hari itu).
set -uo pipefail
D=${SOC_DATA:-/var/lib/soc_ir/data}
ENVF=${SOC_ENVF:-/etc/web-integrity.env}
JAM=${SOC_JAM:-6}; export SOC_JAM=$JAM   # jendela "keadaan sekarang" (jam)
cp1() { [ -n "${1:-}" ] && [ -f "$1" ] && install -m 0640 -o root -g soc_ir "$1" "$D/$2"; }
rapikan() { chown root:soc_ir "$1"; chmod 640 "$1"; }
IP_KANTOR=$(sed -nE 's/^IP_KANTOR="?([^"]*)"?$/\1/p' "$ENVF" 2>/dev/null | tail -1)
export IP_KANTOR

# ------------------------------------------------------------------ perilaku IP (tanpa IP kantor saat ini)
rm -f "$D/ip-behavior-30hari.csv"          # v3: diganti ringkasan ip-sejarah-30hari.txt
SRC_BEH="$(ls -t /root/ip-behavior-*.csv 2>/dev/null | head -1)"
if [ -n "$SRC_BEH" ] && [ -f "$SRC_BEH" ]; then
python3 - "$SRC_BEH" "$D/ip-behavior.csv" "$D/ip-sejarah-30hari.txt" <<'PY'
import csv, sys, os, datetime, collections
src, dst3, sejarah = sys.argv[1:4]
kantor = set(os.environ.get("IP_KANTOR", "").split())
sekarang = datetime.datetime.now()
batas = sekarang - datetime.timedelta(days=3)
with open(src, newline="") as f:
    r = csv.DictReader(f)
    kolom = r.fieldnames
    semua = [x for x in r if (x.get("ip") or "") not in kantor and "kantor" not in (x.get("saran") or "").lower()]
def waktu(x):
    try:
        return datetime.datetime.strptime((x.get("terakhir") or "")[:16], "%Y-%m-%d %H:%M")
    except ValueError:
        return None
baru = [x for x in semua if (waktu(x) or datetime.datetime.min) >= batas]
with open(dst3, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=kolom)
    w.writeheader()
    w.writerows(baru)
def skor(x):
    try:
        return int(x.get("skor") or 0)
    except ValueError:
        return 0
jenis = collections.Counter((x.get("label") or "?") for x in semua)
with open(sejarah, "w") as f:
    f.write("SEJARAH 30 HARI - hanya untuk melihat tren. IP di sini TIDAK boleh dimasukkan ke 'IP paling mencurigakan'\n"
            "dan TIDAK boleh disarankan diblokir. IP yang aktif 3 hari terakhir ada di ip-behavior.csv.\n")
    f.write("Dibuat %s dari %s: %d IP dalam 30 hari, %d di antaranya aktif 3 hari terakhir.\n\n" % (
        sekarang.strftime("%Y-%m-%d %H:%M"), os.path.basename(src), len(semua), len(baru)))
    f.write("Jumlah IP per jenis (30 hari):\n")
    for k, n in jenis.most_common(12):
        f.write("  %4d  %s\n" % (n, k))
    f.write("\n10 IP skor tertinggi dalam 30 hari (kolom terakhir = kapan terakhir terlihat):\n")
    for x in sorted(semua, key=lambda x: -skor(x))[:10]:
        f.write("  %-39s skor %-4s %-30s terakhir %s\n" % (x.get("ip"), x.get("skor"), (x.get("label") or "")[:30],
                                                            x.get("terakhir") or "-"))
PY
# perkaya: terakhir_jam, crawler terverifikasi, isp dari whois (maks ~3 menit; gagal = data tetap dipakai apa adanya)
if timeout 200 python3 /var/opt/script/tools/cek-ip.py --perkaya "$D/ip-behavior.csv" "$D/ip-behavior.csv.baru" >/dev/null 2>&1 \
   && [ -s "$D/ip-behavior.csv.baru" ]; then
  mv -f "$D/ip-behavior.csv.baru" "$D/ip-behavior.csv"
else
  rm -f "$D/ip-behavior.csv.baru"
fi
rapikan "$D/ip-behavior.csv"; rapikan "$D/ip-sejarah-30hari.txt"
fi

# ip-report.txt: diberi catatan di atasnya supaya IP kantor saat ini tidak dibaca sebagai pelaku
SRC_REP="$(ls -t /root/ip-report-*.txt 2>/dev/null | head -1)"
if [ -n "$SRC_REP" ] && [ -f "$SRC_REP" ]; then
  { echo "# Catatan soc_ir-data: laporan ini dibuat $(stat -c '%y' "$SRC_REP" | cut -c1-16)."
    echo "# Cakupan laporan ini 30 hari, hanya untuk tren. Bagian 'IP paling mencurigakan' HANYA dari ip-behavior.csv (3 hari)."
    echo "# IP kantor/admin SAAT INI (bukan pelaku, abaikan bila muncul di bawah): ${IP_KANTOR:-(kosong)}"
    echo; cat "$SRC_REP"; } > "$D/ip-report.txt"
  rapikan "$D/ip-report.txt"
fi

cp1 "$(ls -t /root/cek-all-*.txt /var/log/audit-run/cek-semua-*.log 2>/dev/null | head -1)"    cek-all.txt
cp1 /var/log/cf-guard.log cf-guard.log
if [ -f /var/opt/script/tools/cf-guard.py ]; then
  python3 /var/opt/script/tools/cf-guard.py status > "$D/cf-guard-status.txt" 2>&1
  rapikan "$D/cf-guard-status.txt"
fi

# ------------------------------------------------------------------ bodyguard: aksi hanya JAM terakhir
if [ -x /opt/bodyguard/bin/bodyguard ]; then
  sudo -u guard /opt/bodyguard/bin/bodyguard status --json 2>/dev/null | python3 -c '
import json, sys, os, datetime
jam = int(os.environ.get("SOC_JAM", "6"))
try:
    d = json.load(sys.stdin)
except ValueError:
    print("bodyguard status tidak bisa dibaca"); sys.exit(0)
batas = datetime.datetime.now() - datetime.timedelta(hours=jam)
def waktu(s):
    try: return datetime.datetime.strptime(s[:16], "%Y-%m-%d %H:%M")
    except (TypeError, ValueError): return None
lr = d.get("last_run") or {}
print("Bodyguard %s | mode: %s | FREEZE: %s" % (d.get("version"), d.get("config_mode"), "YA" if d.get("frozen") else "tidak"))
for n in ("breaker_live", "breaker_dryrun"):
    b = d.get(n) or {}
    print("%s: %s" % (n, "TRIP" if b.get("tripped") else "normal"))
print("siklus akhir: %s, %s temuan" % (lr.get("at", "-"), lr.get("findings", "-")))
print("blokir IP aktif: %d" % len(d.get("active_ip_blocks") or []))
akt = [a for a in (d.get("recent_actions") or []) if (waktu(a.get("at")) or batas) >= batas]
print("aksi %d jam terakhir: %d" % (jam, len(akt)))
for a in akt:
    print("  %s %s %s %s/%s %s" % (a["at"], a["tier"], a["kind"], a["status"], a["ns"], a["target"]))
' > "$D/bodyguard-status.txt" 2>&1
  rapikan "$D/bodyguard-status.txt"
fi

# ------------------------------------------------------------------ keadaan langsung saat ini
python3 - "$D/status-sekarang.txt" <<'PY'
import os, sys, glob, re, subprocess, datetime, time
jam = int(os.environ.get("SOC_JAM", "6")); now = datetime.datetime.now(); batas = now - datetime.timedelta(hours=jam)
out = ["Keadaan server saat data disalin: %s (lebih baru daripada cek-all.txt; pakai ini bila berbeda)" % now.strftime("%Y-%m-%d %H:%M"), ""]
out.append("IP kantor/admin saat ini (bukan pelaku): %s" % (os.environ.get("IP_KANTOR") or "(kosong)"))
out.append(""); out.append("Timer/layanan:")
for u in ("bodyguard-scan.timer", "persistence-killer.timer", "cf-guard.timer", "cf-guard-poll.service",
          "bodyguard-gatekeeper.service", "soc_ir.timer"):
    st = subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True).stdout.strip() or "?"
    out.append("  %-30s %s" % (u, st))
out.append(""); out.append("Hasil terakhir tiap modul (rc 0 = bersih, rc 1 = ada temuan yang sudah dikirim modulnya, "
           "rc 2 atau lebih = skripnya sendiri galat). rc 1 BUKAN berarti modul rusak:")
for n in ("web-integrity", "db-integrity", "persistence", "backup-verify", "cek-semua"):
    logs = sorted(glob.glob("/var/log/audit-run/%s-*.log" % n), key=os.path.getmtime)
    rc = open("/var/lib/audit-run/%s.rc" % n).read().strip() if os.path.exists("/var/lib/audit-run/%s.rc" % n) else "-"
    t = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(logs[-1]))) if logs else "belum pernah"
    out.append("  %-14s terakhir %s  rc=%s" % (n, t, rc))
out.append(""); out.append("Galat fatal PHP %d jam terakhir per situs (log galat Nginx):" % jam)
pola = re.compile(r"PHP Fatal|PHP Parse error|flock\(\)|Permission denied")
for f in sorted(glob.glob("/var/log/nginx/*_error.log")):
    n = 0
    try:
        with open(f, errors="replace") as fh:
            for ln in fh:
                if not pola.search(ln):
                    continue
                try:
                    t = datetime.datetime.strptime(ln[:19], "%Y/%m/%d %H:%M:%S")
                except ValueError:
                    continue
                if t >= batas:
                    n += 1
    except OSError:
        continue
    if n:
        out.append("  %-45s %d" % (os.path.basename(f), n))
if not out[-1].startswith("  "):
    out.append("  (tidak ada)")
out.append(""); out.append("Poll Telegram cf-guard %d jam terakhir:" % jam)
gagal = 0
try:
    for ln in open("/var/log/cf-guard.log", errors="replace"):
        if "poll:" in ln:
            try:
                if datetime.datetime.strptime(ln[:19], "%Y-%m-%d %H:%M:%S") >= batas:
                    gagal += 1
            except ValueError:
                pass
except OSError:
    pass
out.append("  gagal %d kali (bot bertanya ke Telegram terus-menerus; beberapa kali gagal per hari itu wajar, "
           "masalah bila puluhan kali atau cf-guard-poll tidak active)" % gagal)
open(sys.argv[1], "w").write("\n".join(out) + "\n")
PY
rapikan "$D/status-sekarang.txt"

cp1 "$(ls -t /var/log/soc_ir/laporan-*.txt 2>/dev/null | head -1)" laporan-sebelumnya.txt
exit 0
