#!/usr/bin/env bash
# cek-kesiapan.sh - periksa SEMUA bagian lab sekali jalan sebelum masa uji, lalu tulis satu laporan.
# HANYA MEMBACA: tidak memblokir, tidak mengunci berkas, tidak mengirim Telegram, tidak mencetak token.
# Pakai:  sudo bash cek-kesiapan.sh            (laporan: /root/kesiapan-<waktu>.txt, mode 600)
#         sudo bash cek-kesiapan.sh --cepat    (lewati uji konfigurasi K1-K11)
# Isi laporan:
#   1. status lab dan placeholder yang belum diisi
#   2. timer/layanan dan baris cron yang skripnya tidak ada
#   3. hasil terakhir setiap modul (dari log notify-run): rc dan baris WARN/FAIL
#   4. SOC-IR: selftest bg-root dan bodyguard, temuan akun/log/integritas, status
#   5. galat systemd 24 jam terakhir untuk layanan lab
#   6. uji-skripsi.py --selftest dan uji konfigurasi K1-K11
#   7. cek-all.sh -q (hanya WARN/FAIL)
#   RINGKASAN di akhir: daftar bagian yang perlu dibereskan.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "jalankan dengan sudo"; exit 1; }
T=${TOOLS:-/var/opt/script/tools}
TS=$(date +%Y%m%d-%H%M)
OUT=/root/kesiapan-$TS.txt
CEPAT=0; [ "${1:-}" = "--cepat" ] && CEPAT=1
MASALAH=()
umask 077
exec > >(tee "$OUT") 2>&1

judul() { printf '\n==================== %s ====================\n' "$*"; }
masalah() { MASALAH+=("$*"); echo "  >> PERLU DICEK: $*"; }
batas() { timeout "$@"; }     # setiap pemeriksaan dibatasi waktunya supaya laporan tidak macet

echo "Laporan kesiapan lab - $(hostname) - $(date '+%F %T')"

# ------------------------------------------------------------------ 1
judul "1. Status lab dan placeholder"
[ -f "$T/skripsi-lab/lab.sh" ] && batas 60 bash "$T/skripsi-lab/lab.sh" status 2>&1 | sed 's/^/  /'
for f in /etc/bodyguard/*.conf /etc/bodyguard/*.env /etc/web-integrity.env /etc/cek-disk.env; do
  [ -f "$f" ] || continue
  n=$(grep -cE 'SESUAIKAN|GANTI_|<ISI' "$f" 2>/dev/null || true)
  [ "${n:-0}" -gt 0 ] && masalah "$f masih berisi $n placeholder (SESUAIKAN/GANTI_/<ISI)"
  m=$(stat -c '%U:%G %a' "$f"); echo "  $f  $m"
done
echo "  (isi berkas env tidak dicetak)"

# ------------------------------------------------------------------ 2
judul "2. Timer, layanan, dan cron"
for u in persistence-killer.timer bodyguard-scan.timer cf-guard.timer cf-guard-poll.service \
         bodyguard-gatekeeper.service soc_ir.timer nginx.service mariadb.service; do
  s=$(systemctl is-active "$u" 2>/dev/null); e=$(systemctl is-enabled "$u" 2>/dev/null)
  printf '  %-30s %-10s %s\n' "$u" "${s:-?}" "${e:-?}"
  case "$u" in
    nginx.service|mariadb.service|persistence-killer.timer|bodyguard-scan.timer|cf-guard-poll.service)
      [ "$s" = active ] || masalah "$u tidak aktif ($s)";;
  esac
done
for f in /etc/cron.d/*; do
  [ -f "$f" ] || continue
  grep -vE '^\s*(#|$|[A-Z_]+=)' "$f" | while read -r line; do
    for w in $line; do
      case "$w" in
        /*.sh|/*.py|\$T/*)
          p=${w//\$T/$T}
          [ -e "$p" ] || echo "  >> PERLU DICEK: $(basename "$f"): skrip tidak ada: $p";;
      esac
    done
  done
done | sort -u | tee /tmp/kesiapan-cron.$$
while read -r l; do MASALAH+=("${l#  >> PERLU DICEK: }"); done < /tmp/kesiapan-cron.$$; rm -f /tmp/kesiapan-cron.$$
grep -rlE 'penjaga\.sh|(^|[^-])bukti\.py|collect3|kumpul-bukti\.sh|--panen|/var/lib/penjaga' /etc/crontab /etc/cron.d \
  /etc/systemd/system /etc/bodyguard 2>/dev/null | while read -r f; do echo "  >> nama lama masih dipakai di $f"; done

# ------------------------------------------------------------------ 3
judul "3. Hasil terakhir setiap modul (log notify-run)"
for n in web-integrity db-integrity persistence backup-verify backup-restore cek-semua webscan-wp; do
  l=$(ls -t /var/log/audit-run/$n-*.log 2>/dev/null | head -1)
  [ -n "$l" ] || { printf '  %-15s belum pernah jalan\n' "$n"; continue; }
  rc=$(cat /var/lib/audit-run/$n.rc 2>/dev/null || echo -)
  umur=$(( ( $(date +%s) - $(stat -c %Y "$l") ) / 3600 ))
  w=$(grep -cE '\[WARN\]' "$l" || true); fl=$(grep -cE '\[FAIL\]' "$l" || true)
  printf '  %-15s %s jam lalu  rc=%s  WARN=%s FAIL=%s\n' "$n" "$umur" "$rc" "$w" "$fl"
  grep -E '\[(WARN|FAIL)\]' "$l" | head -15 | cut -c1-200 | sed 's/^/      /'
  [ "$fl" -gt 0 ] && masalah "$n: $fl FAIL di run terakhir"
  case "$n" in web-integrity|db-integrity|persistence) [ "$umur" -gt 3 ] && masalah "$n tidak jalan $umur jam";; esac
done

# ------------------------------------------------------------------ 4
judul "4. SOC-IR (Bodyguard)"
if [ -x /usr/local/sbin/bg-root ]; then
  r=$(batas 60 /usr/local/sbin/bg-root selftest 2>&1)
  echo "$r" | grep -q '"ok": true' && echo "  bg-root selftest: ok" || { echo "$r" | cut -c1-400 | sed 's/^/  /'; masalah "bg-root selftest tidak ok"; }
fi
if [ -x /opt/bodyguard/bin/bodyguard ]; then
  r=$(batas 120 sudo -u guard /opt/bodyguard/bin/bodyguard selftest 2>&1)
  echo "$r" | grep -vE '^\[OK' | cut -c1-220 | sed 's/^/  /'
  n=$(echo "$r" | grep -c '^\[FAIL' || true); [ "$n" -gt 0 ] && masalah "bodyguard selftest: $n FAIL"
  echo "  -- temuan akun/log/integritas (tanpa pindai folder):"
  batas 300 sudo -u guard /opt/bodyguard/bin/bodyguard scan --only accounts,accesslog,integrity 2>&1 \
    | python3 -c '
import sys, json, collections
c = collections.Counter(); jml = None
for ln in sys.stdin:
    if ln.startswith("{"):
        d = json.loads(ln); c[(d["kind"], d["severity"])] += 1
    elif ln.startswith("#"):
        print("  " + ln.strip())
for (k, s), n in c.most_common(): print("     %3d  %-28s %s" % (n, k, s))
'
  echo "  -- temuan berkas dari pindai terakhir (cache):"
  sudo -u guard python3 -I - <<'PY'
import sqlite3, json, collections
try:
    c = sqlite3.connect('file:/var/lib/bodyguard/state.db?mode=ro', uri=True)
    k = collections.Counter()
    contoh = {}
    for p, v in c.execute("select path, verdict from file_cache where verdict != 'clean'"):
        d = json.loads(v); key = (d['kind'], ','.join(d.get('rules', [])))
        k[key] += 1; contoh.setdefault(key, p.decode() if isinstance(p, bytes) else p)
    if not k: print("     0 (bersih)")
    for key, n in k.most_common(10): print("     %3d  %s %s  contoh: %s" % (n, key[0], key[1], contoh[key][-90:]))
except Exception as e:
    print("     tidak bisa dibaca: %s" % e)
PY
  batas 60 sudo -u guard /opt/bodyguard/bin/bodyguard status 2>&1 | sed -n '1,7p' | sed 's/^/  /'
  sudo -u guard /opt/bodyguard/bin/bodyguard status 2>&1 | grep -q 'TRIP' && masalah "breaker SOC-IR sedang TRIP"
fi

# ------------------------------------------------------------------ 5
judul "5. Galat systemd 24 jam terakhir"
for u in persistence-killer bodyguard-scan bodyguard-gatekeeper cf-guard cf-guard-poll soc_ir; do
  n=$(journalctl -u "$u" --since -24h -p err --no-pager -q 2>/dev/null | grep -c . || true)
  f=$(journalctl -u "$u" --since -24h --no-pager -q 2>/dev/null | grep -cE 'Failed with result|Traceback' || true)
  printf '  %-22s error=%s gagal=%s\n' "$u" "$n" "$f"
  [ "$f" -gt 0 ] && { masalah "$u: $f kali gagal/Traceback dalam 24 jam";
    journalctl -u "$u" --since -24h --no-pager -q 2>/dev/null | grep -E 'Error|Traceback|rror:' | tail -3 | cut -c1-200 | sed 's/^/      /'; }
done

# ------------------------------------------------------------------ 6
judul "6. Alat uji"
U=$T/uji-skripsi.py
if [ -f "$U" ]; then
  batas 120 python3 "$U" --selftest 2>&1 | tail -3 | sed 's/^/  /'
  if [ "$CEPAT" = 0 ]; then
    for k in K1 K2 K3 K4 K5 K6 K7 K8 K9 K10 K11; do
      o=$(batas 300 python3 "$U" "$k" </dev/null 2>&1)
      r=$(echo "$o" | grep -E '^\s*-> ' | tail -1)
      echo "  ${r#*-> }" | cut -c1-120
      echo "$o" | grep -E '\[(WARN|FAIL)\]' | head -8 | cut -c1-200 | sed 's/^/      /'
      echo "$r" | grep -qE 'FAIL=[1-9]' && masalah "uji konfigurasi $k: $(echo "${r#*-> }" | cut -d'|' -f1)"
      [ -z "$r" ] && { echo "$o" | tail -3 | sed 's/^/      /'; masalah "uji konfigurasi $k tidak selesai"; }
    done
    echo "  (rincian tiap K tersimpan sebagai berkas bukti alat uji)"
  else
    echo "  K1-K11 dilewati (--cepat)"
  fi
fi

# ------------------------------------------------------------------ 7
judul "7. cek-all (hanya WARN/FAIL)"
if [ -f "$T/cek-all.sh" ]; then
  o=$(batas 900 bash "$T/cek-all.sh" -q 2>&1)
  echo "$o" | tail -40 | sed 's/^/  /'
  n=$(echo "$o" | sed -nE 's/.*RINGKASAN:.*FAIL=([0-9]+).*/\1/p' | tail -1)
  [ "${n:-0}" -gt 0 ] && masalah "cek-all: $n FAIL (lihat bagian 7)"
  echo "$o" | grep -E '\[FAIL\]' | head -5 | cut -c1-160 | while read -r l; do echo "      $l"; done
fi

# ------------------------------------------------------------------ ringkasan
judul "RINGKASAN"
if [ ${#MASALAH[@]} -eq 0 ]; then
  echo "  Tidak ada yang perlu dibereskan dari pemeriksaan otomatis."
else
  i=0; for m in "${MASALAH[@]}"; do i=$((i+1)); echo "  $i. $m"; done
fi
echo; echo "Laporan lengkap: $OUT"
