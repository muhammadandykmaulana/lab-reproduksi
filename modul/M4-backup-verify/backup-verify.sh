#!/usr/bin/env bash
# backup-verify.sh - Modul M4: memastikan backup benar-benar BISA DIPAKAI, bukan sekadar ada.
# v2: dump PostgreSQL dikenali; izin berkas backup dirapikan otomatis ke 600; uji pulih hanya memakai dump MariaDB yang utuh
# v3 (7 Des 2026): dump pg_dumpall ("cluster dump", mis. supabase_pg) dikenali sebagai PostgreSQL; uji pulih melewati
#     dump yang memuat CREATE DATABASE/USE/GRANT/SET GLOBAL lalu memakai dump berikutnya; FAIL "backup basi" untuk
#     database yang sudah tidak ada atau masuk SKIP_DBS diberi penjelasan dan cara menyelesaikannya.
# v4 (29 Des 2026): batas umur backup tingkat 1 menjadi 24 jam, sama dengan batas RPO di skripsi (sebelumnya 30), sehingga
#     situs yang gagal dibackup malam ini langsung ketahuan. Zip VPS tetap 30 jam (MAX_JAM_VPS). Folder dari lingkungan
#     didahulukan atas /etc/web-integrity.env, supaya skenario S4 tidak pernah membaca folder backup asli.
# Rancangan: Skripsi Bab III bagian D.8 dan Gambar 3.3 (verifikasi sebelum pengiriman dan rotasi).
# Pemeriksaan per kelompok berkas (nama tanpa tanggal, mis. "jurnal-web.zip", "wp_utama.sql.gz"):
#   umur berkas terbaru < MAX_JAM (24; zip VPS MAX_JAM_VPS, 30); keutuhan (gzip -t, tar -tzf, unzip -tq, penutup "Dump completed" pada dump SQL);
#   rasio ukuran terhadap rata-rata 7 backup sebelumnya (< 50% = mencurigakan); izin berkas; ruang disk partisi (>= 90%).
# Pakai (root):
#   backup-verify.sh                    verifikasi harian
#   backup-verify.sh --restore-test     + pulihkan dump SQL terbaru ke database sementara zz_restore_test_PID,
#                                         hitung tabel, catat waktu (RTO tingkat 1), lalu hapus database sementara itu
#   RESTORE_DUMP=/path/x.sql.gz backup-verify.sh --restore-test    pilih dump tertentu
#   backup-verify.sh --berkas F         periksa satu berkas saja (dipakai backup_vps.py sebelum mengirim zip VPS)
#   backup-verify.sh --lolos-hari-ini   kode 0 bila verifikasi harian hari ini PASS (syarat rclone dan rotasi)
#   backup-verify.sh --penuh            seperti harian, tetapi SEMUA zip diuji CRC penuh (jadwal mingguan)
# Zip lebih besar dari BV_BESAR_GB (bawaan 5) pada verifikasi harian hanya dicek daftar isinya (unzip -l, beberapa
# detik); uji CRC penuh (unzip -t) dilakukan oleh --penuh, mis. cron Jumat 19:30. --berkas selalu uji penuh.
# Bila verifikasi harian tanpa FAIL, dibuat penanda $STATE_DIR/lolos-YYYY-MM-DD. Pengiriman ke tingkat 2/3
# dan rotasi oleh cek-disk.py hanya berjalan bila penanda hari ini ada (Gambar 3.3).
# Folder: BACKUP_WEB_DIR (bawaan /var/opt/BACKUP/web), BACKUP_DB_DIR (/var/opt/BACKUP/DB), BACKUP_VPS_DIR (/var/opt/BACKUP/vps)
# Semua dibaca dari /etc/web-integrity.env, jadi lokasi backup VPS yang lain cukup diisi di sana, mis. BACKUP_VPS_DIR=/home/USER/backup-vps.
# Urutan yang dipakai: variabel lingkungan, lalu /etc/web-integrity.env, lalu nilai bawaan.
# BV_LEWATI="pola1 pola2" (opsional): kelompok berkas yang sengaja tidak diperiksa (glob nama tanpa tanggal),
#   mis. BV_LEWATI="tele.*-web.zip" untuk situs yang memang tidak dibackup harian. Dicetak sebagai [INFO].
#   Backup database salinan uji (uji_*) dan sisa uji pulih (zz_restore_test_*) selalu dilewati: salinan bisa dihapus
#   kapan saja, jadi backup lamanya tidak boleh membuat verifikasi gagal.
# Keluaran [ OK ]/[WARN]/[FAIL]; kode keluar 1 bila ada FAIL. Kirim ke Telegram lewat notify-run.sh.
set -uo pipefail
export LC_ALL=C
_WD=${BACKUP_WEB_DIR:-}; _DD=${BACKUP_DB_DIR:-}; _VD=${BACKUP_VPS_DIR:-}; _SD=${BV_STATE_DIR:-}; _MJ=${MAX_JAM:-}; _MV=${MAX_JAM_VPS:-}
[ -f /etc/web-integrity.env ] && . /etc/web-integrity.env
WEB=${_WD:-${BACKUP_WEB_DIR:-/var/opt/BACKUP/web}}
DB=${_DD:-${BACKUP_DB_DIR:-/var/opt/BACKUP/DB}}
VPS=${_VD:-${BACKUP_VPS_DIR:-/var/opt/BACKUP/vps}}
STATE_DIR=${_SD:-${BV_STATE_DIR:-/var/lib/backup-verify}}
MAX_JAM=${_MJ:-${MAX_JAM:-24}}
MAX_JAM_VPS=${_MV:-${MAX_JAM_VPS:-30}}   # zip VPS dibuat 02:30, jadi umurnya sudah hampir 24 jam saat diperiksa sesudah backup 00:10
RESTORE=0
PENUH=${BV_PENUH:-0}
BESAR=$(( ${BV_BESAR_GB:-5} * 1073741824 ))
case "${1:-}" in
  --restore-test) RESTORE=1;;
  --penuh) PENUH=1;;
  --lolos-hari-ini) [ -e "$STATE_DIR/lolos-$(date +%F)" ]; exit $?;;
  --berkas) f=${2:?berkas}; [ -f "$f" ] || { echo "[FAIL] $f tidak ada"; exit 1; }
            BERKAS_MODE=1;;
  "") ;;
  *) echo "opsi tidak dikenal: $1"; exit 2;;
esac
NF=0; NW=0
ok()   { echo "[ OK ] $*"; }
warn() { echo "[WARN] $*"; NW=$((NW+1)); }
fail() { echo "[FAIL] $*"; NF=$((NF+1)); }
human() { numfmt --to=iec --suffix=B "$1" 2>/dev/null || echo "${1}B"; }

# grep -q / head menutup pipa lebih awal; dengan pipefail, zcat yang terputus (SIGPIPE, kode 141) membuat seluruh
# pipa dianggap gagal walaupun polanya KETEMU. Fungsi ini membaca awal berkas tanpa jebakan itu.
awal_cocok() {  # $1 berkas .gz, $2 jumlah byte awal, $3 pola grep -E (tidak peka huruf)
  local isi
  isi=$(set +o pipefail; zcat -- "$1" 2>/dev/null | head -c "$2")
  grep -qiE -- "$3" <<< "$isi"
}

baris_bahaya() {  # $1 dump .sql.gz; cetak baris pertama yang bisa menimpa database lain (kosong = aman dipulihkan)
  (set +o pipefail; zcat -- "$1" 2>/dev/null | grep -m1 -iE '^(CREATE DATABASE|USE `|GRANT |SET GLOBAL)')
}

DAFTAR_DB=""   # diisi sekali, hanya bila ada backup database yang basi
saran_basi() {  # $1 kelompok (mis. nama_db.sql.gz), $2 berkas terbaru; cetak penjelasan untuk backup database yang basi
  local nm=${1%.sql.gz} pola my
  [ "$1" != "$nm" ] || return 0
  awal_cocok "$2" 4000 'PostgreSQL database (cluster )?dump' && return 0      # dump PostgreSQL: bukan database MariaDB
  set -f; for pola in ${SKIP_DBS:-}; do case "$nm" in $pola) set +f
    echo ". Database $nm masuk SKIP_DBS di /etc/web-integrity.env, jadi memang tidak dibackup lagi; arsipkan backup lamanya ke luar $DB atau isi BV_LEWATI=\"$1\""; return 0;; esac; done; set +f
  if [ -z "$DAFTAR_DB" ]; then
    my=$(command -v mariadb || command -v mysql) || return 0
    DAFTAR_DB=$("$my" -N -B -e "SHOW DATABASES" 2>/dev/null) || DAFTAR_DB=""
    [ -n "$DAFTAR_DB" ] || { DAFTAR_DB="-"; return 0; }
  fi
  [ "$DAFTAR_DB" = "-" ] && return 0
  grep -qxF -- "$nm" <<< "$DAFTAR_DB" && return 0
  echo ". Database $nm sudah tidak ada di MariaDB; bila memang sengaja dihapus, arsipkan backup terakhirnya ke luar $DB supaya verifikasi dan rotasi jalan lagi"
}

cek_isi() {  # $1 = berkas; cetak alasan bila rusak, kode 0 bila utuh
  case "$1" in
    *.sql.gz) gzip -t "$1" 2>/dev/null || { echo "gzip rusak"; return 1; }
              zcat "$1" 2>/dev/null | tail -c 400 | grep -qE 'Dump completed|PostgreSQL database (cluster )?dump complete' || { echo "dump terpotong atau kosong (tidak ada baris penutup)"; return 1; };;
    *.tar.gz|*.tgz) tar -tzf "$1" >/dev/null 2>&1 || { echo "tar.gz rusak"; return 1; };;
    *.gz)     gzip -t "$1" 2>/dev/null || { echo "gzip rusak"; return 1; };;
    *.zip)    if [ "$PENUH" != 1 ] && [ -z "${BERKAS_MODE:-}" ] && [ "$(stat -c %s "$1")" -gt "$BESAR" ]; then
                n=$(unzip -l "$1" 2>/dev/null | tail -1 | awk '{print $2}')
                [ "${n:-0}" -gt 0 ] 2>/dev/null || { echo "zip rusak (daftar isi tidak terbaca)"; return 1; }
                echo "daftar isi terbaca ($n berkas), uji penuh tiap Jumat (--penuh)"; return 0
              fi
              unzip -tq "$1" >/dev/null 2>&1 || { echo "zip rusak (unzip -t gagal)"; return 1; };;
    *.sql)    tail -c 400 "$1" | grep -qE 'Dump completed|PostgreSQL database (cluster )?dump complete' || { echo "tidak ada penutup 'Dump completed'"; return 1; };;
  esac
  return 0
}

if [ "${BERKAS_MODE:-0}" = 1 ]; then
  if alasan=$(cek_isi "$f"); then
    sz=$(stat -c %s "$f"); [ "$sz" -gt 1024 ] || { fail "$(basename "$f") hanya ${sz} byte"; exit 1; }
    ok "$(basename "$f") $(human "$sz") utuh"; exit 0
  fi
  fail "$(basename "$f") $alasan"; exit 1
fi
echo "== backup-verify $(hostname) $(date '+%F %T'), batas umur ${MAX_JAM} jam (zip VPS ${MAX_JAM_VPS} jam) =="
for dir in "$WEB" "$DB" "$VPS"; do
  [ -d "$dir" ] || { [ "$dir" = "$VPS" ] || warn "folder backup $dir tidak ada"; continue; }
  echo "-- $dir"
  batas=$MAX_JAM; [ "$dir" = "$VPS" ] && batas=$MAX_JAM_VPS
  nb=$(find "$dir" -maxdepth 1 -type f -perm /077 | wc -l); [ "$nb" -gt 0 ] && find "$dir" -maxdepth 1 -type f -perm /077 -exec chmod 600 {} + && echo "[INFO] izin $nb berkas di $dir dirapikan jadi 600 (hanya root)"
  # kelompok = nama berkas tanpa awalan tanggal YYYY_MM_DD- / YYYY-MM-DD-
  find "$dir" -maxdepth 1 -type f \( -name '*.zip' -o -name '*.gz' -o -name '*.tgz' -o -name '*.sql' \) ! -name '*.partial' -printf '%T@\t%s\t%m\t%p\n' \
    | awk -F'\t' '{ n=$4; sub(/.*\//,"",n); g=n; sub(/^[0-9]{4}[_-][0-9]{2}[_-][0-9]{2}[-_]/,"",g); print g"\t"$0 }' \
    | sort -t$'\t' -k1,1 -k2,2nr > /run/bv.$$ 2>/dev/null || { warn "tidak bisa membaca $dir"; continue; }
  [ -s /run/bv.$$ ] || { if [ "$dir" = "$VPS" ]; then echo "[INFO] $dir kosong (backup VPS tingkat 2 belum dipakai)"; else warn "$dir kosong (belum ada backup)"; fi; continue; }
  for g in $(cut -f1 /run/bv.$$ | sort -u); do
    case "$g" in uji_*|zz_restore_test_*) continue;; esac          # salinan uji dan sisa uji pulih
    lewat=""; set -f; for pola in ${BV_LEWATI:-}; do case "$g" in $pola) lewat=1;; esac; done; set +f
    [ -n "$lewat" ] && { echo "[INFO] $g dilewati (BV_LEWATI)"; continue; }
    mapfile -t baris < <(awk -F'\t' -v g="$g" '$1==g' /run/bv.$$)
    IFS=$'\t' read -r _ t sz mode f <<< "${baris[0]}"
    umur=$(( ( $(date +%s) - ${t%.*} ) / 3600 ))
    masalah=""
    if [ "$umur" -ge "$batas" ]; then
      saran=""; [ "$dir" = "$DB" ] && saran=$(saran_basi "$g" "$f")
      fail "$g: backup terbaru sudah ${umur} jam, lewat batas ${batas} jam ($(basename "$f"))$saran"; masalah=1
    fi
    alasan=$(cek_isi "$f") || { fail "$(basename "$f"): $alasan"; masalah=1; }
    # rasio ukuran terhadap rata-rata hingga 7 backup sebelumnya
    if [ "${#baris[@]}" -gt 1 ]; then
      rata=$(printf '%s\n' "${baris[@]:1:7}" | awk -F'\t' '{s+=$3; n++} END{if(n) printf "%d", s/n; else print 0}')
      if [ "$rata" -gt 0 ] && [ $(( sz * 100 / rata )) -lt 50 ]; then
        warn "$g: ukuran $(human "$sz") hanya $(( sz * 100 / rata ))% dari rata-rata $(human "$rata"), periksa apakah isinya hilang"; masalah=1
      fi
    fi
    case "$mode" in *[1-7]) warn "$g: $(basename "$f") bisa dibaca pengguna lain (izin $mode, seharusnya 600 atau 640)"; masalah=1;; esac
    [ -z "$masalah" ] && ok "$g: $(basename "$f") $(human "$sz"), ${umur} jam, ${alasan:-utuh}"
  done
  rm -f /run/bv.$$
  pakai=$(df -P "$dir" | awk 'NR==2{gsub("%","",$5); print $5}')
  [ "${pakai:-0}" -ge 90 ] && warn "partisi $dir terpakai ${pakai}% (>= 90%)"
done

if [ "$RESTORE" -eq 1 ]; then
  echo "-- uji pulih tingkat 1 (restore drill)"
  MYSQL=$(command -v mariadb || command -v mysql) || { fail "klien mariadb/mysql tidak ada, uji pulih dilewati"; MYSQL=""; }
  # dump MariaDB utuh terbaru; dump PostgreSQL dan salinan uji dilewati
  # pg_dumpall menulis "PostgreSQL database cluster dump" di awal; dump yang bisa menimpa database lain dilewati (pakai berikutnya)
  dump=${RESTORE_DUMP:-$(for d in $(ls -t "$DB"/*.sql.gz 2>/dev/null); do
    case "$(basename "$d")" in *-uji_*|*-zz_restore_test_*) continue;; esac
    awal_cocok "$d" 4000 'PostgreSQL database (cluster )?dump' && continue
    cek_isi "$d" >/dev/null || continue
    [ -n "$(baris_bahaya "$d")" ] && { echo "[INFO] $(basename "$d") dilewati: memuat CREATE DATABASE/USE/GRANT/SET GLOBAL" >&2; continue; }
    echo "$d"; break; done)}
  if [ -n "$MYSQL" ] && [ -n "$dump" ] && [ -f "$dump" ]; then
    if [ -n "${RESTORE_DUMP:-}" ] && [ -n "$(baris_bahaya "$dump")" ]; then
      fail "$(basename "$dump") memuat CREATE DATABASE/USE/GRANT/SET GLOBAL, sengaja tidak dipulihkan supaya database asli tidak tertimpa"
    else
      TMPDB="zz_restore_test_$$"
      trap '"$MYSQL" -e "DROP DATABASE IF EXISTS \`'"$TMPDB"'\`" 2>/dev/null' EXIT INT TERM
      mulai=$(date +%s.%N)
      errf=$(mktemp)
      if "$MYSQL" -e "CREATE DATABASE \`$TMPDB\`" && zcat "$dump" | "$MYSQL" "$TMPDB" 2> "$errf"; then
        selesai=$(date +%s.%N)
        n=$("$MYSQL" -N -B -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$TMPDB'")
        dtk=$(awk -v a="$mulai" -v b="$selesai" 'BEGIN{printf "%.1f", b-a}')
        if [ "${n:-0}" -gt 0 ]; then ok "uji pulih $(basename "$dump"): $n tabel dalam ${dtk} detik (RTO tingkat 1)"
        else fail "uji pulih $(basename "$dump") selesai, tetapi tidak ada tabel (dump kosong?)"; fi
      else
        fail "uji pulih $(basename "$dump") gagal: $(head -c 300 "$errf" | tr '\n' ' ')"
      fi
      rm -f "$errf"
      "$MYSQL" -e "DROP DATABASE IF EXISTS \`$TMPDB\`"; trap - EXIT INT TERM
    fi
  elif [ -n "$MYSQL" ]; then fail "tidak ada dump .sql.gz di $DB untuk uji pulih"; fi
fi

echo
echo "Ringkasan: FAIL=$NF WARN=$NW"
if [ "$RESTORE" -eq 0 ]; then
  mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"
  if [ "$NF" -eq 0 ]; then date '+%F %T' > "$STATE_DIR/lolos-$(date +%F)"; echo "Verifikasi lolos: backup boleh dikirim ke luar server dan dirotasi."
  else rm -f "$STATE_DIR/lolos-$(date +%F)"; echo "Ada yang gagal: pengiriman ke luar server dan rotasi ditahan dulu."; fi
  find "$STATE_DIR" -name 'lolos-*' -mtime +30 -delete 2>/dev/null
fi
exit $([ "$NF" -gt 0 ] && echo 1 || echo 0)
