#!/usr/bin/env bash
# L3-trigger-ojs.sh - lapisan L3: aturan trigger pada database OJS (Bab III subbab L3, Lampiran 4).
#   Aturan 1  akun baru tertahan disabled          -> trigger lama p_setdisable_newuser (BEFORE UPDATE), isinya tidak diubah
#   Aturan 2  INSERT akun palsu ditolak            -> trigger baru l3_tolak_akun_palsu (BEFORE INSERT pada users)
#   Aturan 3  penambahan peran admin dicatat       -> trigger baru l3_audit_peran (AFTER INSERT pada user_user_groups)
#                                                     ke tabel l3_audit_log
# Isi trigger lama tidak diubah. Pemilik (DEFINER) trigger = akun aplikasi OJS yang tertulis di config.inc.php
# situsnya (bisa diganti: L3_DEFINER=akun@host). Tidak mencetak password.
#   bash L3-trigger-ojs.sh [cek] [DB]       hanya membaca: trigger yang ada, isi aturan 1, akun palsu yang sudah ada
#   bash L3-trigger-ojs.sh uji DB           pasang + tes di database SALINAN dulu (misalnya uji_jurnalst_ojs)
#   bash L3-trigger-ojs.sh pasang           pasang + tes di database OJS asli (OJS_DB, harus ketik YA)
#   bash L3-trigger-ojs.sh cek-trigger [DB] tes trigger saja (di dalam transaksi yang dibatalkan, tidak meninggalkan data)
#   bash L3-trigger-ojs.sh log [DB]         20 catatan terakhir penambahan peran admin
#   bash L3-trigger-ojs.sh batal [DB]       lepas trigger L3 baru (aturan 2, 3, 4); tabel log dan isinya tetap ada
#   bash L3-trigger-ojs.sh definer [DB] [AKUN@HOST]
#                                           pindahkan pemilik (DEFINER) semua trigger ke akun aplikasi OJS
#                                           (atau AKUN@HOST), isi trigger tidak diubah.
#                                           Cadangan + perintah batal di /root/trigger-l3/. DB asli harus ketik YA.
#   bash L3-trigger-ojs.sh tahan DB         aturan 4 (opsional): semua akun baru langsung disabled sejak dibuat
#                                           (trigger l3_tahan_akun_baru, BEFORE INSERT). DB asli harus ketik YA.
#   bash L3-trigger-ojs.sh lepas-tahan DB   lepas aturan 4
# DB bawaan = OJS_DB di /etc/web-integrity.env. Berkas kerja: /root/trigger-l3/ (root 700).
set -uo pipefail
export LC_ALL=C
[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root (sudo)."; exit 1; }
DIR=/root/trigger-l3; mkdir -p "$DIR"; chmod 700 "$DIR"; umask 077
TS=$(date +%F-%H%M%S)
ENV=${ENV_WI:-/etc/web-integrity.env}
OJS_DB=$(sed -n -E 's/^[[:space:]]*(export[[:space:]]+)?OJS_DB="?([^"]*)"?[[:space:]]*$/\2/p' "$ENV" 2>/dev/null | tail -1)
PENANDA_SUREL='%.internal'            # ciri akun palsu (susupan) pada insiden (Bab I)
PENANDA_NAMA='^(wpsvc|svc_)'
PESAN='L3: akun palsu ditolak'
DEFINER_BAWAAN='root@localhost'      # cadangan bila akun aplikasi OJS tidak ditemukan di config.inc.php
ALASAN_TAHAN='Menunggu verifikasi'   # alasan aturan 4, tampil ke pengguna saat login (Bab III L3)

q() { mysql -N -B -r -e "$1"; }
qd() { mysql -N -B -r "$1" -e "$2"; }

pilih_db() {  # $1 = DB dari argumen (boleh kosong)
  DB=${1:-$OJS_DB}
  [ -n "$DB" ] || { echo "OJS_DB belum diisi di $ENV dan DB tidak disebut. Contoh: bash $0 cek jurnalst_ojs"; exit 1; }
  [[ $DB =~ ^[A-Za-z0-9_]+$ ]] || { echo "Nama DB tidak valid: $DB"; exit 1; }
  [ "$(q "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='$DB'")" = 1 ] || { echo "Database '$DB' tidak ada."; exit 1; }
  local t
  for t in users user_user_groups user_groups; do
    [ "$(q "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='$DB' AND TABLE_NAME='$t'")" = 1 ] \
      || { echo "Tabel $t tidak ada di '$DB'. Ini bukan database OJS 3.x?"; exit 1; }
  done
  tentukan_definer
}

sql_pasang() {
  cat <<SQL
CREATE TABLE IF NOT EXISTS l3_audit_log (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  waktu DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  user_id BIGINT NOT NULL,
  user_group_id BIGINT NOT NULL,
  role_id BIGINT NOT NULL,
  context_id BIGINT NULL,
  pelaku VARCHAR(190) NOT NULL,
  KEY (waktu)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
DROP TRIGGER IF EXISTS l3_tolak_penanda;
DROP TRIGGER IF EXISTS l3_tolak_akun_palsu;
DROP TRIGGER IF EXISTS l3_audit_peran;
DELIMITER //
CREATE DEFINER=\`$DU\`@\`$DH\` TRIGGER l3_tolak_akun_palsu BEFORE INSERT ON users FOR EACH ROW
BEGIN
  IF NEW.email LIKE '$PENANDA_SUREL' OR NEW.username REGEXP '$PENANDA_NAMA' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = '$PESAN';
  END IF;
END//
CREATE DEFINER=\`$DU\`@\`$DH\` TRIGGER l3_audit_peran AFTER INSERT ON user_user_groups FOR EACH ROW
BEGIN
  INSERT INTO l3_audit_log (user_id, user_group_id, role_id, context_id, pelaku)
  SELECT NEW.user_id, NEW.user_group_id, ug.role_id, ug.context_id, LEFT(USER(), 190)
  FROM user_groups ug WHERE ug.user_group_id = NEW.user_group_id AND ug.role_id IN (1, 16);
END//
DELIMITER ;
SQL
}

sql_tahan() {  # aturan 4: akun baru disabled sejak INSERT, dengan alasan yang tampil saat login
  cat <<SQL
DROP TRIGGER IF EXISTS l3_tahan_akun_baru;
DELIMITER //
CREATE DEFINER=\`$DU\`@\`$DH\` TRIGGER l3_tahan_akun_baru BEFORE INSERT ON users FOR EACH ROW
BEGIN
  SET NEW.disabled = 1;
  IF NEW.disabled_reason IS NULL OR NEW.disabled_reason = '' THEN
    SET NEW.disabled_reason = '$ALASAN_TAHAN';
  END IF;
END//
DELIMITER ;
SQL
}

ada_trigger() { [ -n "$(qd "$DB" "SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' AND TRIGGER_NAME='$1'")" ]; }

akun_ada() {  # $1 = user@host -> 0 bila akun ada di MariaDB
  local u=${1%@*} h=${1##*@}
  [[ $u =~ ^[A-Za-z0-9_.-]+$ && $h =~ ^[A-Za-z0-9_.%:-]+$ ]] || return 1
  [ "$(q "SELECT COUNT(*) FROM mysql.user WHERE User='$u' AND Host='$h'")" = 1 ]
}

nilai_cfg() {  # $1 = config.inc.php, $2 = kunci di bagian [database] -> nilainya (tanpa kutip dan spasi)
  awk -v k="$2" '/^\[database\]/{f=1;next} /^\[/{f=0} f && $0 ~ ("^[[:space:]]*" k "[[:space:]]*=") {sub(/^[^=]*=[[:space:]]*/,""); gsub(/["[:space:]]/,""); print; exit}' "$1"
}

akun_aplikasi() {  # akun aplikasi OJS pemakai $DB, dari [database] di config.inc.php (password tidak dibaca)
  local cfg u h c
  for cfg in ${L3_CFG:-/var/www/*/config.inc.php /var/www/*/*/config.inc.php /var/www/*/*/*/config.inc.php}; do
    [ -f "$cfg" ] && [ "$(nilai_cfg "$cfg" name)" = "$DB" ] || continue
    u=$(nilai_cfg "$cfg" username); h=$(nilai_cfg "$cfg" host)
    case "${h:-localhost}" in localhost|127.0.0.1) ;; *) continue;; esac
    for c in "$u@localhost" "$u@127.0.0.1"; do akun_ada "$c" && { echo "$c"; return 0; }; done
  done
  return 1
}

tentukan_definer() {  # DEF/DU/DH = pemilik trigger: L3_DEFINER, lalu akun aplikasi OJS, terakhir root@localhost
  DEF=${L3_DEFINER:-$(akun_aplikasi)}
  if [ -z "$DEF" ]; then
    DEF=$DEFINER_BAWAAN
    echo "[WARN] akun aplikasi OJS untuk $DB tidak ketemu di config.inc.php, pemilik trigger memakai $DEF" >&2
  fi
  akun_ada "$DEF" || { echo "[FAIL] akun $DEF tidak ada di MariaDB. Tidak ada yang diubah."; exit 1; }
  DU=${DEF%@*}; DH=${DEF##*@}
}

laporan_definer() {  # pemilik setiap trigger di $DB; sekalian isi $PERLU (trigger yang perlu dipindah)
  local n d
  PERLU=""
  echo; echo "Pemilik (DEFINER) trigger, seharusnya $DEF:"
  while IFS=$'\t' read -r n d; do
    [ -n "$n" ] || continue
    if ! akun_ada "$d"; then
      printf "   %-26s %-32s AKUN TIDAK ADA -> INSERT ke tabelnya pasti eror (1449)\n" "$n" "$d"; PERLU+="$n "
    elif [ "$d" != "$DEF" ]; then
      printf "   %-26s %-32s akun ada, tapi bukan %s\n" "$n" "$d" "$DEF"; PERLU+="$n "
    else
      printf "   %-26s %-32s ok\n" "$n" "$d"
    fi
  done < <(qd "$DB" "SELECT TRIGGER_NAME, DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' ORDER BY EVENT_OBJECT_TABLE, ACTION_TIMING, ACTION_ORDER")
  [ -n "$(qd "$DB" "SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' LIMIT 1")" ] || echo "   (tidak ada trigger)"
}

sql_trigger() {  # $1 = nama trigger, $2 = DEFINER baru (user@host) -> SQL CREATE OR REPLACE, isi trigger apa adanya
  local n=$1 u=${2%@*} h=${2##*@} hex ikut
  # urutan dijaga: bila ada trigger lain sesudahnya (tabel + waktu + aksi sama), pasang lagi tepat di depannya
  ikut=$(qd "$DB" "SELECT b.TRIGGER_NAME FROM information_schema.TRIGGERS a JOIN information_schema.TRIGGERS b
      ON b.TRIGGER_SCHEMA=a.TRIGGER_SCHEMA AND b.EVENT_OBJECT_TABLE=a.EVENT_OBJECT_TABLE AND b.ACTION_TIMING=a.ACTION_TIMING
     AND b.EVENT_MANIPULATION=a.EVENT_MANIPULATION AND b.ACTION_ORDER=a.ACTION_ORDER+1
    WHERE a.TRIGGER_SCHEMA='$DB' AND a.TRIGGER_NAME='$n'")
  hex=$(qd "$DB" "SELECT HEX(CONCAT(
      'SET SESSION sql_mode=', QUOTE(SQL_MODE), ';\n',
      'SET NAMES ', CHARACTER_SET_CLIENT, ' COLLATE ', COLLATION_CONNECTION, ';\n',
      'DELIMITER \$\$L3\$\$\n',
      'CREATE OR REPLACE DEFINER=\`', '$u', '\`@\`', '$h', '\` TRIGGER \`', TRIGGER_NAME, '\` ',
      ACTION_TIMING, ' ', EVENT_MANIPULATION, ' ON \`', EVENT_OBJECT_TABLE, '\` FOR EACH ROW ',
      IF('$ikut'='', '', CONCAT('PRECEDES \`', '$ikut', '\` ')), ACTION_STATEMENT, '\$\$L3\$\$\n', 'DELIMITER ;\n'))
    FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' AND TRIGGER_NAME='$n'")
  [ -n "$hex" ] || return 1
  python3 -c 'import sys,binascii; sys.stdout.write(binascii.unhexlify(sys.stdin.read().strip()).decode())' <<<"$hex"
}

tes_biasa() {  # INSERT akun BIASA (bukan ciri palsu) di dalam transaksi: harus jalan tanpa eror, lalu ROLLBACK
  local out
  out=$(mysql -N -B --force "$DB" 2>&1 <<SQL
CREATE TEMPORARY TABLE l3_b AS SELECT * FROM users ORDER BY user_id LIMIT 1;
ALTER TABLE l3_b MODIFY user_id BIGINT NULL;
UPDATE l3_b SET user_id = NULL, username = 'l3cekbiasa$$', email = 'l3cekbiasa$$@contoh.ac.id';
START TRANSACTION;
INSERT INTO users SELECT * FROM l3_b;
SELECT CONCAT('BIASA=', COUNT(*), ' disabled=', IFNULL(MAX(disabled),'-')) FROM users WHERE username = 'l3cekbiasa$$';
ROLLBACK;
SQL
)
  qd "$DB" "DELETE FROM users WHERE username='l3cekbiasa$$'" 2>/dev/null
  if grep -q '^BIASA=1' <<<"$out" && ada_trigger l3_tahan_akun_baru && ! grep -q 'disabled=1' <<<"$out"; then
    echo "[FAIL] aturan 4: akun baru tidak tertahan ($(grep -o 'disabled=.*' <<<"$out" | head -1))"; return 1
  elif grep -q '^BIASA=1' <<<"$out" && ada_trigger l3_tahan_akun_baru; then
    echo "[ OK ] aturan 4: INSERT akun biasa jalan tanpa eror dan langsung tertahan (disabled=1)"
  elif grep -q '^BIASA=1' <<<"$out"; then echo "[ OK ] INSERT akun biasa jalan tanpa eror ($(grep -o 'disabled=.*' <<<"$out" | head -1); aturan 1 bekerja saat UPDATE, bukan saat INSERT)"
  else echo "[FAIL] INSERT akun biasa eror:"; sed 's/^/       /' <<<"$out" | grep -v '^ *-*$' | head -5; return 1; fi
}

ganti_definer() {  # $1 = DEFINER baru
  local baru=$1 n f b=$DIR/definer-sebelum-$DB-$TS.sql s=$DIR/definer-baru-$DB-$TS.sql
  akun_ada "$baru" || { echo "Akun $baru tidak ada di MariaDB. Pakai akun yang ada, misalnya root@localhost."; return 1; }
  DEF=$baru; DU=${DEF%@*}; DH=${DEF##*@}   # laporan dan pemeriksaan memakai tujuan ini
  laporan_definer
  [ -n "$PERLU" ] || { echo; echo "Semua trigger sudah dimiliki $baru. Tidak ada yang diubah."; tes_biasa; return; }
  : > "$b"; : > "$s"
  for n in $PERLU; do
    local lama; lama=$(qd "$DB" "SELECT DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' AND TRIGGER_NAME='$n'")
    { echo "-- $n (pemilik asli $lama)"; sql_trigger "$n" "$lama"; } >> "$b" || { echo "Gagal membaca $n. Tidak ada yang diubah."; return 1; }
    { echo "-- $n -> $baru"; sql_trigger "$n" "$baru"; } >> "$s" || { echo "Gagal menyusun $n. Tidak ada yang diubah."; return 1; }
  done
  grep -q 'CREATE OR REPLACE' "$b" && [ "$(grep -c 'CREATE OR REPLACE' "$s")" -eq "$(wc -w <<<"$PERLU")" ] \
    || { echo "Cadangan tidak lengkap ($b). Tidak ada yang diubah."; return 1; }
  echo; echo "Akan dipindah ke $baru: $PERLU"
  echo "Cadangan (untuk batal): $b"
  if [ "$DB" = "$OJS_DB" ]; then
    read -r -p "Ketik YA untuk memindah pemilik trigger di database asli $DB: " j
    [ "$j" = YA ] || { echo "Dibatalkan. Tidak ada yang diubah."; return 0; }
  fi
  if mysql "$DB" < "$s"; then echo "[ OK ] pemilik trigger dipindah (SQL: $s)"
  else echo "[FAIL] gagal; kembalikan dengan: mysql $DB < $b"; return 1; fi
  laporan_definer
  [ -z "$PERLU" ] || { echo "[FAIL] masih ada trigger bermasalah: $PERLU"; return 1; }
  echo; tes_biasa || return 1
  if [ -n "$(qd "$DB" "SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' AND TRIGGER_NAME='l3_tolak_akun_palsu'")" ]; then tes
  else echo "(trigger L3 belum terpasang di $DB, tes aturan 2-3 dilewati)"; fi
  echo; echo "Batalkan bila perlu: mysql $DB < $b"
}

rencana() {
  echo "== L3 trigger, database: $DB =="
  echo; echo "Trigger yang sudah ada:"
  local ada; ada=$(qd "$DB" "SELECT TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION, EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' ORDER BY EVENT_OBJECT_TABLE, ACTION_TIMING")
  if [ -z "$ada" ]; then echo "   (tidak ada)"
  else awk -F'\t' '{printf "   %-26s %s %s pada %s\n",$1,$2,$3,$4}' <<<"$ada"; fi
  echo; echo "Isi trigger lama (untuk mencocokkan aturan 1 dengan naskah):"
  local n
  while IFS=$'\t' read -r n _; do
    case "$n" in ""|l3_tolak_penanda|l3_tolak_akun_palsu|l3_audit_peran|l3_tahan_akun_baru) continue;; esac
    echo "   --- $n"
    qd "$DB" "SELECT ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB' AND TRIGGER_NAME='$n'" | sed 's/^/   /'
  done <<<"$ada"
  laporan_definer
  [ -z "$PERLU" ] || echo "   -> perbaiki dengan: bash $0 definer${DB:+ $DB}   (salinan dulu, lalu asli)"
  echo; echo "Akun palsu yang sudah ada di users (trigger baru tidak mengubahnya; periksa manual bila ada):"
  local s; s=$(qd "$DB" "SELECT user_id, username, disabled FROM users WHERE email LIKE '$PENANDA_SUREL' OR username REGEXP '$PENANDA_NAMA'")
  if [ -z "$s" ]; then echo "   tidak ada"; else awk -F'\t' '{printf "   id=%s %s disabled=%s\n",$1,$2,$3}' <<<"$s"; fi
  echo; echo "Peran yang dicatat aturan 3 (role_id 1 Site Admin, 16 Journal Manager): $(qd "$DB" "SELECT COUNT(*) FROM user_groups WHERE role_id IN (1,16)") grup"
  # salinan OJS saja (punya tabel users dan user_user_groups), satu database per perintah "uji"
  local sal; sal=$(q "SELECT TABLE_SCHEMA FROM information_schema.TABLES WHERE TABLE_SCHEMA LIKE 'uji\\_%' AND TABLE_NAME='user_user_groups'" | head -1)
  echo; echo "Yang akan ditambahkan: tabel l3_audit_log, trigger l3_tolak_akun_palsu, trigger l3_audit_peran."
  echo "Urutan aman: bash $0 uji ${sal:-<db-salinan>}   lalu   bash $0 pasang"
}

tes() {  # semua uji di satu sesi + transaksi; hasil diperiksa lewat keluaran, lalu ROLLBACK
  local out gagal=0 uid ug
  echo "== Tes L3 pada $DB =="
  # aturan 2: salin satu baris users yang ada, ganti nama dan surel jadi ciri akun palsu, coba INSERT
  out=$(mysql -N -B --force "$DB" 2>&1 <<SQL
CREATE TEMPORARY TABLE l3_t AS SELECT * FROM users ORDER BY user_id LIMIT 1;
ALTER TABLE l3_t MODIFY user_id BIGINT NULL;
UPDATE l3_t SET user_id = NULL, username = 'svc_uji_l3_$$', email = 'uji$$@contoh.internal';
START TRANSACTION;
INSERT INTO users SELECT * FROM l3_t;
SELECT CONCAT('SISA=', COUNT(*)) FROM users WHERE username = 'svc_uji_l3_$$';
ROLLBACK;
SQL
)
  if grep -qF "$PESAN" <<<"$out" && grep -qx 'SISA=0' <<<"$out"; then echo "[ OK ] aturan 2: INSERT akun palsu ditolak trigger"
  else echo "[FAIL] aturan 2: INSERT akun palsu tidak ditolak"; sed 's/^/       /' <<<"$out" | grep -v '^ *$' | head -5; gagal=1; fi
  qd "$DB" "DELETE FROM users WHERE username='svc_uji_l3_$$'" 2>/dev/null
  # aturan 3: beri satu akun non-admin peran Journal Manager di dalam transaksi, cek catatan audit, lalu ROLLBACK
  ug=$(qd "$DB" "SELECT user_group_id FROM user_groups WHERE role_id IN (16,1) ORDER BY role_id DESC, user_group_id LIMIT 1")
  uid=$(qd "$DB" "SELECT MIN(u.user_id) FROM users u WHERE NOT EXISTS (SELECT 1 FROM user_user_groups x WHERE x.user_id=u.user_id AND x.user_group_id='${ug:-0}')")
  if [ -z "$ug" ] || [ -z "$uid" ] || [ "$uid" = NULL ]; then echo "[WARN] aturan 3: tidak ada grup admin atau akun untuk diuji"
  else
    out=$(mysql -N -B --force "$DB" 2>&1 <<SQL
START TRANSACTION;
INSERT INTO user_user_groups (user_group_id, user_id) VALUES ($ug, $uid);
SELECT CONCAT('AUDIT=', COUNT(*)) FROM l3_audit_log WHERE user_id = $uid AND user_group_id = $ug AND waktu >= NOW() - INTERVAL 1 MINUTE;
ROLLBACK;
SQL
)
    if grep -qE '^AUDIT=[1-9]' <<<"$out"; then echo "[ OK ] aturan 3: penambahan peran admin tercatat di l3_audit_log"
    else echo "[FAIL] aturan 3: tidak tercatat"; sed 's/^/       /' <<<"$out" | grep -v '^ *$' | head -5; gagal=1; fi
    # pengaman bila tabel bukan InnoDB (ROLLBACK tidak berlaku): hapus sisa uji
    # (akun $uid dipilih karena BELUM punya grup $ug, jadi baris ini pasti baris uji)
    qd "$DB" "DELETE FROM user_user_groups WHERE user_id=$uid AND user_group_id=$ug" 2>/dev/null
    qd "$DB" "DELETE FROM l3_audit_log WHERE user_id=$uid AND user_group_id=$ug AND waktu >= NOW() - INTERVAL 2 MINUTE" 2>/dev/null
  fi
  return $gagal
}

pasang() {
  local f=$DIR/pasang-$DB-$TS.sql
  echo "Pemilik trigger: $DEF"
  akun_ada "$DEF" || { echo "[FAIL] akun $DEF tidak ada, trigger tidak dipasang."; return 1; }
  sql_pasang > "$f"
  qd "$DB" "SELECT CONCAT('-- ', TRIGGER_NAME) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$DB'" > "$DIR/sebelum-$DB-$TS.txt"
  if mysql "$DB" < "$f"; then echo "[ OK ] terpasang di $DB (SQL: $f)"; else echo "[FAIL] gagal memasang (SQL: $f)"; return 1; fi
}

case "${1:-cek}" in
  cek) pilih_db "${2:-}"; rencana;;
  uji)
    [ $# -ge 2 ] || { echo "Pakai: bash $0 uji <db-salinan>, contoh: bash $0 uji uji_jurnalst_ojs"; exit 1; }
    pilih_db "$2"
    [ "$DB" != "$OJS_DB" ] || { echo "'$DB' adalah database asli. Untuk database asli pakai: bash $0 pasang"; exit 1; }
    pasang && echo && tes;;
  pasang)
    pilih_db ""; rencana; echo
    read -r -p "Ketik YA untuk memasang dua trigger baru di database asli $DB: " j
    [ "$j" = YA ] || { echo "Dibatalkan."; exit 0; }
    pasang && echo && { tes || echo "Tes gagal. Lepas lagi dengan: bash $0 batal"; }
    echo; echo "Catat tanggal ini untuk Tabel 4.5 (L3): $(date '+%d/%m/%Y')";;
  cek-trigger) pilih_db "${2:-}"; tes_biasa; tes;;
  definer) pilih_db "${2:-}"; ganti_definer "${3:-$DEF}";;
  tahan)
    [ $# -ge 2 ] || { echo "Pakai: bash $0 tahan <db>, contoh: bash $0 tahan uji_jurnalst_ojs"; exit 1; }
    pilih_db "$2"
    [ "$(qd "$DB" "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='$DB' AND TABLE_NAME='users' AND COLUMN_NAME='disabled_reason'")" = 1 ] \
      || { echo "Kolom users.disabled_reason tidak ada di $DB. Tidak dipasang."; exit 1; }
    akun_ada "$DEF" || { echo "[FAIL] akun $DEF tidak ada."; exit 1; }
    if [ "$DB" = "$OJS_DB" ]; then
      echo "Aturan 4 membuat SEMUA akun baru (termasuk buatan admin) disabled sampai diaktifkan admin."
      read -r -p "Ketik YA untuk memasang aturan 4 di database asli $DB: " j
      [ "$j" = YA ] || { echo "Dibatalkan."; exit 0; }
    fi
    f=$DIR/tahan-$DB-$TS.sql; sql_tahan > "$f"
    if mysql "$DB" < "$f"; then echo "[ OK ] aturan 4 terpasang di $DB (SQL: $f)"; else echo "[FAIL] gagal memasang aturan 4"; exit 1; fi
    echo; tes_biasa || echo "Tes gagal. Lepas lagi dengan: bash $0 lepas-tahan $DB"
    ! ada_trigger l3_tolak_akun_palsu || tes
    echo; echo "Lepas lagi bila perlu: bash $0 lepas-tahan $DB";;
  lepas-tahan)
    [ $# -ge 2 ] || { echo "Pakai: bash $0 lepas-tahan <db>"; exit 1; }
    pilih_db "$2"
    qd "$DB" "DROP TRIGGER IF EXISTS l3_tahan_akun_baru" && echo "[ OK ] aturan 4 dilepas dari $DB.";;
  log)
    pilih_db "${2:-}"
    [ "$(q "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='$DB' AND TABLE_NAME='l3_audit_log'")" = 1 ] \
      || { echo "Tabel l3_audit_log belum ada di $DB."; exit 0; }
    echo "== 20 penambahan peran admin terakhir di $DB (role 1 = Site Admin, 16 = Journal Manager) =="
    qd "$DB" "SELECT a.waktu, a.user_id, IFNULL(u.username,'-'), a.role_id, IFNULL(a.context_id,'-'), a.pelaku FROM l3_audit_log a LEFT JOIN users u USING(user_id) ORDER BY a.id DESC LIMIT 20" \
      | awk -F'\t' 'BEGIN{printf "%-19s  %-7s %-20s %-4s %-7s %s\n","waktu","user_id","nama","role","konteks","pelaku"} {printf "%-19s  %-7s %-20s %-4s %-7s %s\n",$1,$2,$3,$4,$5,$6; n++} END{if(!n) print "(belum ada catatan)"}';;
  batal)
    pilih_db "${2:-}"
    qd "$DB" "DROP TRIGGER IF EXISTS l3_tolak_akun_palsu; DROP TRIGGER IF EXISTS l3_tolak_penanda; DROP TRIGGER IF EXISTS l3_audit_peran; DROP TRIGGER IF EXISTS l3_tahan_akun_baru" \
      && echo "[ OK ] trigger L3 baru (aturan 2, 3, 4) dilepas dari $DB. Tabel l3_audit_log tetap ada."
    ;;
  *) sed -n '2,22p' "$0"; exit 2;;
esac
