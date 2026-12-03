#!/bin/bash
[ -f /etc/web-integrity.env ] && . /etc/web-integrity.env

# Konfigurasi
IPTABLES_CONF="${IPTABLES_CONF:-/var/opt/iptables-save-after-attack.conf}"
NOTIFY_RUN="${NOTIFY_RUN:-$(dirname "$(readlink -f "$0")")/notify-run.sh}"

# Notifikasi Telegram lewat satu pengirim bersama (notify-run.sh --pesan)
send_telegram_alert() {
    [ -x "$NOTIFY_RUN" ] && printf '%s' "$1" | "$NOTIFY_RUN" --pesan > /dev/null 2>&1
    return 0
}

# iptables dianggap kosong bila tabel filter tidak punya satu aturan pun (baris kosong dan judul diabaikan)
check_iptables() {
    [ -z "$(iptables -S 2>/dev/null | grep -v '^-P ')" ]
}

# rantai fail2ban (f2b-*) dan Docker yang sedang ada; iptables-restore menghapus rantai yang tidak ada di conf
rantai_aktif() { iptables-save 2>/dev/null | awk '/^\*/{t=substr($1,2)} /^:(f2b-|DOCKER)/{print t"/"substr($1,2)}' | sort -u; }

# Izinkan container Docker (supabase_default) keluar ke SMTP 465/587.
# Dipasang ulang setelah restore karena iptables-restore menghapus aturan ini.
DOCKER_SUBNET="${DOCKER_SUBNET:-172.19.0.0/16}"   # kosongkan bila tidak memakai Docker
R_FWD="-I FORWARD 1 -s $DOCKER_SUBNET -p tcp -m multiport --dports 587,465 -j ACCEPT"
R_NAT="-I POSTROUTING 1 -s $DOCKER_SUBNET ! -d $DOCKER_SUBNET -j MASQUERADE"

# Sisipkan aturan ke file conf, hanya jika belum ada.
update_conf_docker_smtp() {
  [ -f "$IPTABLES_CONF" ] || return 0
  local need_fwd=1 need_nat=1
  grep -qF -- "-s $DOCKER_SUBNET -p tcp -m multiport --dports 587,465 -j ACCEPT" "$IPTABLES_CONF" && need_fwd=0
  grep -qF -- "-s $DOCKER_SUBNET ! -d $DOCKER_SUBNET -j MASQUERADE" "$IPTABLES_CONF" && need_nat=0
  [ "$need_fwd$need_nat" = "00" ] && return 0

  cp -a "$IPTABLES_CONF" "$IPTABLES_CONF.bak-$(date +%F-%H%M)"
  awk -v fwd="$R_FWD" -v nat="$R_NAT" -v nf="$need_fwd" -v nn="$need_nat" '
    /^\*filter/ {t="filter"}
    /^\*nat/    {t="nat"}
    /^COMMIT/ {
      if (t=="filter" && nf==1 && !f) { print fwd; f=1 }
      if (t=="nat"    && nn==1 && !n) { print nat; n=1 }
      t=""
    }
    { print }' "$IPTABLES_CONF" > "$IPTABLES_CONF.new"

  # Pakai file baru hanya kalau sintaksnya valid.
  if iptables-restore --test < "$IPTABLES_CONF.new" 2>/dev/null; then
    mv "$IPTABLES_CONF.new" "$IPTABLES_CONF"
  else
    rm -f "$IPTABLES_CONF.new"
    echo "[WARN] aturan SMTP Docker tidak ditambahkan ke $IPTABLES_CONF (hasilnya tidak lolos iptables-restore --test)" >&2
  fi
}

ensure_docker_smtp() {
  [ -n "$DOCKER_SUBNET" ] || return 0
  update_conf_docker_smtp
  iptables -C FORWARD -s "$DOCKER_SUBNET" -p tcp -m multiport --dports 587,465 -j ACCEPT 2>/dev/null \
    || iptables -I FORWARD 1 -s "$DOCKER_SUBNET" -p tcp -m multiport --dports 587,465 -j ACCEPT

  iptables -t nat -C POSTROUTING -s "$DOCKER_SUBNET" ! -d "$DOCKER_SUBNET" -j MASQUERADE 2>/dev/null \
    || iptables -t nat -I POSTROUTING 1 -s "$DOCKER_SUBNET" ! -d "$DOCKER_SUBNET" -j MASQUERADE
}

# Bodyguard HITL: set ipset ber-timeout + aturan DROP. Dipasang ulang SETELAH setiap restore karena
# iptables-restore menghapus aturan yang tidak ada di conf. Isi set (IP terblokir) tidak terhapus oleh
# iptables-restore dan kedaluwarsa sendiri (TTL 1-24 jam). Tidak melakukan apa pun bila ipset belum terpasang.
ensure_bodyguard_ipset() {
  command -v ipset >/dev/null 2>&1 || return 0
  ipset create bodyguard_v4 hash:ip family inet  timeout 3600 maxelem 65536 -exist
  ipset create bodyguard_v6 hash:ip family inet6 timeout 3600 maxelem 65536 -exist
  iptables  -C INPUT -m set --match-set bodyguard_v4 src -j DROP 2>/dev/null \
    || iptables  -I INPUT 1 -m set --match-set bodyguard_v4 src -j DROP
  ip6tables -C INPUT -m set --match-set bodyguard_v6 src -j DROP 2>/dev/null \
    || ip6tables -I INPUT 1 -m set --match-set bodyguard_v6 src -j DROP
}

# Aturan dari conf (format iptables-save) yang tidak ada lagi di iptables yang berjalan, diberi awalan nama tabel.
# Conf dibaca lewat namespace jaringan sementara supaya penulisannya sama persis dengan iptables-save
# (mis. "--dport 80" menjadi "-m tcp --dport 80"); bila tidak bisa, isi conf dipakai apa adanya.
conf_baku() {
    unshare -n sh -c 'iptables-restore < "$1" && iptables-save' _ "$IPTABLES_CONF" 2>/dev/null || cat "$IPTABLES_CONF"
}
aturan_hilang() {
    comm -23 <(conf_baku | awk '/^\*/{t=substr($1,2)} /^-A /{print t" "$0}' | sort -u) \
             <(iptables-save 2>/dev/null | awk '/^\*/{t=substr($1,2)} /^-A /{print t" "$0}' | sort -u)
}

# Rantai fail2ban (f2b-*) beserta isinya dan lompatan ke rantai itu, dalam format iptables-restore.
# iptables-restore menghapus rantai yang tidak ada di conf, jadi IP yang sedang diblokir fail2ban ikut lepas.
simpan_f2b() {
    iptables-save -t filter 2>/dev/null | awk '
        /^:f2b-/ {print; next}
        /^-A f2b-/ {print; next}
        /^-A [A-Z]+ .*-j f2b-/ {r[++n]=$0}
        END {for (k=n; k>=1; k--) {sub(/^-A [A-Z]+/, "& 1", r[k]); sub(/^-A/, "-I", r[k]); print r[k]}}'
}
pasang_f2b() {  # $1 = hasil simpan_f2b sebelum restore
    [ -n "$1" ] || return 0
    local c
    for c in $(echo "$1" | sed -nE 's/^:(f2b-[^ ]+) .*/\1/p'); do
        iptables -n -L "$c" >/dev/null 2>&1 && continue      # rantai ini memang ada di conf, biarkan
        { echo "*filter"; echo "$1" | grep -E "^:$c |^-A $c |^-I [A-Z]+ 1 .*-j $c( |\$)"; echo "COMMIT"; } \
            | iptables-restore --noflush && echo "[ OK ] blokiran fail2ban $c dipasang lagi ($(echo "$1" | grep -c "^-A $c -s ") IP)"
    done
}

# Pulihkan iptables dari conf bila ada aturan conf yang hilang (atau selalu, bila FW_SELALU_RESTORE=1).
# Bila gagal, skrip TIDAK berhenti supaya aturan Bodyguard dan Docker tetap dipasang.
restore_iptables() {
    if [ ! -f "$IPTABLES_CONF" ]; then
        echo "[FAIL] berkas aturan $IPTABLES_CONF tidak ada, iptables tidak dipulihkan"
        RESTORE_GAGAL=1; return 1
    fi
    local n f2b sebelum sesudah hilang
    n=$(aturan_hilang | grep -c .)
    if [ "$n" -eq 0 ] && [ "${FW_SELALU_RESTORE:-0}" != 1 ]; then
        echo "[ OK ] semua aturan di $IPTABLES_CONF masih terpasang, tidak perlu dipulihkan"
        return 0
    fi
    if [ "$n" -gt 0 ]; then
        echo "[WARN] $n aturan dari $IPTABLES_CONF tidak terpasang, iptables dipulihkan"
        send_telegram_alert "⚠️ fw.sh di $(hostname): $n aturan firewall hilang (server baru reboot atau ada yang mengubah iptables). Aturan sudah dipulihkan dari $IPTABLES_CONF."
    fi
    f2b=$(simpan_f2b); sebelum=$(rantai_aktif)
    if iptables-restore < "$IPTABLES_CONF"; then
        echo "[ OK ] iptables dipulihkan dari $IPTABLES_CONF"
    else
        echo "[FAIL] iptables-restore gagal, periksa isi $IPTABLES_CONF"
        RESTORE_GAGAL=1; return 1
    fi
    pasang_f2b "$f2b"
    sesudah=$(rantai_aktif)
    hilang=$(comm -23 <(echo "$sebelum") <(echo "$sesudah") | grep DOCKER | tr '\n' ' ')
    if [ -n "$hilang" ]; then
        echo "[WARN] rantai Docker ikut terhapus oleh restore: $hilang"
        echo "       jaringan container bisa terganggu sampai 'systemctl restart docker'"
        send_telegram_alert "⚠️ fw.sh di $(hostname): rantai Docker ($hilang) terhapus saat iptables dipulihkan. Cek container, bila perlu systemctl restart docker."
    fi
}

# Fungsi untuk memeriksa status fail2ban
check_fail2ban() {
    systemctl is-active --quiet fail2ban
    if [ $? -ne 0 ]; then
        echo "[WARN] fail2ban tidak berjalan, mencoba restart"
        systemctl restart fail2ban
        sleep 5
        systemctl is-active --quiet fail2ban
        if [ $? -ne 0 ]; then
            echo "[FAIL] fail2ban mati dan tidak mau jalan lagi setelah direstart"
            send_telegram_alert "🚨 fail2ban di $(hostname) mati dan gagal direstart. Cek: systemctl status fail2ban"
        else
            echo "[ OK ] fail2ban tadi mati, sudah direstart"
        fi
    else
        echo "[ OK ] fail2ban berjalan"
    fi
}

# Program utama
RESTORE_GAGAL=0
if check_iptables; then
    echo "[INFO] iptables kosong"
fi
check_fail2ban
ensure_docker_smtp     # sisipkan aturan SMTP Docker ke conf (kalau belum ada)
# Dulu conf dipulihkan setiap kali (tiap 45 menit) dan itu ikut melepas semua IP yang diblokir fail2ban.
# Sekarang hanya bila ada aturan conf yang hilang; perilaku lama tetap bisa dipakai dengan FW_SELALU_RESTORE=1.
restore_iptables
ensure_docker_smtp
ensure_bodyguard_ipset
exit $RESTORE_GAGAL
