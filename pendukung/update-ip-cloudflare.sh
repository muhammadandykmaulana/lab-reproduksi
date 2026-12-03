#!/bin/bash
# update-ip-cloudflare.sh - perbarui daftar IP Cloudflare untuk real_ip Nginx (/etc/nginx/cloudflare.conf).
# Bila nginx -t gagal, berkas lama dikembalikan dan skrip keluar dengan kode 1 supaya cron/notify-run tahu.
set -u
CF=/etc/nginx/cloudflare.conf
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
V4=$(curl -fsS -m 20 https://www.cloudflare.com/ips-v4) || { echo "[FAIL] daftar IPv4 Cloudflare tidak bisa diambil"; exit 1; }
V6=$(curl -fsS -m 20 https://www.cloudflare.com/ips-v6) || { echo "[FAIL] daftar IPv6 Cloudflare tidak bisa diambil"; exit 1; }
{
  echo "# Cloudflare IP ranges - dibuat $(date -Is)"
  for ip in $V4 $V6; do echo "set_real_ip_from $ip;"; done
} > "$TMP"
[ "$(grep -c set_real_ip_from "$TMP")" -ge 10 ] || { echo "[FAIL] daftar dari Cloudflare tidak wajar (kurang dari 10 baris), berkas lama dipertahankan"; exit 1; }
# isi sama dengan yang sekarang (selain baris tanggal): tidak perlu reload
if [ -f "$CF" ] && diff -q <(grep -v '^#' "$CF") <(grep -v '^#' "$TMP") >/dev/null; then
  echo "[ OK ] daftar IP Cloudflare tidak berubah"; exit 0
fi
ada_lama=0; [ -f "$CF" ] && { cp -p "$CF" "$CF.bak"; ada_lama=1; }
install -m 644 "$TMP" "$CF"
if nginx -t 2>/dev/null; then
  systemctl reload nginx || { echo "[FAIL] reload nginx gagal"; exit 1; }
  echo "[ OK ] daftar IP Cloudflare diperbarui ($(grep -c set_real_ip_from "$CF") rentang)"
else
  if [ $ada_lama = 1 ]; then mv "$CF.bak" "$CF"; else rm -f "$CF"; fi
  echo "[FAIL] nginx -t gagal dengan daftar baru, berkas lama dikembalikan"; exit 1
fi
