#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""banding-bukti.py - bandingkan folder BUKTI insiden satu situs dengan salinan BERSIH,
untuk memisahkan berkas yang ditambahkan/diubah penyerang (calon malware) dari berkas sah aplikasi.

Cara kerja (hanya MEMBACA, tidak mengubah apa pun):
  - Tiap berkas di folder bukti dicocokkan isinya (sha256) dan namanya ke salinan bersih:
      SAMA    : sha256 sama dengan sebuah berkas di salinan  -> berkas sah aplikasi, dilewati
      BERUBAH : nama ada di salinan tetapi isi beda          -> calon sisipan (injeksi)
      ASING   : nama tidak ada di salinan sama sekali        -> calon berkas tanaman penyerang
  - Untuk tiap calon ditampilkan: jenis, ukuran, sha256, dan TANDA (indikator) seperti berkas PHP
    di folder unggahan, pemanggilan eksekusi, penyandian tersembunyi, ekstensi ganda.
  - ISI berkas TIDAK ditampilkan. Alat ini menilai berdasar tanda, bukan membedah muatannya.

Pakai (root):
  python3 banding-bukti.py <folder-bukti-situs> <folder-salinan-bersih> [--fokus] [--cuplikan] [--cepat] [--semua]
Contoh:
  python3 banding-bukti.py /home/NAMA/evd/bukti/2026-10-27/jurnal.stai-ali.ac.id \\
                           /var/www/uji/uji-jurnal.stai-ali.ac.id
  --fokus   : hanya tampilkan tingkat tinggi/sedang (sembunyikan pustaka/cache yang kemungkinan sah)
  --cuplikan: untuk tingkat tinggi/sedang, tampilkan SATU baris indikator (blob base64/hex panjang disensor '…')
  --cepat   : hanya daftar ASING (tidak menghitung sha256 salinan; lebih cepat untuk sekali lihat)
  --semua   : tampilkan juga berkas SAMA (biasanya tidak perlu)
Akhiran .evd/.bak dari alat pengumpul dibuang sebelum pencocokan, jadi berkas aplikasi yang identik ikut tersaring.
Hasil lengkap disimpan ke /root/banding-<situs>-<waktu>.txt (tanpa isi berkas).
"""
import hashlib
import os
import re
import subprocess
import sys
import time

BACA_MAKS = 2 * 1024 * 1024  # untuk pindai tanda, baca paling banyak 2 MB per berkas

# Akhiran yang ditambahkan alat pengumpul bukti; dibuang sebelum mencocokkan nama/isi ke salinan.
AKHIRAN_KUMPUL = re.compile(r"\.(evd|bak|orig|quarantine|sample|karantina)$", re.I)
# Folder tempat berkas PHP hampir pasti tidak wajar (data, bukan kode aplikasi).
FOLDER_DATA = re.compile(r"(^|/)(uploads?|files|cache|images?|media|tmp|temp|dokumen|berkas)(/|$)", re.I)
# Folder yang isinya memang kode/cache sah aplikasi (OJS/kerangka). Status diturunkan, bukan dibuang.
PUSTAKA = re.compile(r"(^|/)(lib/pkp|vendor|lib/vendor|plugins|classes)(/|$)", re.I)
CACHE_OJS = re.compile(r"(^|/)cache/(fc-|t_compile|_db|_smarty|fc-locale)", re.I)
EKST_GANDA = re.compile(r"\.(jpg|jpeg|png|gif|webp|pdf|docx?|xlsx?|zip|ico|svg|txt|csv|map)\.(php\d?|phtml|phar)$", re.I)
PANJANG = re.compile(rb"[A-Za-z0-9+/]{40,}|(?:\\x[0-9A-Fa-f]{2}){6,}|(?:chr\(\d+\)[.;]?){4,}")  # blob panjang -> disensor

# Indikator (nama kategori -> pola). Dilaporkan sebagai TANDA, isi di sekitarnya tidak dicetak.
TANDA = [
    ("eksekusi",      re.compile(rb"\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(")),
    ("penyandian",    re.compile(rb"\b(base64_decode|gzinflate|gzuncompress|str_rot13|convert_uudecode|hex2bin)\s*\(")),
    ("masukan-luar",  re.compile(rb"\$_(POST|GET|REQUEST|COOKIE|SERVER\[.?HTTP)|php://input")),
    ("rakit-dinamis", re.compile(rb"\$[A-Za-z_]\w*\s*\(\s*\$|call_user_func|create_function|\$\{")),
    ("unggah",        re.compile(rb"\bmove_uploaded_file\s*\(")),
    ("tulis-berkas",  re.compile(rb"\b(file_put_contents|fwrite|fputs)\s*\(")),
    ("obfuscation",   re.compile(rb"(\\x[0-9A-Fa-f]{2}){6,}|chr\(\d+\)\.chr\(")),
]
PHP_AWAL = re.compile(rb"<\?(php|=)")


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for blok in iter(lambda: f.read(1 << 20), b""):
                h.update(blok)
    except OSError:
        return None
    return h.hexdigest()


def jenis(path):
    try:
        return subprocess.run(["file", "-b", path], capture_output=True, text=True, timeout=20).stdout.strip()[:60]
    except (OSError, subprocess.SubprocessError):
        return "?"


def pindai_tanda(path):
    try:
        with open(path, "rb") as f:
            data = f.read(BACA_MAKS)
    except OSError:
        return [], False, b""
    php = bool(PHP_AWAL.search(data))
    cocok = [nama for nama, rx in TANDA if rx.search(data)]
    return cocok, php, data


def cuplik(data, tanda):
    """Satu baris indikator untuk triase manual. Blob base64/hex panjang disensor '…' agar tak jadi muatan utuh."""
    for nama, rx in TANDA:
        if nama not in tanda:
            continue
        m = rx.search(data)
        if not m:
            continue
        awal = data.rfind(b"\n", 0, m.start()) + 1
        akhir = data.find(b"\n", m.end())
        baris = data[awal:(akhir if akhir != -1 else m.end() + 80)]
        baris = PANJANG.sub(b"...", baris)[:110]
        teks = baris.decode("utf-8", "replace").strip()
        return "%s: %s" % (nama, teks)
    return ""


def nama_banding(path, root):
    """Path relatif untuk pencocokan, dengan akhiran pengumpul (.evd) dibuang."""
    rel = os.path.relpath(path, root)
    return AKHIRAN_KUMPUL.sub("", rel)


def berberkas(root):
    for d, _subdir, files in os.walk(root):
        for nama in files:
            p = os.path.join(d, nama)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            yield p


def indeks_salinan(clean, cepat):
    """Kembalikan (set_sha, set_nama_basename). Dalam mode cepat, sha dikosongkan (tak dihitung)."""
    nama = set()
    sha = set()
    for p in berberkas(clean):
        nama.add(AKHIRAN_KUMPUL.sub("", os.path.basename(p)).lower())
        if not cepat:
            s = sha256(p)
            if s:
                sha.add(s)
    return sha, nama


def verdikt(rel, php, tanda):
    """Kembalikan (teks, tingkat) dengan tingkat: tinggi / sedang / rendah / sah."""
    low = AKHIRAN_KUMPUL.sub("", rel.lower())
    php_ekst = bool(re.search(r"\.(php\d?|phtml|phar)$", low))
    kode = php or php_ekst
    di_pustaka = bool(PUSTAKA.search(low) or CACHE_OJS.search(low))
    if EKST_GANDA.search(low):
        return "WEBSHELL (ekstensi ganda)", "tinggi"
    if kode and "obfuscation" in tanda:
        return "WEBSHELL (tersamar/obfuscated)", "tinggi"
    if kode and {"eksekusi", "penyandian"}.issubset(set(tanda)):
        return "WEBSHELL (eval + penyandian)", "tinggi"
    if kode and "eksekusi" in tanda:
        return ("pola eval di pustaka/cache, cek manual" if di_pustaka
                else "mencurigakan (eval di luar pustaka)"), "sedang"
    if kode and FOLDER_DATA.search(os.path.dirname(low)) and not di_pustaka:
        return "PHP di folder data (cek manual)", "sedang"
    if kode and di_pustaka:
        return "pustaka/cache aplikasi (kemungkinan sah)", "rendah"
    if kode:
        return "PHP, cek manual", "rendah"
    if tanda:
        return "ada tanda, cek manual", "rendah"
    return "bukan kode / wajar", "sah"


def main():
    a = [x for x in sys.argv[1:] if not x.startswith("--")]
    opsi = {x for x in sys.argv[1:] if x.startswith("--")}
    salah = opsi - {"--fokus", "--cuplikan", "--cepat", "--semua"}
    if salah:
        sys.exit("Opsi tidak dikenal: %s (yang ada: --fokus --cuplikan --cepat --semua)" % " ".join(sorted(salah)))
    if len(a) != 2:
        sys.exit(__doc__.split("Pakai")[0].strip() + "\n\nPakai: python3 banding-bukti.py <folder-bukti-situs> <folder-salinan-bersih> [--fokus] [--cuplikan] [--cepat] [--semua]")
    bukti, clean = os.path.realpath(a[0]), os.path.realpath(a[1])
    for d in (bukti, clean):
        if not os.path.isdir(d):
            sys.exit("Folder tidak ada: " + d)
    cepat = "--cepat" in opsi
    situs = os.path.basename(bukti) or "situs"
    print("== Banding bukti vs salinan bersih ==")
    print("  bukti  : %s" % bukti)
    print("  bersih : %s" % clean)
    print("  mode   : %s\n" % ("cepat (hanya ASING)" if cepat else "lengkap (ASING + BERUBAH + tanda)"))

    fokus = "--fokus" in opsi
    lihat_cuplikan = "--cuplikan" in opsi
    sha_clean, nama_clean = indeks_salinan(clean, cepat)
    baris = []
    n_sama = n_asing = n_berubah = 0
    for p in berberkas(bukti):
        rel = os.path.relpath(p, bukti)
        s = sha256(p)
        bn = AKHIRAN_KUMPUL.sub("", os.path.basename(p)).lower()
        if not cepat and s in sha_clean:
            n_sama += 1
            status = "SAMA"       # isi sama persis dengan berkas sah di salinan -> aman
            if "--semua" not in opsi:
                continue
        elif bn in nama_clean:
            status = "BERUBAH"; n_berubah += 1
        else:
            status = "ASING"; n_asing += 1
        tanda, php, data = pindai_tanda(p)
        v, tingkat = verdikt(rel, php, tanda)
        cup = cuplik(data, tanda) if (lihat_cuplikan and tingkat in ("tinggi", "sedang")) else ""
        baris.append((status, rel, os.path.getsize(p), s or "?", jenis(p), tanda, v, tingkat, cup))

    urut = {"tinggi": 0, "sedang": 1, "rendah": 2, "sah": 3}
    baris.sort(key=lambda b: (urut[b[7]], 0 if b[0] == "ASING" else 1, b[1]))

    out = "/root/banding-%s-%s.txt" % (re.sub(r"[^A-Za-z0-9.-]", "_", situs), time.strftime("%Y%m%d-%H%M%S"))
    tampil = 0
    with os.fdopen(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:   # hanya root
        f.write("# status\trel\tukuran\tsha256\tjenis\ttanda\tverdikt\ttingkat\n")
        for status, rel, ukr, s, jns, tanda, v, tingkat, cup in baris:
            f.write("%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n" % (status, rel, ukr, s, jns, ",".join(tanda), v, tingkat))
            if fokus and tingkat not in ("tinggi", "sedang"):
                continue
            tampil += 1
            print("[%-7s %-6s] %-48s %8d  %s" % (status, tingkat, rel[:48], ukr, v))
            if tanda:
                print("             tanda: %s" % ", ".join(tanda))
            if cup:
                print("             cuplikan> %s" % cup)
    n = {t: sum(1 for b in baris if b[7] == t) for t in ("tinggi", "sedang", "rendah", "sah")}
    print("\n  Ringkasan: ASING=%d  BERUBAH=%d  (SAMA/sah-identik=%s)" % (n_asing, n_berubah, n_sama if not cepat else "tidak dihitung"))
    print("  Tingkat  : tinggi=%d  sedang=%d  rendah=%d  wajar=%d" % (n["tinggi"], n["sedang"], n["rendah"], n["sah"]))
    if fokus:
        print("  (mode --fokus: hanya %d berkas tingkat tinggi/sedang yang ditampilkan)" % tampil)
    print("  Rincian lengkap (tanpa isi berkas) disimpan: %s" % out)
    print("\n  Mulai periksa dari tingkat 'tinggi'. Tambah --cuplikan untuk melihat satu baris indikator (blob panjang disensor).")
    print("  Untuk uji deteksi: salin satu berkas ke situs uji, jalankan pemeriksa M1, lihat FAIL-nya, lalu reset situs uji.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
