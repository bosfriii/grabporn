STEALTHKIT v3 - ADA TOMBOL SETELAN DI DALAM APP
===============================================

BEDA DENGAN v2
--------------
v2: modul diatur lewat #define, harus build ulang kalau mau ubah.
v3: ada tombol melayang "SK" di dalam app. Tap -> panel muncul -> nyalakan
    atau matikan modul. Berlaku langsung, tanpa build ulang, tanpa restart.

CARA PAKAI PANEL
----------------
1. Buka app (Grab / Gojek / Tokopedia) lewat LiveContainer
2. Tunggu 2-3 detik, muncul tombol bulat "SK" di kanan layar
3. Geser tombolnya kalau menutupi tampilan
4. Tap tombol SK -> panel terbuka
5. Tiap baris = satu modul, geser switch untuk nyalakan/matikan
6. Tap Tutup
7. Posisi tombol diingat, setelan tersimpan per container

DAFTAR MODUL
------------
files         Sembunyikan file & folder jailbreak (NSFileManager)
c_files       stat / lstat / access  (deteksi lewat C)
dyld          Sembunyikan TweakLoader / LiveContainer dari daftar library
env           Bersihkan DYLD_INSERT_LIBRARIES
fork          fork() gagal, seolah sandbox normal
antidebug     sysctl P_TRACED dibersihkan, ptrace diloloskan
entitlements  get-task-allow dilaporkan tidak ada  (paling ngefek)
provision     embedded.mobileprovision disembunyikan
classlist     objc_getClass balikin nil untuk class injektor
idfa          advertisingIdentifier unik & stabil
argv          argumen proses dibersihkan
appattest     Matikan App Attest (default nyala = dimatikan; matikan switch
              ini kalau app menolak login)

Semua modul default NYALA kecuali appattest (ikut aturan switch: nyala =
App Attest dimatikan).

CARA BUILD
----------
1. Repo private baru di GitHub
2. Upload semua isi folder ini termasuk .github
3. Tab Actions -> tunggu workflow build
4. Download artifact stealthkit-dylib -> ambil .dylib

CARA PASANG
-----------
1. Kirim .dylib ke iPhone, Save to Files, On My iPhone -> LiveContainer
2. LiveContainer -> tab Tweaks -> folder baru "stealth"
3. Masukkan .dylib ke folder itu
4. Tahan kartu app -> Settings -> Tweak Folder -> stealth
5. Don't Inject TweakLoader harus OFF
6. Run

PENTING
-------
- Tweak tidak bisa membuat promo dipakai berulang. Kelayakan promo dihitung
  di server (akun, nomor, pembayaran, alamat, attestasi perangkat).
- appattest dimatikan bisa membuat app menolak login. Kalau login gagal,
  matikan switch appattest lebih dulu.
- Kalau app crash: matikan classlist, lalu entitlements, lalu antidebug.

test 1
