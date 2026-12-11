# Riset Hotspot Auto-Expire ala Mikhmon — 2026-10-20

Target fitur: generate ratusan voucher sekali klik + **auto-remove** saat masa aktif
(kalender) atau limit (uptime/bytes) habis — bekerja 24/7 di router, tanpa app terbuka.
Desain terpilih (juragan, 2026-10-20): **Cara A — script di router**.

## Mekanisme

1. **On-login** (di user profile `[63,3]`, field `0x11`):
   saat user login pertama kali, tulis penanda `exp:<julian>;` ke comment user.
   Julian = nomor hari absolut → kebal perbedaan format tanggal v6 (`oct/20/2026`)
   vs v7 (`2026-10-20`). Login berikutnya tidak menimpa (idempoten).
   Masa aktif dihitung sejak **login pertama**, bukan sejak voucher dicetak.
2. **Remover** (`/system script` `wimb0x-autoremove` + scheduler, mis. interval 1h):
   hapus user bila (a) julian hari ini > exp di comment, (b) counter uptime ≥
   limit-uptime, (c) bytes-in+out ≥ limit-bytes-total. Sesi aktif diputus dulu.
   Implementasi: `HotspotExpiry` di `WinboxHotspotExpiry.kt`.

## Fakta protokol terverifikasi live

| Fakta | Bukti |
|---|---|
| User Profile = `[63,3]`; nama di `0x1` | DiffDump terminal add (2026-10-20) |
| `ON_LOGIN=0x11`, `ON_LOGOUT=0x12` Str di `[63,3]` | Profil tes `zz-ol`, dump withStats — **v7 DAN v6**; tulis native `addHsUserProfile(onLogin=…)` juga terbukti di v6 (9/9) |
| Limit kosong (limit-uptime/limit-bytes) bertipe `nil` | Probe terminal v7 — dasar guard anti hapus massal |
| Counter uptime user bertipe `time` | Probe terminal v7 |
| `date + Nd` = interval, bukan tanggal | `:put` v7 → `2964w1d00:00:00` |
| Rumus julian (Fliegel–Van Flandern, semua suku ≥ 0) | v7 DAN v6: 2026-10-20 → **2461334** persis (cabang nama bulan v6 benar) |
| Scheduler mengeksekusi remover sendiri | Tes v7 interval 30 dtk: user exp kemarin **hilang sendiri**, user exp besok aman (4/6; 2 FAIL keduanya probe baca-balik terminal yang kosong — isi `source` & `run-count` — pola flaky yang sama seperti terbukti di tes isolasi install) |
| Parsing `exp:` dari comment (`:find` + `:tonum [:pick]`) | Probe v7: `2461333 / nil / num` sesuai harapan |
| Install script via terminal: add + escaping `\"`/`\$` + run + remove | Script tes tersimpan persis & dieksekusi (v7) |

## Hasil tes live (router v7 R.WARU-ZZ, ROS 7.24.4)

- Remover (ResearchScript3): **10/11 PASS** — exp kemarin terhapus; exp besok aman;
  user limit belum tercapai aman; user polos aman; cleanup 0 sisa.
  1 FAIL (baca-balik `source` kosong) terbukti gangguan capture terminal sesaat:
  tes isolasi ulang (ResearchScript4) — add/get/run/remove **semua benar**.
- On-login (simulasi `$user`): comment terisi `exp:2461337;` (hari ini + 3),
  run kedua tidak menimpa. **PASS**
- Unit lib: **63/63 PASS** (termasuk 7 tes HotspotExpiry).

## Belum terverifikasi (jujur)

- Pemicu on-login oleh **login hotspot beneran** (butuh perangkat klien di jaringan
  hotspot) — logika scriptnya terverifikasi (simulasi `$user`), pemicunya belum.
  Verifikasi alami: voucher pertama yang dibuat Fase 2 lalu dipakai pelanggan.
- Jalur limit (uptime/bytes) pada remover terverifikasi logika + guard-nya;
  counter user asli tidak bisa dipalsukan dari luar, jadi pemicu positifnya
  menunggu user beneran yang limitnya habis.

## Catatan terminal v6

- Sesi terminal v6 bisa masuk mode pager dari banner login → perintah tertelan.
  Pola aman: kirim `:put "ZZREADY"` berulang sampai terlihat sebelum perintah
  penting, dan selalu verifikasi hasil via baca native (bukan output terminal).

## Catatan keamanan desain

- Guard berlapis: `typeof != nil` **dan** nilai `> 0` untuk jalur limit; jalur exp
  butuh penanda valid (`exp:<angka>;`). User manual/admin tidak pernah tersentuh.
- Script hanya menyentuh user hotspot (`/ip hotspot user`) — tidak ada jalur ke
  tabel lain.
- Semua tes memakai objek `zz-` dan dibersihkan; router produksi tidak diubah
  di luar objek tes.
