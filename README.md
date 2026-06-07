# Stella Smart - Klien Python untuk Linux/PC

Klien BLE (Bluetooth Low Energy) tidak resmi untuk perangkat **Stella Smart** —
sebuah alat penyemprot pewangi/parfum otomatis (auto spray/diffuser) yang selama
ini hanya bisa dikontrol lewat aplikasi Android `com.yscoco.timingspray`
("Stella Smart"). Belum ada klien resmi untuk PC/Linux, jadi protokol BLE-nya
direkayasa balik (reverse-engineered) dari APK aplikasi tersebut agar perangkat
bisa dikendalikan langsung dari komputer.

## Tentang perangkat

Stella Smart adalah penyemprot otomatis bertenaga baterai yang terhubung lewat
Bluetooth Low Energy. Lewat aplikasi resminya, pengguna bisa:

- Menyalakan/mematikan perangkat
- Memicu semprotan instan ("spray on demand")
- Mengatur interval semprot otomatis (10 / 20 / 40 menit)
- Membuat jadwal semprot mingguan (rentang waktu, hari aktif, dan interval)
- Memantau status baterai dan sisa cairan/jumlah semprotan
- Mereset penghitung isi ulang (refill)

Repo ini menyediakan klien command-line Python yang melakukan semua hal di atas
langsung dari Linux/PC, tanpa perlu ponsel Android maupun aplikasi resminya.

## Cara kerja

Protokol BLE perangkat ini direkonstruksi dengan membongkar APK aplikasi resmi
(mencari UUID service/characteristic, struktur frame perintah, serta logika
parsing notifikasi), kemudian divalidasi langsung dengan menyambungkan ke
perangkat asli dan membandingkan hasilnya dengan tampilan di aplikasi resmi.
Detail lengkap protokolnya — termasuk semua kode perintah, format frame,
checksum, dan arti setiap notifikasi — didokumentasikan di [`PROTOCOL.md`](PROTOCOL.md).

## Instalasi

Membutuhkan Python 3 dan Bluetooth (BlueZ di Linux).

```bash
pip install -r requirements.txt
```

## Penggunaan

**1. Cari alamat MAC perangkat:**

```bash
python3 stella_client.py scan
```

Cari baris seperti `F0:B0:40:22:E7:A1  Stella Smart`.

**2. Sambungkan dan masuk ke konsol interaktif:**

```bash
python3 stella_client.py connect <MAC_ADDRESS>
```

Setelah tersambung, kamu akan mendapat prompt `stella>` tempat kamu bisa
mengetik perintah seperti:

```
stella> battery
stella> spray
stella> on / off
stella> interval 20
stella> task 0 1 9:00 21:00 all 10
stella> tasks
```

Ketik `help` untuk melihat daftar lengkap perintah (dikelompokkan per kategori),
atau `help <perintah>` untuk penjelasan detail tiap perintah beserta contohnya.
Perintah yang bersifat merusak/sulit dibatalkan (mis. `resetrefill`, `cancel`,
`task`, `off`) akan meminta konfirmasi sebelum dikirim ke perangkat.

## Catatan & batasan

- Beberapa hal masih belum sepenuhnya terkonfirmasi — lihat bagian akhir
  [`PROTOCOL.md`](PROTOCOL.md) untuk daftar bagian protokol yang masih perlu
  diverifikasi lebih lanjut. Perintah yang berstatus eksperimental ditandai
  dengan awalan `x` (mis. `xinterval`, `xraw`).
- Perangkat ini tampaknya hanya bisa menerima satu koneksi BLE pada satu waktu
  — pastikan aplikasi resmi di ponsel sudah terputus sebelum menyambungkan dari
  klien ini.

## Disclaimer

Proyek ini dibuat untuk kebutuhan interoperabilitas pribadi dengan perangkat
yang dimiliki sendiri, lewat proses reverse-engineering yang sah (membongkar
APK & mengamati lalu lintas BLE). Tidak ada kode milik Anthropic, Google, atau
pembuat aplikasi resmi yang disertakan dalam repo ini — yang dipublikasikan
hanyalah hasil analisis protokol beserta implementasi klien baru dari nol.
