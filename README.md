# DayFlow

**DayFlow — Aplikasi Manajemen Aktivitas Harian & Tugas Berbasis Web dengan Backend C++ dan Database SQLite.**

DayFlow membantu pengguna mencatat aktivitas harian dan mengelola tugas melalui aplikasi web. Backend menyediakan API, autentikasi, penyimpanan SQLite, dan file frontend pada port yang sama.

## Fitur Utama

- Autentikasi multi-role untuk **User** dan **Administrator** menggunakan session token dengan skema `Authorization: Bearer <token>`.
- Registrasi akun dengan verifikasi OTP enam digit melalui Brevo Transactional Email API.
- Manajemen **Daily Activity** dan **Task Management** yang disimpan di SQLite dan diisolasi berdasarkan akun pengguna.
- Portal administrator untuk melihat statistik, mengelola pengguna, dan memantau gabungan log aktivitas harian serta tugas seluruh pengguna.
- Rate limit login dan permintaan OTP berdasarkan IP serta email, dengan jendela 10 menit dan pesan waktu tunggu.
- Audit waktu login terakhir dan migrasi kolom SQLite yang aman tanpa menghapus data atau kolom lama.
- Pengingat deadline aktivitas dan tugas melalui Brevo, serta unduhan backup database dari portal administrator.
- Smart Input berbahasa Indonesia untuk mengisi jadwal cepat, filter daftar real-time, Completion Rate, dan grafik produktivitas tujuh hari.
- Backend menyajikan aplikasi web melalui satu port, yaitu `8080`; Live Server dapat digunakan secara opsional selama pengembangan frontend.
- Tab Profil menyediakan unggah avatar JPEG/PNG/WEBP tervalidasi (maksimal 2 MB), dipotong dan dikompres di browser menjadi 320x320 px, serta perubahan nama dengan cooldown tujuh hari.

## Arsitektur dan Teknologi

- **Backend:** C++17, [cpp-httplib](https://github.com/yhirose/cpp-httplib), dan [nlohmann/json](https://github.com/nlohmann/json); BCrypt di Windows dan OpenSSL di Linux.
- **Database:** SQLite3.
- **Frontend:** HTML5, CSS3, dan Vanilla JavaScript.
- **Pengiriman OTP:** Brevo Transactional Email API melalui HTTPS.

Backend menyimpan data aplikasi di `database/dayflow.db`. Data aktivitas dan tugas dibatasi menggunakan identitas akun dari sesi. Session token aktif disimpan di memori backend, sehingga pengguna perlu masuk kembali setelah server dimulai ulang.

## Struktur Folder

```text
DayFlow/
├── Dockerfile          # Image deployment for Linux hosts such as Render
├── backend/
│   ├── include/       # Header dependency (cpp-httplib, SQLite, nlohmann/json)
│   ├── src/            # Implementasi SQLite yang dikompilasi bersama backend
│   ├── main.cpp        # Server HTTP, API, autentikasi, dan integrasi Brevo
│   └── README.md       # Catatan teknis backend
├── database/
│   └── schema.sql      # Skema tabel yang dimuat saat server dijalankan
├── frontend/
│   ├── *.html          # Halaman user dan administrator
│   ├── css/            # Gaya halaman
│   └── js/             # Konfigurasi API dan logika frontend
├── tests/              # Lokasi pengujian
└── README.md
```

File `database/dayflow.db` dibuat oleh backend jika belum tersedia dan tidak perlu dibuat manual.

## Persiapan

1. Pasang MinGW-w64 dengan GCC/G++ yang mendukung C++17 dan varian POSIX thread.
2. Pastikan `gcc`, `g++`, dan `curl.exe` tersedia di `PATH`.
3. Siapkan API key Brevo secara lokal pada konfigurasi backend atau melalui environment variable `BREVO_API_KEY`. Alamat pengirim `dayflowadmin@gmail.com` harus diizinkan atau diverifikasi di akun Brevo.
4. Jangan menaruh API key di README, dokumentasi publik, atau commit Git. Pengiriman OTP memerlukan koneksi keluar HTTPS ke `api.brevo.com` pada port `443`.

## Menjalankan Secara Lokal

Buka PowerShell di root proyek, lalu kompilasi SQLite dan backend:

```powershell
Set-Location backend
gcc -std=c11 -O2 -DSQLITE_THREADSAFE=1 -Iinclude -c src/sqlite3.c -o sqlite3.o
g++ -std=c++17 -O2 -Wall -Wextra -pthread main.cpp sqlite3.o -Iinclude -o server.exe -lws2_32 -lwsock32 -static
```

Jalankan server:

```powershell
.\server.exe
```

Server berjalan pada port `8080`, membuat database jika belum ada, memuat skema, dan menyajikan frontend. Halaman yang tersedia:

- **User:** `http://localhost:8080/auth.html` (atau buka `http://localhost:8080/`).
- **Administrator:** `http://localhost:8080/admin-login.html`.

### Deploy dengan Docker di Render

Render dapat membangun image dari `Dockerfile` di root repository. Backend mendengarkan port dari environment variable `PORT` (default `8080`) dan memakai `BREVO_API_KEY` dari environment Render jika pengiriman email OTP/pengingat diaktifkan. Jangan menyimpan API key di image atau repository.

SQLite dan avatar disimpan di `/app/database`. Karena filesystem container Render bersifat sementara tanpa persistent disk, pasang disk Render pada `/app/database` agar akun, aktivitas, tugas, dan foto profil tetap ada setelah deploy atau restart.

### Live Server (Opsional)

Untuk mengembangkan frontend secara terpisah, buka `frontend/auth.html` dengan ekstensi VS Code Live Server. Halaman akan tersedia di port `5500` dan mengirim permintaan API ke backend lokal pada port `8080`. Jalankan backend bersamaan agar fitur autentikasi dan data dapat digunakan.

### Akses dari Perangkat Lain dengan VS Code Port Forwarding

1. Jalankan backend di perangkat pengembang pada port `8080`.
2. Buka panel **Ports** di VS Code dan teruskan port `8080`.
3. Pilih visibilitas akses yang sesuai; gunakan akses privat atau terbatas untuk aplikasi dengan data akun.
4. Buka alamat forwarded yang diberikan VS Code di perangkat lain. Backend menyajikan halaman dan API dari origin yang sama, sehingga Live Server tidak diperlukan untuk akses lintas perangkat.

## API Utama

| Area | Endpoint |
|---|---|
| Registrasi OTP | `POST /api/register/request-otp`, `POST /api/register/verify-otp` |
| Autentikasi | `POST /api/login`, `POST /api/admin/login`, `POST /api/logout` |
| Daily Activity | `GET`/`POST /api/activities`, `PUT`/`DELETE /api/activities/{id}` |
| Task Management | `GET`/`POST /api/tasks`, `PUT`/`DELETE /api/tasks/{id}` |
| Profil pengguna | `POST /api/profile/avatar`, `PUT /api/profile/name` |
| Dashboard admin | `GET /api/admin/stats`, `GET /api/admin/users`, `GET /api/admin/activities`, `GET /api/admin/backup` |

Endpoint data pengguna memerlukan header `Authorization: Bearer <token>`. Backend menentukan pemilik data dari sesi aktif dan tidak menerima `user_id` dari klien sebagai dasar akses.

Foto profil dibatasi hingga 2 MB dan backend memeriksa signature JPEG, PNG, atau WEBP sebelum menyimpan file. Perubahan nama dibatasi menjadi satu kali setiap tujuh hari. Kolom `last_login_at`, `avatar_url`, dan `last_name_change_at` pada `users`, serta `reminder_sent` pada `tasks` dan `activities`, ditambahkan otomatis saat backend mulai jika belum tersedia. Migrasi menggunakan pemeriksaan `PRAGMA table_info(...)` dan tidak menghapus tabel, kolom, maupun data yang telah ada.

## Catatan Keamanan

- Jangan commit API key Brevo atau kredensial lain ke repository.
- Batasi visibilitas port forwarding hanya kepada perangkat atau pengguna tepercaya.
- Session token aktif berada di memori backend dan tidak bertahan setelah proses server dimulai ulang.
