
# Secure Auth Demo

Demo register/login/logout dengan Flask + SQLite, dibangun sebagai project belajar
AppSec. sekedar  contoh kontrol keamanan di sekitar autentikasi.





## Kontrol yang diterapkan

- Password di-hash dengan Werkzeug (`generate_password_hash`), tidak pernah
  disimpan plaintext; password minimal 8 karakter.
- Semua query terparameterisasi (`?` placeholder), bukan string formatting —
  payload SQL injection di form login tidak menembus.
- Pesan error login generik ("username atau password salah") untuk user yang
  tidak ada maupun password yang salah, plus dummy hash check supaya timing
  respons mirip (mengurangi username enumeration).
- Session cookie `HttpOnly` + `SameSite=Lax`, masa berlaku sesi 30 menit,
  dan session di-clear + CSRF token dirotasi setelah login berhasil.
- Token CSRF wajib pada semua POST, dibandingkan dengan `hmac.compare_digest`.
- Throttling login: maksimal 5 percobaan gagal per username+IP dalam 15 menit,
  setelah itu 429 (bisa diatur lewat env).
- Security headers: CSP, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`,
  `Cache-Control: no-store` untuk halaman terautentikasi, dan HSTS saat
  cookie Secure aktif.
- Logout hanya lewat POST.
 

[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](https://choosealicense.com/licenses/mit/)



## Tech Stack

Python flask & sqlite


## How to use

Untuk  memakainnya cukup gunakan cmd seperti format dibawah ini

```bash
   pip install -r requirements.txt
    cp .env.example .env   (JANGAN lupa isi SECRET_KEY)
    python3 app.py
```

lalu buka http://127.0.0.1:5000 — database SQLite dibuat otomatis dari
schema.sql
## Hasil tes

![App Screenshot](img/tescsrf.png)

![App Screenshot](img/tessql.png)

