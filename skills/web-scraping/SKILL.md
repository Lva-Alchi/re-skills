---
name: web-scraping-agent
description: Panduan operasional dan arsitektur web scraping tingkat produksi untuk AI agent. Gunakan ketika agen diminta mengekstrak data dari situs web, memilih tools scraping (HTTP client, parser, browser automation, AI-native extractor), menangani halaman dinamis berbasis JavaScript, mengelola sesi login atau cookie, memilih strategi proxy, serta mencegah pemblokiran IP, CAPTCHA, dan akun ter-ban secara etis dan terkendali.
---

# Web Scraping Agent

Panduan ini mengatur standar kerja AI agent untuk mengekstrak data web secara andal, efisien, patuh etika, dan tahan terhadap pemblokiran IP maupun akun ter-ban. Prinsip utamanya adalah selalu menggunakan pendekatan paling ringan yang berhasil sebelum beralih ke otomatisasi browser atau proxy berbayar.

## Kapan Digunakan

Gunakan skill ini saat agen menghadapi tugas berikut:

- Mengambil data terstruktur (JSON, CSV, tabel, artikel, katalog) dari satu halaman atau banyak halaman web.
- Memilih stack web scraping yang tepat untuk situs statis, Single-Page Application (SPA), atau situs dengan proteksi anti-bot.
- Merancang crawler skala menengah hingga besar dengan rate limiting, retry, dan caching.
- Mengelola sesi autentikasi (login/cookie) agar akun tidak terkena suspend atau ban.
- Mendiagnosis kegagalan scraping seperti HTTP 403, HTTP 429, halaman kosong akibat JavaScript, atau tantangan CAPTCHA.

## Persyaratan Sebelum Mulai

Pastikan prasyarat teknis dan kepatuhan berikut terpenuhi sebelum menjalankan scraper:

### Persyaratan Teknis

- **Runtime:** Python 3.10+ (disarankan untuk ekosistem scraping paling matang) atau Node.js 18+ jika menggunakan Playwright/Puppeteer berbasis JS.
- **Lingkungan terisolasi:** Gunakan virtual environment (`venv` atau `uv`) agar versi browser binary dan library HTTP tidak bentrok.
- **Penyimpanan & logging:** Siapkan direktori cache lokal dan log terstruktur (URL, status HTTP, latensi, jumlah percobaan, waktu eksekusi) untuk audit dan pemulihan saat gagal.
- **Kredensial aman:** Simpan API key, kredensial login, dan URL proxy di environment variable (`.env`), jangan pernah menulis kredensial langsung di dalam kode atau commit ke repositori.

### Persyaratan Kepatuhan & Etika

- **Cek API resmi terlebih dahulu:** Permintaan scraping terbaik adalah yang tidak perlu dikirim. Periksa apakah target menyediakan REST/GraphQL API publik atau ekspor massal (CSV/JSON) sebelum melakukan parsing HTML.
- **Periksa `robots.txt` dan Terms of Service (ToS):** Baca `/robots.txt` untuk mengetahui path yang dilarang dan nilai `Crawl-delay`. Patuhi batas yang ditetapkan dalam ToS untuk menghindari risiko hukum dan pemblokiran permanen.
- **Lindungi data pribadi (PII):** Hindari mengumpulkan data sensitif atau informasi pribadi yang tidak diminta atau melanggar regulasi privasi (seperti UU PDP atau GDPR).
- **Hormati kapasitas server target:** Jalankan scraping skala besar di luar jam sibuk (off-peak hours) agar tidak menurunkan performa situs bagi pengguna asli.

## Matriks Pemilihan Tools (Apa untuk Apa & Cara Pakainya)

Gunakan satu alat default untuk tiap lapisan kebutuhan. Jangan menggunakan browser headless jika permintaan HTTP biasa sudah cukup.

| Kategori / Skenario | Tool Default | Keunggulan Utama | Cara Pakai Singkat |
| :--- | :--- | :--- | :--- |
| API internal / halaman statis ringan | `httpx` + `BeautifulSoup` (atau `lxml`) | Sangat ringan, cepat, mendukung HTTP/2 & async, toleran terhadap HTML tidak rapi | Ambil HTML/JSON lewat `httpx.AsyncClient`, lalu parse elemen dengan CSS selector di BeautifulSoup (`lxml` untuk volume besar). |
| Situs sensitif terhadap TLS fingerprinting | `curl_cffi` | Meniru TLS/JA3/HTTP2 fingerprint browser asli (Chrome, Safari, Edge) dengan kecepatan mendekati `aiohttp` | Ganti import `requests` dengan `from curl_cffi import requests`, lalu kirim request dengan parameter `impersonate="chrome"`. |
| Crawling skala besar & arsip situs | `Scrapy` | Framework async lengkap dengan antrean request, throttling otomatis, middleware proxy/retry, dan ekspor JSON/CSV | Buat Spider, aktifkan `AUTOTHROTTLE_ENABLED = True`, atur `CONCURRENT_REQUESTS_PER_DOMAIN`, dan tambahkan middleware rotasi proxy. |
| Situs dinamis (React/Vue/Angular, klik, scroll) | `Playwright` | API konsisten (Python/Node.js), auto-wait elemen, dukungan Chromium/Firefox/WebKit, lebih modern dari Selenium | Jalankan `async_playwright()`, tangkap response XHR/fetch via `page.on("response")` jika data tersedia dalam format JSON. |
| Browser stealth ringan (drop-in Playwright) | `Patchright` | Menambal kebocoran otomatisasi Chromium (`Runtime.enable`, console API, flag driver) tanpa plugin JS tambahan | Gunakan sebagai pengganti langsung Playwright (`pip install patchright && patchright install chrome`). Gunakan binary Chrome asli, bukan Chromium bawaan. |
| Target anti-bot berat (volume rendah-menengah) | `Camoufox` | Fork Firefox yang memodifikasi fingerprint langsung di level engine browser, bukan injeksi skrip JS | Install `pip install -U "camoufox[geoip]"`, lalu aktifkan `geoip=True` agar timezone dan locale otomatis cocok dengan IP proxy. |
| Ekstraksi AI-native ke Markdown/JSON | `Crawl4AI` (self-hosted) atau `Firecrawl` (API) | Mengubah halaman JS kompleks menjadi Markdown/JSON siap pakai untuk LLM tanpa menulis CSS selector yang rapuh | Gunakan Crawl4AI bila ingin kontrol lokal berbasis Playwright + LLM. Gunakan Firecrawl API untuk pipeline cepat tanpa mengelola infrastruktur browser. |
| Legacy cross-browser / migrasi skrip lama | `Selenium` | Dukungan lintas browser luas dan ekosistem lama yang besar | Hanya pakai bila sistem lama wajib memakai Selenium; untuk proyek baru, utamakan Playwright atau Patchright. |

### Aturan Eskalasi Tools

Ikuti urutan eskalasi ini untuk menekan biaya komputasi dan risiko deteksi:

1. **API resmi / ekspor massal** -> gagal atau tidak ada:
2. **Hidden JSON / API internal / `__NEXT_DATA__` / JSON-LD** -> tidak tersedia:
3. **`httpx` atau `curl_cffi` + `BeautifulSoup`/`lxml`** -> konten kosong karena JavaScript:
4. **`Playwright` (atau `Crawl4AI`)** -> terdeteksi sebagai bot meski sudah memakai browser:
5. **`Patchright` dengan Chrome asli** -> masih diblokir pada target bernilai tinggi dan volume rendah:
6. **`Camoufox` + Residential/ISP proxy dengan `geoip=True`**.

## Alur Kerja Standar (7 Langkah)

1. **Verifikasi akses & cakupan:** Pastikan target, daftar kolom data, frekuensi pengambilan, dan apakah memerlukan login. Periksa `robots.txt`, ToS, serta ketersediaan API resmi.
2. **Inspeksi jaringan sebelum menulis selector:** Buka tab Network pada DevTools (filter Fetch/XHR) untuk mencari endpoint JSON internal, serta periksa sumber HTML untuk tag `<script type="application/ld+json">` atau `<script id="__NEXT_DATA__">`. Data JSON jauh lebih stabil daripada HTML.
3. **Pilih tool paling ringan:** Terapkan aturan eskalasi di atas. Jika menggunakan browser, blokir resource yang tidak perlu (gambar, font, media, tracker) kecuali situs menggunakannya sebagai sinyal deteksi bot.
4. **Terapkan rate limiting dan retry aman:** Mulai dengan delay konservatif (misalnya 3 hingga 10 detik per domain pada target sensitif, atau sesuai `Crawl-delay`). Batasi konkurensi per domain dan gunakan exponential backoff dengan jitter.
5. **Kelola cache & deduplikasi:** Simpan hash URL dan respons mentah di cache lokal agar agent tidak pernah mengambil ulang halaman yang sama saat proses diulang atau diperbaiki.
6. **Validasi data saat ekstraksi:** Periksa tipe data, field wajib yang kosong, anomali panjang teks, dan duplikat baris. Simpan metadata asal (URL sumber, timestamp pengambilan, status HTTP) bersama setiap record.
7. **Tangani error sebagai sinyal:** Jangan memaksa menembak ulang endpoint yang membalas 403, 429, atau CAPTCHA. Catat kegagalan, turunkan kecepatan, evaluasi fingerprint/proxy, danhentikan loop jika batas percobaan tercapai.

## Strategi Proxy (Anti-Blokir IP)

Sistem anti-bot modern menilai alamat IP berdasarkan ASN (jaringan pemilik IP). Pilih jenis proxy sesuai tingkat proteksi target dan kebutuhan sesi:

| Jenis Proxy | Karakteristik & ASN | Cocok Untuk | Risiko & Model Biaya |
| :--- | :--- | :--- | :--- |
| Datacenter | IP server cloud (AWS, OVH, Hetzner); cepat dan murah | Situs tanpa proteksi ketat, dokumentasi publik, testing awal | Mudah terdeteksi dari daftar ASN hosting. Umumnya biaya per IP atau bandwidth longgar. |
| Static Residential (ISP) | IP statis di infrastruktur cepat, tetapi terdaftar pada ASN ISP rumahan | **Akun login, keranjang belanja, dan sesi panjang (stateful)** | Kepercayaan tinggi dan IP konsisten sehingga minim pemicu verifikasi ulang. Biaya per IP. |
| Rotating Residential | IP dari perangkat konsumen asli; pool sangat besar dan lokasi beragam | Target proteksi ketat tanpa login, scraping katalog/harga lintas kota | Paling tahan blokir, tetapi lebih lambat dan mahal (biasanya ditagih per GB). |

## Langkah Pencegahan Akun Ter-ban & Pemblokiran

Pemblokiran akun hampir selalu disebabkan oleh ketidakwajaran perilaku, perpindahan IP drastis, atau ketidakkonsistenan fingerprint. Terapkan seluruh perlindungan berikut:

### 1. Gunakan Session Cookies, Hindari Login Berulang

- Login otomatis yang dilakukan berulang kali dalam waktu singkat adalah pemicu ban paling umum.
- Ambil atau simpan state sesi (`cookies` / `localStorage` atau `storage_state` di Playwright) dari login yang sah, lalu gunakan kembali pada sesi scraping berikutnya hingga kedaluwarsa.
- Gunakan **1 akun = 1 IP statis (ISP proxy) = 1 profil browser tetap**. Jangan pernah membagi satu akun ke banyak IP rotating atau banyak negara dalam waktu berdekatan.

### 2. Jaga Konsistensi Fingerprint (Network hingga Browser)

- **Cocokkan TLS dengan User-Agent:** Memakai User-Agent Chrome terbaru dengan TLS handshake standar Python `requests` adalah sinyal bot yang langsung terdeteksi. Gunakan `curl_cffi` atau browser asli.
- **Cocokkan Lokasi IP dengan Timezone & Locale:** Jika proxy berada di Indonesia (WIB), pastikan timezone browser (`Asia/Jakarta`), bahasa (`id-ID`/`en-US`), dan koordinat geolokasi selaras. Pada Camoufox, aktifkan `geoip=True`.
- **Pertahankan urutan header HTTP:** Sertakan header standar browser (`Accept`, `Accept-Language`, `Sec-CH-UA`, `Sec-Fetch-*`, `Referer`) secara konsisten sesuai versi browser yang ditiru.

### 3. Perilaku Mirip Manusia (Behavioral Hygiene)

- **Rate limiting dengan jitter:** Jangan memakai jeda konstan persis setiap 2,00 detik. Gunakan jeda acak (misalnya `random.uniform(3.5, 8.2)` detik) dan jeda istirahat berkala setiap puluhan request.
- **Batasi kuota harian per akun:** Lakukan warm-up untuk akun baru (aktivitas ringan bertahap selama beberapa hari) sebelum menjalankan ekstraksi rutin.
- **Navigasi wajar:** Pada browser automation, gunakan scroll bertahap, tunggu elemen tampil penuh sebelum berinteraksi, dan hindari langsung membuka ratusan URL dalam urutan linear yang kaku.

### 4. Penanganan Sinyal HTTP 403, 429, dan CAPTCHA

Perlakukan status error sebagai sinyal untuk mundur sementara, bukan tantangan untuk ditembak terus:

- **HTTP 429 (Too Many Requests):** Patuhi header `Retry-After` jika tersedia. Terapkan capped exponential backoff dengan jitter dan turunkan konkurensi domain.
- **HTTP 403 (Forbidden) atau tantangan CAPTCHA:** Hentikan request paralel dari sesi/akun tersebut. Periksa apakah fingerprint bocor, cookie kedaluwarsa, atau IP masuk daftar blokir. Jangan mengeksekusi retry tak terbatas karena akan menghabiskan kuota proxy dan memicu ban akun permanen.
- **Circuit breaker:** Hentikan tugas secara otomatis dan kirim notifikasi ke operator jika tingkat error melewati ambang (misalnya > 10% dari 50 request terakhir) atau muncul 3 CAPTCHA berturut-turut.

## Template Pola Retry & Rate Limiting (Python)

Gunakan pola backoff terbatas dan pengecekan header `Retry-After` berikut pada HTTP client:

```python
import random
import time
from curl_cffi import requests

def fetch_with_backoff(url, session, headers=None, proxies=None, max_attempts=4):
    for attempt in range(max_attempts):
        resp = session.get(
            url,
            headers=headers,
            proxies=proxies,
            impersonate="chrome",
            timeout=20,
        )
        if resp.status_code == 200:
            return resp
        if resp.status_code == 429:
            retry_after = resp.headers.get("Retry-After")
            wait = float(retry_after) if retry_after and retry_after.isdigit() else (2 ** attempt) * 3
            time.sleep(wait + random.uniform(0.5, 2.0))
            continue
        if resp.status_code in (403, 503):
            if attempt == max_attempts - 1:
                raise RuntimeError(f"Blocked or unavailable ({resp.status_code}) on {url}")
            time.sleep((2 ** attempt) * 5 + random.uniform(1.0, 3.0))
            continue
        resp.raise_for_status()
    raise RuntimeError(f"Max retries exceeded for {url}")
```

## Gotchas & Kesalahan Umum

- **Tertipu status `200 OK`:** Banyak WAF modern mengembalikan HTTP 200 yang isinya halaman tantangan bot atau CAPTCHA. Selalu validasi keberadaan elemen data utama di dalam respons, bukan hanya kode status HTTP.
- **Selector CSS rapuh:** Hindari selector berbasis class acak hasil bundler frontend (seperti `.css-1a2b3c`). Prioritaskan data JSON, atribut semantik (`data-testid`, `itemprop`), atau struktur DOM stabil.
- **Menggunakan Rotating Proxy pada akun login:** Mengganti IP di tengah sesi autentikasi akan langsung memicu sistem keamanan akun (logout paksa, verifikasi OTP, hingga suspend permanen).
- **Menghapus `Retry-After` atau memakai `while True` tanpa batas:** Loop retry tanpa batas pada situs yang sedang memblokir IP akan memperburuk reputasi IP dan membakar biaya bandwidth proxy.
- **Tidak memisahkan ekstraksi dari penyimpanan:** Simpan respons mentah lebih dulu sebelum melakukan transformasi agar Anda bisa memperbaiki parser tanpa mengambil ulang halaman dari server target.

## Checklist Verifikasi Sebelum Produksi

- [ ] Sudah memeriksa ketersediaan API resmi, `robots.txt`, dan ToS situs target.
- [ ] Sudah menggunakan tool paling ringan yang berhasil (HTTP/JSON sebelum browser).
- [ ] Kredensial dan URL proxy disimpan di environment variable, bukan hardcoded.
- [ ] Rate limit dengan jitter acak dan batas konkurensi per domain sudah aktif.
- [ ] Circuit breaker untuk HTTP 403/429/CAPTCHA dan batas `max_attempts` sudah terpasang.
- [ ] Untuk akun login, sesi cookie disimpan ulang dan dipasangkan dengan 1 ISP proxy statis.
- [ ] Respons `200 OK` diverifikasi terhadap isi data (bukan halaman CAPTCHA) dan bebas duplikat.
- [ ] Cache, logging terstruktur, dan metadata sumber (URL + timestamp) sudah tercatat.
