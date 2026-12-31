<div align="center" dir="rtl">

<img src="assets/logo.png" alt="لوگوی iT Tunnel" width="160" style="border-radius: 24px;" />

# iT Tunnel (آی‌تی تانل)

**تانل هوشمند، فوق‌سریع و کم‌پینگ به زبان Go 1.22 با موتور Auto-Mesh — مهندسی‌شده برای شبکه‌های ناپایدار و افت پکت شدید IXP**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(stdlib)-22D3EE?style=flat-square)](#معماری)
[![Protocols](https://img.shields.io/badge/Transports-6%20Smart%20Protocols-6366F1?style=flat-square)](#۶-پروتکل-هوشمند)
[![Encryption](https://img.shields.io/badge/Crypto-AES--256--GCM-10B981?style=flat-square)](#مدل-امنیتی)
[![License](https://img.shields.io/badge/License-MIT-gray?style=flat-square)](LICENSE)

[**English Guide**](README.md) · [**راهنمای فارسی**](README_FA.md)

</div>

---

<div dir="rtl">

## چرا iT Tunnel؟

تانل‌های سنتی تک‌پروتکلی در شرایط افت پکت IXP، نوسان پینگ (Jitter)، محدودیت UDP یا تغییر مسیرهای BGP سریعاً ناپایدار یا قطع می‌شوند. **iT Tunnel** یک باینری فوق‌سبک و **بدون هیچ وابستگی خارجی** به زبان Go است که **۶ پروتکل مهندسی‌شده** را زیر نظر یک موتور تصمیم‌گیر لحظه‌ای (**Auto-Mesh**) مدیریت می‌کند.

- **جابه‌جایی خودکار و هوشمند (Failover):** سنجش لحظه‌ای `RTT`، `Jitter` و `Packet Loss` و انتخاب بهترین و کم‌پینگ‌ترین مسیر به‌صورت خودکار.
- **تصحیح خطای تطبیقی (Adaptive XOR Parity FEC):** با افزایش افت پکت، چگالی پکت‌های Parity به‌صورت هوشمند تنظیم می‌شود تا پکت گم‌شده **بدون تأخیر Retransmit** بازسازی شود.
- **مهاجرت اتصال 0-RTT (Connection Migration):** در صورت تغییر IP یا NAT روی لینک‌های ناپایدار، نشست با توکن احراز هویت‌شده حفظ می‌شود.
- **خالص با کتابخانه استاندارد Go 1.22:** بدون وابستگی خارجی، مصرف حداقل RAM و CPU، و باینری استاتیک سریع.
- **منوی ترمینالی تعاملی و شیک (انگلیسی):** راه‌اندازی سریع سرور ایران، تولید لینک اتصال `ittunnel://`، اتصال سرور خارج، مشاهده وضعیت و بنچمارک داخلی.

---

## معماری

</div>

```mermaid
flowchart LR
    U[User Traffic] --> IR["Iran Entry Node\n(ittunnel server)"]
    IR --> M{"Auto-Mesh Engine\n(RTT / Jitter / Loss)"}
    M -->|Tier 1: Performance| P1["HyperBBR-X (UDP + FEC)"]
    M -->|Tier 1: Performance| P2["QUIC-Masque (0-RTT Roam)"]
    M -->|Tier 2: Stealth| P3["Reality-Mux (TLS 1.3)"]
    M -->|Tier 2: Stealth| P4["Stealth-Raw (TCP_NODELAY)"]
    M -->|Tier 3: Survival| P5["Ghost-DNS (Query/TXT)"]
    M -->|Tier 3: Survival| P6["ICMP-Pulse (Echo/UDP)"]
    P1 & P2 & P3 & P4 & P5 & P6 --> KH["Kharej Client Node\n(ittunnel client)"]
    KH --> T[Target Service]
```

<div dir="rtl">

---

## ۶ پروتکل هوشمند

| # | پروتکل | لایه | بستر | ویژگی فنی |
|---|---|---|---|---|
| ۱ | **HyperBBR-X** | Performance | `UDP` | ارسال بهینه + **Adaptive XOR Parity FEC** (جبران آنی پکت گم‌شده بدون تأخیر ارسال مجدد) + بافر ۲ مگابایتی |
| ۲ | **QUIC-Masque** | Performance | `UDP` | تانل دیتاگرام مشابه RFC 9221/9298 با **0-RTT Connection Migration** برای نوسان IP/NAT |
| ۳ | **Reality-Mux** | Stealth | `TCP / TLS 1.3` | رمزنگاری داخل TLS 1.3 هم‌شکل ترافیک عادی HTTPS با گواهی خودتولید ECDSA یا گواهی دلخواه |
| ۴ | **Stealth-Raw** | Stealth | `TCP` | تانل فوق‌سبک `TCP_NODELAY` با فریم‌های رمزنگاری‌شده AES-256-GCM برای مواقع محدودیت UDP |
| ۵ | **Ghost-DNS** | Survival | `DNS / UDP` | انتقال دیتا با رمزنگاری AES-256-GCM و کدگذاری Base32 داخل پکت‌های واقعی DNS (Query / TXT) |
| ۶ | **ICMP-Pulse** | Survival | `ICMP / UDP` | تانل پالس بقا با Checksum استاندارد RFC 1071 و Fallback خودکار UDP |

### سیاست FEC تطبیقی (`HyperBBR-X`)

| درصد افت پکت لحظه‌ای | نسبت Parity | سربار تأخیر |
|---|---|---|
| کمتر از `1%` | خاموش | صفر |
| `1%` تا `5%` | `1 parity / 6 data` | بسیار کم |
| `5%` تا `12%` | `1 parity / 4 data` | کم |
| `12%` تا `25%` | `1 parity / 3 data` | متوسط |
| `25%` به بالا | `1 parity / 2 data` | بازیابی قوی در افت شدید |

> **نکته فنی صادقانه:** در قطعی کامل فیزیکی یا BGP که هیچ پکتی از مرز خارج نشود، هیچ تانل نرم‌افزاری قادر به برقراری ارتباط نیست. پروتکل‌های `Ghost-DNS` و `ICMP-Pulse` برای محدودیت‌های شدید و شرایط لیست‌سفید طراحی شده‌اند که هنوز ترافیک DNS یا ICMP عبور کند.

---

## نصب و راه‌اندازی سریع

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/SpeedwiT/iT-Tunnel/main/install.sh | bash
sudo ittunnel menu
```

<div dir="rtl">

### مراحل راه‌اندازی با منوی تعاملی

۱. **روی سرور ایران:** دستور `sudo ittunnel menu` را اجرا کنید ← گزینه `[1] Iran Server Setup` ← IP/دامنه عمومی، پورت پایه (پیش‌فرض `7000`) و پورت فوروارد را وارد کنید. لینک `ittunnel://...` نمایش‌داده‌شده را کپی کنید.
۲. **روی سرور خارج:** دستور `sudo ittunnel menu` را اجرا کنید ← گزینه `[2] Kharej Client Setup` ← لینک `ittunnel://...` را جای‌گذاری کنید.
۳. سرویس را اجرا کنید:

</div>

```bash
# سرور ایران
sudo ittunnel server -c /etc/ittunnel/config.json

# سرور خارج
sudo ittunnel client -c /etc/ittunnel/config.json
```

<div dir="rtl">

---

## دستورات خط فرمان (CLI)

| دستور | توضیح |
|---|---|
| `ittunnel menu` | اجرای منوی تعاملی نصب و مدیریت |
| `ittunnel server -c config.json` | اجرای سرور ایران و فوروارد پورت‌ها |
| `ittunnel client -c config.json` | اجرای کلاینت خارج با پایش لحظه‌ای Auto-Mesh |
| `ittunnel protocols` | نمایش لیست ۶ پروتکل به ترتیب اولویت |
| `ittunnel link generate -host IP [-c path]` | تولید لینک اتصال `ittunnel://` |
| `ittunnel link parse <ittunnel://...>` | بررسی محتوای یک لینک اتصال |
| `ittunnel bench` | بنچمارک داخلی Adaptive FEC و Safe-MSS |
| `ittunnel version` | نمایش نسخه نصب‌شده |

---

## مدل امنیتی

- رمزنگاری **AES-256-GCM** در تمامی ۶ پروتکل.
- اشتقاق کلید مجزا برای هر پروتکل با **HMAC-SHA256** از کلید اشتراکی ۲۵۶ بیتی (`PSK`).
- محافظت **Anti-Replay** با پنجره لغزنده ۱۰۲۴ پکتی.
- ذخیره امن فایل کانفیگ با دسترسی `0600`.

---

## بیلد و تست از سورس

</div>

```bash
git clone https://github.com/SpeedwiT/iT-Tunnel.git
cd iT-Tunnel
go vet ./...
go test -v -race ./...
make linux
```

<div dir="rtl">

ورک‌فلو [`.github/workflows/ci.yml`](.github/workflows/ci.yml) به‌صورت خودکار `go vet`، تست‌های `go test -v -race ./...` و بیلد `linux-amd64` و `linux-arm64` را اجرا کرده و روی تگ‌های `v*` ریلیز گیتهاب می‌سازد.

## مجوز

MIT — فایل [LICENSE](LICENSE).

</div>
