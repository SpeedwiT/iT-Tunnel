<p align="center">
  <img src="assets/logo.png" alt="iT Tunnel Logo" width="160"/>
</p>

<h1 align="center">iT Tunnel</h1>

<p align="center">
  <b>تانل هوشمند، کم‌پینگ و ضد-دراپ لایه ۳ — مهندسی‌شده برای وضعیت محدود اینترنت ایران</b><br/>
  خالص با Go 1.22 · رمزنگاری AES-256-GCM · فریم‌گذاری خود-همگام‌ساز · آپدیت با SHA-256
</p>

<p align="center">
  <a href="README.md">🇬🇧 English README</a> ·
  <a href="https://github.com/SpeedwiT/iT-Tunnel/releases/tag/v1.0.0">📦 ریلیز v1.0.0</a>
</p>

---

## ۴ پروتکل تست‌شده و زنده (`v1.0.0`)

تمامی پروتکل‌های قدیمی TCP/UDP/DNS که پس از هندشیک روی مسیرهای محدود دراپ می‌شدند حذف شدند. **iT Tunnel** فقط شامل **۴ پروتکل واقعی و تست‌شده در لایه ۳** است:

| # | پروتکل | بستر انتقال | پینگ | جیتر | لاست | دانلود زنده (خارج → ایران) |
| :-: | :--- | :--- | :---: | :---: | :---: | :---: |
| 1 | **ICMP-Pulse** | `ip4:icmp` واقعی با هدر جهتی `iTQ1`/`iTA1` | `40ms` | `0ms` | `0%` | `30.67 Mbps` (پیک `55.92`) |
| 2 | **ESP-Raw** | `ip4:50` واقعی (IPsec ESP بدون تداخل کرنل) | `41ms` | `2ms` | `0%` | `30.31 Mbps` |
| 3 | **Titan-L3** | ترکیب همزمان `ESP (50) + ICMP` + پشتیبان `AH (51)` | `41ms` | `3ms` | `0%` | `19.34 Mbps` (پیک `55.23`) |
| 4 | **Emergency-Core** | ترکیب اضطراری `AH (51) + ESP (50)` + `IPCOMP/UDP-Lite` | `40ms` | `1ms` | `0%` | `29.50 Mbps` (پیک `31.06`) |

## ویژگی‌های کلیدی

- **فریم‌گذاری خود-همگام‌ساز (`0xA7 0x5E`):** گم شدن یا جابه‌جایی یک پکت دیگر هیچ‌وقت کل تانل را برای بقیه کاربران قطع نمی‌کند.
- **فریم اتمی `1000B` + `TCP_NODELAY` + `1.5s WriteDeadline` + `90s IdleTimeout`:** یک گوشی کند هرگز کل تانل را قفل نمی‌کند.
- **ضد-تکرار مستقل (`ReplayGuard`)** برای هر نشست روی هر ۴ پروتکل.
- **لینک اشتراک‌گذاری کوتاه (`iT-Tunnel://`)** با bitmask پروتکل انتخاب‌شده.
- **چند-تانلی خودکار روی `systemd`:** روشن شدن خودکار پس از ریبوت سرور.
- **عیب‌یاب و تعمیر خودکار (`ittunnel doctor --fix`):** بررسی سوکت‌های raw، تنظیم خودکار BBR / `fq` / بافر `256MB` و ریستارت سرویس‌های متوقف‌شده.

## نصب سریع

```bash
curl -fsSL https://raw.githubusercontent.com/SpeedwiT/iT-Tunnel/main/install.sh | bash
sudo ittunnel menu
```

## دستورات کاربردی

```bash
ittunnel menu                    # منوی گرافیکی قرمز و مشکی
ittunnel test [-c config.json]   # تست پینگ، جیتر، لاست و سرعت دانلود
ittunnel doctor [--fix]          # بررسی و تعمیر خودکار BBR، سوکت‌ها و سرویس‌ها
ittunnel update [-y]             # آپدیت امن با تأیید SHA-256 از گیتهاب
ittunnel protocols               # نمایش ۴ پروتکل فعال
ittunnel version                 # نمایش نسخه (v1.0.0)
```

## سازنده

طراحی و توسعه توسط **SpeediT**.
