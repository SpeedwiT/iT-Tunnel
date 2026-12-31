# iT Tunnel (آی‌تی تانل)

**تانل هوشمند، فوق‌سریع و کم‌پینگ به زبان Go برای شبکه‌های ناپایدار و افت پکت شدید IXP**

[English README](README.md)

**iT Tunnel** فقط با کتابخانه استاندارد **Go 1.22** (بدون هیچ وابستگی خارجی) نوشته شده و ۶ پروتکل مهندسی‌شده را زیر نظر یک موتور هوشمند **Auto-Mesh** ترکیب می‌کند. این موتور به‌صورت لحظه‌ای `RTT`، `Jitter` و `Packet Loss` را اندازه‌گیری کرده و همیشه سریع‌ترین و پایدارترین مسیر را انتخاب می‌کند و در صورت اختلال، به‌صورت خودکار جابه‌جا می‌شود.

## ۶ پروتکل هوشمند

| # | پروتکل | لایه | بستر | کاربرد |
|---|---|---|---|---|
| ۱ | **HyperBBR-X** | Performance | UDP | ارسال هوشمند + **Adaptive XOR Parity FEC** (جبران آنی پکت گم‌شده بدون تأخیر Retransmit) |
| ۲ | **QUIC-Masque** | Performance | UDP | دیتاگرام با **0-RTT Connection Migration** برای نوسان IP و NAT |
| ۳ | **Reality-Mux** | Stealth | TCP/TLS 1.3 | رمزنگاری داخل TLS 1.3 هم‌شکل HTTPS عادی برای عبور از DPI |
| ۴ | **Stealth-Raw** | Stealth | TCP | تانل فوق‌سبک `TCP_NODELAY` با فریم AES-256-GCM برای وقتی که UDP محدود است |
| ۵ | **Ghost-DNS** | Survival | DNS/UDP | انتقال فریم رمزنگاری‌شده داخل پکت‌های واقعی DNS (Query / TXT) |
| ۶ | **ICMP-Pulse** | Survival | ICMP/UDP | تانل پالس اضطراری با Checksum واقعی RFC 1071 و Fallback خودکار UDP |

> **نکته فنی صادقانه:** در قطعی کامل فیزیکی/BGP که هیچ پکتی از مرز خارج نشود، هیچ نرم‌افزار تانلی قادر به عبور نیست. پروتکل‌های `Ghost-DNS` و `ICMP-Pulse` برای شرایط محدودیت شدید و لیست‌سفید طراحی شده‌اند که هنوز DNS یا ICMP باز باشد.

## نصب سریع

```bash
curl -fsSL https://raw.githubusercontent.com/SpeedwiT/iT-Tunnel/main/install.sh | bash
sudo ittunnel menu
```

## دستورات اصلی

```bash
ittunnel menu                                   # منوی تعاملی راه‌اندازی ایران و خارج
ittunnel server -c /etc/ittunnel/config.json    # اجرای سرور ایران
ittunnel client -c /etc/ittunnel/config.json    # اجرای کلاینت خارج (Auto-Mesh)
ittunnel protocols                              # نمایش لیست ۶ پروتکل
ittunnel link generate -host YOUR_IRAN_IP       # تولید لینک اتصال ittunnel://
ittunnel bench                                  # بنچمارک FEC و Auto-Mesh
```
