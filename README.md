# Mikrotik-Tunnel-Monitor
Tunnel-Monitor Script
# MikroTik TunnelMonitor 🛡️

واچ‌داگ خودکار تانل‌های میکروتیک (GRE / EoIP / IPIP / L2TP / WireGuard) با ریکاوری خودکار و مانیتورینگ مرکزی روی **Uptime Kuma**.

> تشخیص دو لایه‌ی خرابی تانل → ری‌استارت خودکار → گزارش وضعیت به Uptime Kuma با نام روتر و نام تانل‌های خراب — بدون هشدار کاذب.

---

## ✨ قابلیت‌ها

- **تشخیص دو لایه:**
  - **لایه ۱ (Running Check):** همه‌ی اینترفیس‌های تانل (بر اساس *نوع*) بررسی می‌شوند؛ هر تانل `running=no` خراب محسوب می‌شود — حتی اگر route آن inactive شده باشد.
  - **لایه ۲ (Ping Check):** تانل‌هایی که ظاهراً بالا هستند ولی ترافیک رد نمی‌کنند (هنگ)، با پینگ دومرحله‌ای از داخل خود تانل به gateway شناسایی می‌شوند.
- **ریکاوری خودکار:** disable → delay 2s → enable روی اینترفیس خراب.
- **شمارنده‌ی خرابی (Fail Counter):** اگر تانلی ۵ بار پشت‌سرهم ری‌استارت شود، لاگ `error` با پیام `CHECK MANUALLY` ثبت می‌شود.
- **گزارش به Uptime Kuma (Push):** یک مانیتور Push به‌ازای هر روتر؛ پیام شامل identity روتر و نام تانل‌های خراب.
- **نصب پارامتریک:** فایل `tunnelmonitor-install.rsc` برای همه‌ی سرورها یکسان است؛ فقط لینک push هر سرور را می‌دهید.
- **مقاوم در برابر ری‌بوت:** لینک Kuma بعد از هر ری‌استارت خودکار بازیابی می‌شود؛ هیچ اجرای دستی لازم نیست.

---

## 🏗 معماری

```
┌────────────┐  push (status=up/down + msg)   ┌──────────────────┐
│ MikroTik 1 │ ─────────────────────────────▶ │                  │
├────────────┤                                │   Uptime Kuma    │──▶ Notification
│ MikroTik 2 │ ─────────────────────────────▶ │  (Push monitor   │    (Telegram/SMS/...)
├────────────┤                                │   per router)    │
│ MikroTik N │ ─────────────────────────────▶ │                  │
└────────────┘                                └──────────────────┘
  هر روتر: اسکریپت TunnelMonitor هر ۱ دقیقه تانل‌های خودش را چک و در صورت خرابی ری‌استارت می‌کند
```

**منطق هشدار:** مانیتور Push فقط وقتی سبز می‌ماند که روتر صریحاً بگوید «همه‌ی تانل‌ها سالم‌اند». اگر تانلی خراب باشد پیام `status=down` با نام تانل می‌رسد، و اگر **کل روتر** از دسترس خارج شود (هنگ/قطع برق) heartbeat قطع شده و Kuma باز هم هشدار می‌دهد. ✅ بدون هشدار کاذب، چون تصمیم‌گیرنده منطق دقیق خود اسکریپت است نه پینگ خام.

---

## 📋 پیش‌نیازها

| مورد | توضیح |
|---|---|
| RouterOS | نسخه **v7** (به‌دلیل `/routing table` و فرمت `immediate-gw`) |
| Uptime Kuma | نصب‌شده و در دسترس روترها (پورت پیش‌فرض 3001) |
| نام‌گذاری تانل‌ها | برای لایه‌ی پینگ، نام تانل باید با `gre` / `eoip` / `l2tp` / `ipip` / `wg` شروع شود |
| Identity روتر | یکتا و بدون کاراکترهای `& # ?` — بررسی: `/system identity print` |

### انواع تانل پشتیبانی‌شده

| نوع | لایه Running | لایه Ping |
|---|---|---|
| GRE | ✅ | ✅ (نام با `gre`) |
| EoIP | ✅ | ✅ (نام با `eoip`) |
| IPIP | ✅ | ✅ (نام با `ipip`) |
| L2TP Client (`l2tp-out`) | ✅ | ✅ (نام با `l2tp`) |
| WireGuard | ✅ * | ✅ (نام با `wg`) |
| PPTP / SSTP / OVPN | ❌ | ❌ |

\* WireGuard همیشه `running=yes` نشان می‌دهد؛ تشخیص خرابی آن فقط با لایه‌ی پینگ ممکن است — حتماً route فعالی از داخل تانل wg داشته باشید.

> **نکته:** L2TP سمت سرور (session های dynamic ورودی) قابل ری‌استارت با این روش نیست؛ ریکاوری آن با اسکریپتِ نصب‌شده روی روتر **کلاینت** همان تانل انجام می‌شود. پس نصب روی همه‌ی روترها = پوشش کامل.

---

## 🚀 نصب

### ۱. ساخت مانیتور در Uptime Kuma

1. **Add New Monitor** → Type: **Push**
2. Friendly Name: نام سرور (مثلاً `MT-Tehran-1`)
3. **Heartbeat Interval:** `120` ثانیه (دو برابر interval اسکریپت تا یک اجرای جامانده هشدار کاذب ندهد)
4. **Retries:** `1`
5. *(اختیاری)* **Resend Notification if Down X times consecutively:** مقدار `3-5` برای دریافت یادآوری در طول قطعی‌های طولانی (پیش‌فرض `0` = فقط یک نوتیفیکیشن در هر قطعی)
6. لینک Push را کپی کنید (شبیه `http://KUMA:3001/api/push/XXXXXXXX?status=up&msg=OK&ping=`)

برای سرورهای بعدی: روی مانیتور موجود **Clone** بزنید تا تنظیمات کپی شود و token جدید خودکار ساخته شود.

### ۲. نصب روی روتر — فقط ۲ دستور

فایل `tunnelmonitor-install.rsc` را روی روتر آپلود کنید (drag & drop در WinBox → Files) و در ترمینال:

```routeros
:global kumaPush "http://KUMA_IP:3001/api/push/XXXXXXXX"
/import tunnelmonitor-install.rsc
```

> لینک را همان‌طور که از Kuma کپی کردید پیست کنید — بخش `?status=up&...` به‌صورت خودکار حذف می‌شود.
> اگر `kumaPush` را ست نکرده باشید، نصاب با پیام راهنما متوقف می‌شود و نصب ناقص انجام نمی‌شود.

### اجزایی که نصب می‌شود

| جزء | نوع | وظیفه |
|---|---|---|
| `TunnelMonitor` | script | واچ‌داگ تانل‌ها + push به Kuma |
| `TunnelMonitorConfig` | script | نگهداری لینک Kuma (ماندگار بعد از ری‌بوت) |
| `TunnelMonitorSched` | scheduler | اجرای اسکریپت هر ۱ دقیقه (`start-time=startup`) |
| `TunnelMonitorBoot` | scheduler | بازیابی لینک Kuma بعد از هر بوت |

نصاب در پایان یک اجرای تستی هم انجام می‌دهد؛ خروجی `status: finished` یعنی push موفق بوده است.

### ۳. تأیید نصب

```routeros
/system script run TunnelMonitor
/log print where message~"TunnelMonitor"
/system scheduler print detail where name=TunnelMonitorSched
```

مانیتور در Kuma باید سبز شود با پیام `<identity>: OK`.

---

## 🔀 آدرس‌دهی: کدام روتر به کدام آدرس push بزند؟

| روتر | آدرس push | دلیل |
|---|---|---|
| روترهای راه دور | آدرس عمومی (مستقیم یا از طریق dst-nat) | مسیر عادی |
| روتری که Kuma پشت آن است | **آدرس داخلی/کانتینر** | در RouterOS قانون dst-nat روی ترافیک تولیدشده توسط خود روتر (chain `output`) اعمال نمی‌شود؛ fetch محلی به آدرس عمومی `Connection refused` می‌گیرد |

تغییر آدرس روی یک روتر بدون نصب مجدد:

```routeros
:global kumaPush "http://INTERNAL_IP:3001/api/push/XXXXXXXX"
/system script set TunnelMonitorConfig source=(":global kumaPush \"" . $kumaPush . "\"")
/system script run TunnelMonitor
```

---

## 🐳 نکات استقرار Kuma در Docker (پشت میکروتیک)

### ۱. آسیمتریک روتینگ egress داکر

اگر ترافیک خروجی کانتینرها را با mangle از تانل عبور می‌دهید (مثلاً برای دسترسی به Telegram API)، مارک کردن *کل* egress باعث می‌شود **جوابِ** درخواست‌های push ورودی هم از تانل خارج شود → handshake ناقص → `status: failed`.

**راه‌حل — فقط کانکشن‌هایی که خود کانتینر شروع کرده مارک شوند:**

```routeros
/ip firewall mangle
add chain=prerouting src-address=172.17.0.0/24 connection-state=new connection-mark=no-mark \
    dst-address-type=!local action=mark-connection new-connection-mark=docker-out passthrough=yes
add chain=prerouting src-address=172.17.0.0/24 connection-mark=docker-out \
    action=mark-routing new-routing-mark=docker-egress passthrough=no
```

کانکشن push را روتر راه دور شروع کرده، پس مارک نمی‌گیرد و جوابش از مسیر عادی برمی‌گردد. ✅

### ۲. IP کانتینر را ثابت کنید

اگر روتر محلی مستقیم به IP کانتینر push می‌زند، آن IP با recreate شدن کانتینر عوض می‌شود. در docker-compose آدرس ثابت تعریف کنید، یا پورت را publish کنید (`3001:3001`) و به IP خود سرور push بزنید.

### ۳. امنیت 🔒

dst-nat عمومی به Kuma یعنی صفحه‌ی لاگین پنل روی اینترنت باز است. دسترسی را به IP روترهای خودتان محدود کنید:

```routeros
/ip firewall address-list
add list=kuma-clients address=ROUTER_1_IP comment="MT-1"
add list=kuma-clients address=ROUTER_2_IP comment="MT-2"

/ip firewall nat set [find comment~"kuma"] src-address-list=kuma-clients
```

---

## 📖 مرجع پیام‌های لاگ

| پیام | سطح | معنی |
|---|---|---|
| `<tunnel> DOWN (fail #N) -> Restart` | warning | تانل خراب تشخیص داده شد و ری‌استارت شد |
| `<tunnel> Recovered` | info | تانلی که قبلاً خراب بود، سالم شد |
| `<tunnel> restarted N times - CHECK MANUALLY` | error | ۵ بار ری‌استارت پشت‌سرهم؛ مشکل ریشه‌ای است (مثلاً سمت مقابل down است) |
| `Interface not found: <name>` | warning | route ای به اینترفیسی اشاره می‌کند که وجود ندارد |
| `Kuma push failed` | warning | سرور Kuma در دسترس نیست (خرابی تانل‌ها همچنان مدیریت می‌شود) |
| `kumaPush not set - skipping push` | warning | لینک Kuma تنظیم نشده؛ نصب را با `kumaPush` تکرار کنید |

---

## 🔧 عیب‌یابی

| علامت | علت احتمالی | راه‌حل |
|---|---|---|
| `failure: resolving error` | کاراکتر اضافه در URL (مثل `<` یا کوتیشن هوشمند `”`) | URL را در ادیتور ساده چک کنید؛ فقط از Notepad/VS Code کپی کنید نه Word |
| `failure: Connection refused` | پورت publish نشده یا Kuma فقط روی localhost گوش می‌دهد | `docker ps` (ستون PORTS باید `0.0.0.0:3001->3001` باشد) و `ss -tlnp \| grep 3001` |
| `failure: timeout` | فایروال سرور یا مسیر شبکه بسته است | `ufw status` / iptables و مسیر بین روتر و سرور |
| `Fetch failed with status 302` | تست به آدرس ریشه‌ی Kuma زده‌اید | این یعنی ارتباط برقرار است! endpoint پوش (`/api/push/...`) جواب 200 می‌دهد |
| push از روترهای دیگر OK ولی از روتر جلوی Kuma خطا | محدودیت dst-nat روی ترافیک خود روتر | روتر محلی از آدرس داخلی استفاده کند (بخش آدرس‌دهی) |
| سورس اسکریپت پر از `\r` است | کپی متن چندخطی با line ending ویندوزی در ترمینال | از فایل rsc استفاده کنید یا نسخه‌ی تک‌خطی را پیست کنید |
| تانل disable شده ری‌استارت نمی‌شود | رفتار عمدی؛ `disabled` = تصمیم ادمین | برای تست، تانل را از **سمت مقابل** down کنید |
| فقط یک نوتیفیکیشن در کل قطعی | رفتار استاندارد Kuma (هشدار روی تغییر وضعیت) | گزینه‌ی **Resend Notification** مانیتور را روی `3-5` بگذارید |
| هیچ لاگی ثبت نمی‌شود | همه‌ی تانل‌ها سالم‌اند (حالت OK عمداً silent است) | تست: `:foreach r in=[/ip route find where active=yes] do={:put [/ip route get $r immediate-gw]}` — خروجی باید شامل `IP%tunnel-name` باشد |

### شبیه‌سازی خرابی برای تست

تانل را از **سمت مقابل** disable کنید (disable محلی عمداً نادیده گرفته می‌شود). ظرف ۱-۲ دقیقه:

1. لاگ `DOWN (fail #1) -> Restart` در روتر
2. قرمز شدن مانیتور Kuma با نام تانل در پیام
3. بعد از enable مجدد: لاگ `Recovered` و سبز شدن مانیتور

---

## ❓ سؤالات متداول

**بعد از ری‌بوت روتر باید کاری کرد؟**
خیر. `TunnelMonitorBoot` لینک Kuma را بازیابی می‌کند و `TunnelMonitorSched` (با `start-time=startup`) اجرا را از سر می‌گیرد. خود اسکریپت هم اگر لینک را خالی ببیند، `TunnelMonitorConfig` را صدا می‌زند (ضربه‌گیر دوم).

**چرا تانل‌های disable شده روشن نمی‌شوند؟**
`disabled` یعنی تصمیم آگاهانه‌ی ادمین. اگر اسکریپت آن‌ها را روشن می‌کرد، هرگز نمی‌توانستید تانلی را برای تعمیر خاموش نگه دارید و مکانیزم ریکاوری (disable/enable) هم با خودش تداخل پیدا می‌کرد.

**چرا یک مانیتور به‌ازای هر روتر و نه هر تانل؟**
پیام push نام تانل‌های خراب را دارد، پس چیزی از دست نمی‌رود و تعداد مانیتورها حداقل می‌ماند. اگر برای تانل خاصی نمودار uptime جدا خواستید، فقط برای همان یک مانیتور Push اضافه کنید (مدل ترکیبی).

**چرا یک token برای همه‌ی روترها نمی‌شود؟**
مانیتور Push یک وضعیت واحد دارد: `up` یک روتر، `down` روتر دیگر را می‌پوشاند و مرگ کامل یک روتر پشت heartbeat بقیه پنهان می‌ماند.

**اگر تعداد تانل‌ها خیلی زیاد شد؟**
هر پینگ fail حدود ۳ ثانیه طول می‌کشد. اگر اجرای اسکریپت به یک دقیقه نزدیک شد، interval scheduler را به `2m` و Heartbeat Interval کوما را به ~۲ برابر آن افزایش دهید.

---

## 📁 فایل‌های ریپو

| فایل | توضیح |
|---|---|
| `tunnelmonitor-install.rsc` | نصاب کامل (اسکریپت + scheduler ها + اجرای تستی) |
| `README.md` | همین مستند |

## ⚙️ سازگاری

- RouterOS **v7.x** — تست‌شده روی v7 (در v6 فرمت `immediate-gw` متفاوت است و لایه‌ی پینگ کار نمی‌کند)
- Uptime Kuma **v1.x / v2.x** (مانیتور Push)
