# رلهٔ تلگرام با Cloudflare Worker

وقتی روتر از هیچ تانلی به تلگرام نمی‌رسد (مثلاً سرور تک‌تانل که تانلش قطع شده)، پیام را به این Worker می‌فرستد و Worker آن را به `api.telegram.org` می‌رساند. IPهای Cloudflare از داخل ایران معمولاً باز هستند، پس روتر **مستقیم و بدون تانل** به رله می‌رسد.

- فقط `sendMessage` رله می‌شود؛ هر درخواست دیگری `404` می‌گیرد.
- بدون کلید درست (`X-Relay-Key`) جواب `403` است، پس کس دیگری نمی‌تواند از رله استفاده کند.
- چیزی ذخیره نمی‌شود. پلن رایگان Workers (۱۰۰ هزار درخواست در روز) کافی است.

## ۱. ساخت کلید رله

یک متن تصادفی طولانی بسازید و جایی نگه دارید (مثلاً در PowerShell):

```powershell
[guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
```

## ۲. ساخت Worker

1. در داشبورد Cloudflare: **Workers & Pages** ← **Create** ← **Create Worker** (قالب Hello World).
2. یک نام بدهید، مثلاً `tg-relay`، و **Deploy** کنید.
3. **Edit code** را بزنید، همهٔ کد را پاک کنید و محتوای [`telegram-relay-worker.js`](telegram-relay-worker.js) را جایگزین کنید، سپس **Deploy**.

### روش دوم: ساخت از روی همین ریپو (Git)

1. **Workers & Pages** ← **Create** ← **Import a repository** ← ریپوی `Mikrotik-Tunnel-Monitor`.
2. **Project name:** `mikrotik-tunnel-monitor` (باید با `name` در [`wrangler.jsonc`](wrangler.jsonc) یکی باشد).
3. **Advanced settings** ← **Root directory / Path:** `cloudflare`
4. **Build command:** خالی. **Deploy command:** `npx wrangler deploy` (پیش‌فرض).
5. **Create and deploy**. از این به بعد هر push به `main`، Worker را خودکار به‌روز می‌کند.

اگر Worker از قبل با نام دیگری ساخته شده، در **Settings** ← **Build** همین Root directory را بگذارید و `name` را در `wrangler.jsonc` با نام آن Worker یکی کنید.

## ۳. گذاشتن کلید در Worker

**Settings** ← **Variables and Secrets** ← **Add**:
- Type: **Secret**
- Name: `RELAY_KEY`
- Value: کلید مرحلهٔ ۱

ذخیره و Deploy کنید.

## ۴. وصل کردن به دامنهٔ خودتان (مهم)

آدرس `*.workers.dev` در ایران فیلتر است؛ از دامنهٔ خودتان استفاده کنید.

**Settings** ← **Domains & Routes** ← **Add** ← **Custom domain** ← مثلاً `tg.example.com` (دامنه باید در همین حساب Cloudflare باشد). رکورد DNS و گواهی را خود Cloudflare می‌سازد؛ چند دقیقه صبر کنید.

## ۵. تست از کامپیوتر

```powershell
curl.exe -s -o NUL -w "%{http_code}" -X POST https://tg.example.com/bot1:test/sendMessage
```

جواب `403` یعنی رله بالا است و بدون کلید چیزی رد نمی‌کند (درست است). `404` یعنی آدرس یا مسیر اشتباه است.

## ۶. تنظیم روی روتر

در ترمینال روتر:

```
:global tmTgRelay "https://tg.example.com"
:global tmTgKey "کلید مرحلهٔ ۱"
```

سپس همان دستور نصب یک‌خطی را دوباره اجرا کنید (توکن لازم نیست؛ تنظیمات قبلی می‌مانند). پیام «نصب شد» باید سطر «رلهٔ تلگرام: فعال» داشته باشد.

ترتیب ارسال: اول مسیر عادی (از تانل‌ها)، اگر نشد همان لحظه از رله، و اگر هیچ‌کدام نشد پیام در صف می‌ماند و هر دقیقه دوباره امتحان می‌شود. وقتی رله استفاده شود، در لاگ روتر `Telegram sent via Cloudflare relay` می‌آید.
