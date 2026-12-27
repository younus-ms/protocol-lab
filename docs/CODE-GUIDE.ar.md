# دليل الكود — مختبر البروتوكولات

الدليل ده بيمشي على الملفات بالترتيب اللي بتتقرأ بيه فعلًا. الهدف: تقدر تعدّل أي محطة أو تضيف
محطة جديدة من غير ما تلمس الباقي.

## الفكرة في سطرين

كل محطة ملف مستقل بينادي `LAB.define({...})` فيسجّل نفسه. المحرّك (`core-01-base.js`) بيبني الصفحة،
وبيدّي المحطة كائن `api` تستخدمه في الرسالة واللوحة والتحكم، وبعدين بينادي `init(api)`.
مفيش إطار عمل ومفيش مكتبات: JavaScript عادي + Canvas 2D.

## ترتيب الملفات

| الملف | الدور |
|---|---|
| `template.html` | هيكل الصفحة، وفيه تلات عناصر نائبة يملأها البناء |
| `styles.css` | كل التنسيق: الوضع الداكن، الشبكة، RTL/LTR، جدول الحقول، السجل |
| `core-01-base.js` | اللغة، التنقّل، الهيكل، مكوّنات التحكم، بطاقات الأرقام، `api` |
| `core-02-wire.js` | عرض الرسالة: hex، صفوف البتات، جدول الحقول، والرسائل النصية |
| `core-03-stage.js` | آلة الحالة، مخطط التسلسل، السجل، الرسم البياني، الجدول |
| `core-04-fields.js` | قوالب الحقول المشتركة (TCP، IPv4، UDP، IPv6، Ethernet) |
| `core-05-build.js` | بناء الرسائل بالبايت + المجاميع الاختبارية الحقيقية |
| `core-06-fieldmap.js` | خريطة الهيدر (شريط بعرض كل حقل) وأعلام قابلة للتبديل |
| `stations/station-NNN-*.js` | محطة واحدة لكل ملف |
| `build.mjs` | يدمج الكل في `Protocol-Lab.html` ويولّد `README.md` |

## ١) template.html

صفحة واحدة فيها `<style>/*{{STYLES}}*/</style>` و`<script>/*{{CORE}}*/</script>` و
`<script>/*{{STATIONS}}*/</script>`. البناء بيستبدل التلاتة بمحتوى الملفات. مفيش أي رابط خارجي:
لا خطوط ولا مكتبات — وده اللي بيخلي الملف يفتح offline من فلاشة.

## ٢) core-01-base.js — الأساس

- **`LAB.define(s)`**: بيضيف المحطة للمصفوفة. الترتيب على الشاشة من `s.num` مش من ترتيب التحميل.
- **اللغة**: `LAB.lang` بتتقرأ من `?lang=ar|en` ثم `localStorage` ثم العربية. `LAB.pick({ar,en})`
  بتختار النص، و`LAB.t(ar,en)` للاختيار المباشر، و`LAB.fmt(v,d)` لتنسيق الأرقام.
- **`render()`**: بتقرأ `#/s7` من العنوان، تبني الرئيسية أو المحطة، تضبط `dir`، وتربط أزرار
  اللغة والتنقّل. أي تغيير في الـ hash بيعيد النداء.
- **`stationHTML(num)`**: الهيكل الثابت: عنوان، جملة، عمود الرسالة (wire + stage + extra + log)،
  عمود التحكم، الخلاصة، سطر المصادر، أزرار التنقّل.
- **`initStation(num)`**: بيبني `api` وينادي `s.init(api)`. أي خطأ داخل محطة بيظهر في مكانها
  (مع نص الخطأ) ومايسقطش التطبيق كله.
- **`api`**: `card(slot, title, tag)` بترجّع جسم بطاقة جاهزة، `metric({label,unit})`،
  `ui.slider/segmented/toggle/button/actions/kv`، `setTakeaway(html)`، `anim(fn)`، `stopAnim()`،
  `onCleanup(fn)`، و`t/pick/fmt/hx/bin/bytes` أدوات مساعدة.
- **`?play=N`**: بينفّذ أول N خطوة من سيراريو المحطة تلقائيًا — للقطات الشاشة والمراجعة.

## ٣) core-02-wire.js — عرض الرسالة

- **`LAB.wire(host, spec)`**: `spec` فيه `bytes` (مصفوفة أو نص ست عشري) و`fields` و`bitWords`.
  كل حقل: `{key, name:{ar,en}, bit, bits, meaning:{ar,en}, rfc}`. البت ٠ هو أعلى بت في أول بايت
  (ترتيب RFC). الأداة بترسم: hex dump بألوان الحقول، صفوف بتات لأول `bitWords` كلمة، جدول الحقول،
  ولوحة تفصيل للحقل المختار. بترجّع `{set(spec), select(key), fields}`.
- **`LAB.textmsg(host, spec)`**: للبروتوكولات النصية (HTTP، SMTP، SIP…): أسطر، والسطر اللي فيه
  نقطتين بيتلوّن كاسم/قيمة.

## ٤) core-03-stage.js — اللوحات

- **`LAB.stage(host, {height, onDraw})`**: لوحة canvas بتضبط دقة الشاشة على devicePixelRatio
  وبتراقب تغيّر العرض بـ ResizeObserver. بترجّع `{ctx, w, h, redraw}`.
- **`LAB.fsm(host, {states, edges, current, height})`**: آلة حالة. كل حالة `{id, label, x, y, note}`
  وكل حافة `{from, to, label, dashed}`. `set(stateId, from)` بتنقل الحالة وتشغّل نقطة على الحافة.
- **`LAB.seq(host, {peers, rows})`**: مخطط تسلسل؛ `add(row)` بتضيف رسالة، `clear()` بتمسح.
- **`LAB.log(host)`**: `add(text, tone, time)` — الألوان: send/recv/state/timer/warn.
- **`LAB.chart(host, {series, yMax, yMin, xLabel})`**: رسم خطي؛ `set({series, yMax})`.
- **`LAB.table(host, {cols, rows})`**: جدول؛ `set(rows)`.

## ٥) core-04 / core-05 — الحقول وبناء الرسائل

- **`LAB.f.tcp()` / `LAB.f.ipv4()` / `LAB.f.udp()` / `LAB.f.ipv6()` / `LAB.f.eth()`**: قوالب
  الحقول بمواضع البتات ومعانيها ورقم فقرة الـ RFC. المحطة بتستدعيها وتمرّر البايتات.
- **`LAB.buildTcp(o)` / `buildUdp` / `buildIpv4` / `buildEth`**: بتبني الهيدر بالبايت من الحقول
  وبتضيف البيانات، وبتضبط طول الهيدر، وبتضيف حشو الخيارات، وبتنادي `LAB.checksum` على الهيدر
  الزائف. **`LAB.onesSum`** هي الخوارزمية الحقيقية.
- **`LAB.tcpOpts`**: `mss`, `sackPermitted`, `windowScale`, `timestamp`, `sack` — كل واحد بالبنية
  اللي في الـ RFC.

## ٦) إزاي تضيف محطة جديدة

1. اعمل ملف `stations/station-011-udp.js` بالشكل:
   ```js
   LAB.define({
     num: 11, id: 'udp', category: 'transport',
     title: { ar: '...', en: '...' }, subtitle: { ar: '...', en: '...' },
     card: { ar: '...', en: '...' }, fact: { ar: '...', en: '...' },
     tryThis: { ar: '...', en: '...' },
     rfcLabel: 'RFC 768', sourceLabel: 'RFC 768', sourceUrl: 'https://www.rfc-editor.org/rfc/rfc768.html',
     init: function (api) {
       var body = api.card('wire', { ar: 'الرسالة', en: 'The message' }, 'RFC 768');
       var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 1 });
       // ... لوحة التحكم، الحساب، التحديث
     }
   });
   ```
2. `node build.mjs` — بيدمج المحطة في الملف الواحد ويحدّث جدول README.
3. ضيف قسم للمحطة في `SOURCES.md` (رقم الـ RFC + الفقرة + أي تسهيل).
4. راجعها: `Protocol-Lab.html?lang=ar#/s11`، واختبر كل زر وكل حالة.

## ٧) قواعد لازم تلتزم بيها

- **مفيش شبكة ولا مكتبات** — أي إضافة لازم تكون JavaScript عادي.
- **كل رقم من الـ RFC** — أي توقيت أو حقل أو انتقال لازم يتكتب معاه رقم الفقرة، وأي تبسيط
  يتكتب في `SOURCES.md`.
- **LTR للأرقام**: البايتات والقيم والأرقام دايمًا `direction:ltr` و`unicode-bidi:isolate`،
  حتى داخل الواجهة العربية.
- **تنظيف**: أي مؤقت أو مراقب بيتسجّل في `api.onCleanup` أو بيتوقف في `api.stopAnim` — وإلا
  بيفضل شغال في الخلفية بعد الانتقال.
