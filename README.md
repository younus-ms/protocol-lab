# مختبر البروتوكولات · Protocol Lab

مئة محطة محاكاة تفاعلية لبروتوكولات الشبكات. كل محطة بروتوكول واحد: تبعت الرسالة، تشوف كل حقل في
الهيدر بايت بايت وبتة بتة، وتشوف آلة الحالة بتتحرك قدامك — من SYN إلى ESTABLISHED، ومن ESTABLISHED
إلى TIME_WAIT. ملف HTML واحد، يعمل offline، عربي وإنجليزي.

A hundred interactive stations for network protocols. Each station takes one protocol: you send the
message, see every header field byte by byte and bit by bit, and watch the state machine move — from
SYN to ESTABLISHED, from ESTABLISHED to TIME_WAIT. One HTML file, fully offline, Arabic and English.

![Protocol Lab home](screenshot-home.png)

---

## التشغيل · Running it

افتح الملف `Protocol-Lab.html` بالدبل كليك في أي متصفح حديث (Chrome, Edge, Firefox, Safari).
مفيش تثبيت، مفيش إنترنت، مفيش سيرفر: ملف واحد ينقل على فلاشة أو يتحمّل على أي جهاز.

Double-click `Protocol-Lab.html` in any modern browser. No install, no internet, no server: one file
you can copy to a USB stick or any machine.

**اللغة · Language:** زر `عربي / EN` فوق. الاختيار بيتحفظ كافتراضي على نفس الجهاز (في `localStorage`)،
وينفع تجبر اللغة من العنوان: `Protocol-Lab.html?lang=en`. الافتراضي عند أول تشغيل: العربية.

**التنقّل · Navigation:** من الصفحة الرئيسية اضغط أي محطة، أو استخدم شريط الأرقام فوق، أو أسهم
الكيبورد للانتقال بين المحطات. الفهرس فيه بحث بالاسم وفلترة بالتصنيف.

---

## المحطات · The stations

المختبر كامل ١٠٠ محطة، بتُبنى على عشر دفعات. الجدول اللي تحت بيعرض المحطات اللي خلصت فعلًا،
والعدد بيتحدّث مع كل دفعة. · The lab is 100 stations, built in ten batches; the table lists the
stations that exist in this build and the count updates with every batch.

| # | المحطة | Station | المرجع |
|---|---|---|---|
| 1 | مصافحة TCP الثلاثية: SYN، SYN-ACK، ACK | The TCP three-way handshake: SYN, SYN-ACK, ACK | RFC 9293 §3.5 |
| 2 | هيدر TCP: عشرين بايت بتحكم في الاتصال كله | The TCP header: twenty bytes that run the connection | RFC 9293 §3.1 |
| 3 | خيارات TCP: MSS، تكبير النافذة، SACK، الطوابع الزمنية | TCP options: MSS, window scaling, SACK, timestamps | RFC 9293 §3.1 · RFC 7323 |
| 4 | آلة حالة TCP: إحدى عشرة حالة وستاشر انتقال | The TCP state machine: eleven states, sixteen transitions | RFC 9293 §3.3.2 |
| 5 | إغلاق الاتصال: FIN وACK وTIME_WAIT | Closing the connection: FIN, ACK and TIME_WAIT | RFC 9293 §3.5.2 |
| 6 | مهلة إعادة الإرسال: RTO من قياس RTT | The retransmission timeout: RTO from measured RTT | RFC 6298 |
| 7 | التحكم في التدفّق: النافذة اللي بيعلنها المستقبِل | Flow control: the window the receiver advertises | RFC 9293 §3.4 |
| 8 | التحكم في الازدحام: النمو الأُسّي ثم الخطوة الخطوة | Congestion control: exponential growth, then one step at a time | RFC 5681 |
| 9 | SACK: وصف الفجوات بدل انتظار المهلة | SACK: describing the gaps instead of waiting for a timer | RFC 2018 · RFC 6675 |
| 10 | RST والاتصال النصفي والـ keepalive | RST, half-open connections and keepalive | RFC 9293 §3.5.2 |
| 11 | UDP: ثمانية بايتات وبس | UDP: eight bytes and nothing else | RFC 768 |
| 12 | مصافحة QUIC: TLS جوه النقل، في رحلة واحدة | The QUIC handshake: TLS inside transport, in one round trip | RFC 9000 §17.2 |
| 13 | رزم QUIC: هيدر طويل للبداية وقصير للبيانات | QUIC packets: a long header to start, a short one for data | RFC 9000 §17 |
| 14 | تدفقات QUIC: رقم التدفق بيقول كل حاجة | QUIC streams: the stream ID says it all | RFC 9000 §2 · §4 |
| 15 | كشف الفقدان في QUIC: عدّاد ومؤقّت، مش انتظار | QUIC loss detection: a counter and a timer, not a wait | RFC 9002 §6 |
| 16 | رسالة HTTP/1.1: نص، لكن بقواعد صارمة | The HTTP/1.1 message: text, but with strict rules | RFC 9112 §2–3 |
| 17 | الاتصال المستمر والترميز المجزّأ | Persistent connections and chunked encoding | RFC 9112 §7 · §9 |
| 18 | أطر HTTP/2: تسعة بايتات رأس لكل إطار | HTTP/2 frames: a nine-byte header on every frame | RFC 9113 §4 · RFC 7541 |
| 19 | تدفقات HTTP/2: حالة، ونافذة، وإغلاق من ناحية | HTTP/2 streams: a state, a window, and half-closes | RFC 9113 §5 · §6.9 |
| 20 | HTTP/3: الرسالة جوه تدفق QUIC | HTTP/3: the message lives inside a QUIC stream | RFC 9114 · RFC 9204 |
| 21 | مصافحة WebSocket: طلب HTTP بيتحوّل لاتصال ثنائي | The WebSocket handshake: an HTTP request that turns into a binary connection | RFC 6455 §4 |
| 22 | إطارات WebSocket: نوع وطول وقناع | WebSocket frames: a type, a length, a mask | RFC 6455 §5 |
| 23 | رسالة DNS: رأس من ١٦ حقل وسؤال وأجوبة | The DNS message: a 16-field header, a question, answers | RFC 1035 §4 |
| 24 | أنواع سجلات DNS: النوع بيحدد شكل البيانات | DNS record types: the type decides the data | RFC 1035 §3.2 |
| 25 | حل الاسم: مين بيسأل مين | Name resolution: who asks whom | RFC 1034 §4.3 |
| 26 | EDNS(0) والقطع والرجوع لـ TCP | EDNS(0), truncation and the fallback to TCP | RFC 6891 · RFC 1035 §4.2 |
| 27 | DHCP: اكتشاف وعرض وطلب وإقرار | DHCP: discover, offer, request, acknowledge | RFC 2131 §4.3 |
| 28 | الإيجار وتجديده: T1 وT2 والمُرحِّل | The lease: T1, T2 and the relay | RFC 2131 §4.4 |
| 29 | ARP: مين صاحب العنوان ده؟ | ARP: who owns this address? | RFC 826 |
| 30 | NDP: الجيران في IPv6 بلا بثّ | NDP: neighbours in IPv6 without broadcast | RFC 4861 |
| 31 | ICMP: رسائل التحكّم والأخطاء | ICMP: control and error messages | RFC 792 |
| 32 | PMTUD: اكتشاف أكبر حزمة تعدّي | PMTUD: discovering the largest packet that fits | RFC 1191 / RFC 8201 |
| 33 | TLS 1.3: مصافحة رحلة واحدة | TLS 1.3: a one-round-trip handshake | RFC 8446 |
| 34 | جدول المفاتيح: من سرّ واحد لكل المفاتيح | The key schedule: one secret becomes every key | RFC 8446 §7.1 |
| 35 | TLS 1.2 وTLS 1.3: إيه اللي اتغيّر فعلًا | TLS 1.2 vs 1.3: what actually changed | RFC 8446 Appendix D |
| 36 | الشهادة: DER وتوقيع وسلسلة | The certificate: DER, signature, chain | RFC 5280 §4.1 |
| 37 | الاستئناف و0-RTT: سرعة بثمن | Resumption and 0-RTT: speed at a price | RFC 8446 §4.6.1 |
| 38 | SSH: طبقة النقل والحزمة | SSH: the transport layer and its packet | RFC 4253 §6 |
| 39 | SSH: مين إنت وإيه اللي عايزه | SSH: who you are and what you want | RFC 4252 |
| 40 | سجل TLS 1.3: نوع المحتوى المخفي | The TLS 1.3 record: the hidden content type | RFC 8446 §5.1 |
| 41 | SMTP: الظرف جوّه الرسالة | SMTP: the envelope inside the message | RFC 5321 §4.1 |
| 42 | ESMTP: الامتدادات اللي بتتعلن | ESMTP: the extensions that announce themselves | RFC 1869 |
| 43 | IMAP: أربع حالات لكل أمر | IMAP: four states, and every command has its place | RFC 3501 §3 |
| 44 | FETCH: تطلب جزء مش الرسالة كلها | FETCH: ask for a part, not the whole message | RFC 3501 §6.4.5 |
| 45 | FTP: التحكّم في قناة والبيانات في تانية | FTP: control on one channel, data on another | RFC 959 §3.2 |
| 46 | SFTP: عمليات ملفات جوّه SSH | SFTP: file operations inside SSH | draft-ietf-secsh-filexfer-02 |
| 47 | NTP: أربع نقاط زمنية | NTP: four timestamps | RFC 5905 §7.3 |
| 48 | انضباط الساعة: تختار وتصحّح | Clock discipline: choose, then correct | RFC 5905 §11.2 |
| 49 | SNMP: كل حاجة نوع وطول وقيمة | SNMP: everything is a type, a length and a value | RFC 3416 §4 |
| 50 | SNMPv3: مصادقة وتشفير وعدّاد | SNMPv3: authentication, encryption, a clock | RFC 3414 §3 |
| 51 | OSPF Hello: الجيران قبل المسارات | OSPF Hello: neighbours before routes | RFC 2328 §A.3.2 |
| 52 | LSA: الراوتر بيوصف نفسه | LSA: a router describes itself | RFC 2328 §12.1 |
| 53 | SPF: أقرب عقدة، بعدين اللي بعدها | SPF: nearest node first, then the next | RFC 2328 §16.1 |
| 54 | OSPFv3: نفس OSPF على IPv6 | OSPFv3: the same OSPF on IPv6 | RFC 5340 §A.3 |
| 55 | BGP OPEN: مين إنت وكم تصبر | BGP OPEN: who you are and how long you wait | RFC 4271 §4.2 |
| 56 | BGP UPDATE: سقوط وإعلان في رسالة | BGP UPDATE: withdrawals and announcements in one message | RFC 4271 §4.3 |
| 57 | اختيار المسار: خطوة خطوة | Path selection: one step at a time | RFC 4271 §9.1.2 |
| 58 | حالات BGP: Active مش "شغّال" | BGP states: Active does not mean working | RFC 4271 §8.2.2 |
| 59 | eBGP وiBGP: الفرق اللي بيغيّر التصميم | eBGP and iBGP: the difference that shapes the design | RFC 4271 §5.1.2 |
| 60 | المجتمعات: تعليمات بتسافر مع المسار | Communities: instructions that travel with the route | RFC 1997 §3 |
| 61 | SIP REGISTER: قول للسيرفر إنت فين | SIP REGISTER: tell the server where you are | RFC 3261 §10.2 |
| 62 | INVITE: العرض والرد والـ ACK | INVITE: offer, answer, and the ACK | RFC 3261 §13.2 |
| 63 | SDP: وصف الجلسة سطر سطر | SDP: the session described line by line | RFC 8866 §5 |
| 64 | RTP: التسلسل والزمن | RTP: sequence and time | RFC 3550 §5.1 |
| 65 | RTCP: الجودة بالتقارير | RTCP: quality by report | RFC 3550 §6.4.1 |
| 66 | MQTT CONNECT: رسالة واحدة تفتح كل حاجة | MQTT CONNECT: one message opens everything | MQTT 3.1.1 §3.1 |
| 67 | MQTT QoS: مرة ولا أكتر ولا بالظبط | MQTT QoS: maybe once, at least once, exactly once | MQTT 3.1.1 §4.3 |
| 68 | CoAP: طلب HTTP في ٤ بايت | CoAP: an HTTP request in four bytes | RFC 7252 §3 |
| 69 | Observe وBlock-wise: تحديثات وملفات كبيرة | Observe and block-wise: updates and big files | RFC 7641 §2 |
| 70 | gRPC: نداء دالة جوّه HTTP/2 | gRPC: a function call inside HTTP/2 | HTTP/2 RFC 7540 §6 |
| 71 | LDAP Bind: مصادقة جوّه BER | LDAP Bind: authentication inside BER | RFC 4511 §4.2 |
| 72 | LDAP Search: فلتر مش استعلام | LDAP Search: a filter, not a query | RFC 4511 §4.5.1 |
| 73 | Kerberos AS: أول تذكرة بدون كلمة سر | Kerberos AS: the first ticket, without a password | RFC 4120 §3.1 |
| 74 | TGS وAP: تذكرة تفتح خدمة | TGS and AP: a ticket opens a service | RFC 4120 §3.2 |
| 75 | RADIUS: مين يدخل الشبكة | RADIUS: who gets on the network | RFC 2865 §3 |
| 76 | محاسبة RADIUS: البداية والنهاية | RADIUS accounting: start and stop | RFC 2866 §4 |
| 77 | ESP: تشفير ومصادقة للحزمة | ESP: encrypting and authenticating the packet | RFC 4303 §3.1 |
| 78 | IKEv2: رحلتان ويبقى النفق | IKEv2: two exchanges and the tunnel is up | RFC 7296 §3.1 |
| 79 | WireGuard: مصافحة بلا تفاوض | WireGuard: a handshake with nothing to negotiate | WireGuard §5.4.2 |
| 80 | WireGuard: حزمة بيانات وعدّاد | WireGuard: a data packet and a counter | WireGuard §5.4.6 |
| 81 | OAuth: كود التفويض وPKCE | OAuth: the authorization code and PKCE | RFC 6749 §4.1 |
| 82 | JWT: ثلاث أجزاء ونقطة | JWT: three parts and two dots | RFC 7519 §3 |
| 83 | OIDC: مين المستخدم فعلًا | OIDC: who the user actually is | OIDC Core §2 |
| 84 | Syslog: رأس صارم ورسالة واحدة | Syslog: a strict header in one line | RFC 5424 §6 |
| 85 | نقل Syslog: ضياع أو تأطير | Syslog transport: loss or framing | RFC 6587 §3 |
| 86 | IPFIX: القالب مرة والبيانات كتير | IPFIX: the template once, the data many times | RFC 7011 §3.1 |
| 87 | DoH: استعلام DNS جوّه HTTP | DoH: a DNS query inside HTTP | RFC 8484 §4 |
| 88 | DoT وDoQ: DNS مشفّر بلا HTTP | DoT and DoQ: encrypted DNS without HTTP | RFC 7858 §3 |
| 89 | TACACS+: إذن لكل أمر | TACACS+: permission per command | RFC 8907 §4.1 |
| 90 | Diameter: رأس ٢٠ بايت وAVPs | Diameter: a 20-byte header and AVPs | RFC 6733 §3 |
| 91 | إطار Ethernet II | The Ethernet II frame | RFC 894 §3 |
| 92 | رأس IPv4: ٢٠ بايت بتحكم كل حاجة | The IPv4 header: 20 bytes that run everything | RFC 791 §3.1 |
| 93 | تفتيت IPv4: لما الحزمة تبقى أكبر من الطريق | IPv4 fragmentation: when the packet outgrows the path | RFC 791 §3.2 |
| 94 | IPv6: رأس ثابت وسلسلة امتدادات | IPv6: a fixed header and a chain of extensions | RFC 8200 §3 |
| 95 | وسم VLAN: ٤ بايت بتفصل الشبكات | The VLAN tag: 4 bytes that split a network | IEEE 802.1Q §9.6 |
| 96 | NAT: عنوان واحد لكذا جهاز | NAT: one address for many devices | RFC 3022 §2.2 |
| 97 | TCP Fast Open: بيانات جوّه SYN | TCP Fast Open: data inside the SYN | RFC 7413 §4 |
| 98 | QUIC: هجرة الاتصال | QUIC: migrating a connection | RFC 9000 §9 |
| 99 | BFD: كشف فشل المسار في مللي ثانية | BFD: detecting a dead path in milliseconds | RFC 5880 §4.1 |
| 100 | الرحلة الكاملة: من الطلب للسلك | The whole journey: request to wire | RFC 9112 §3 |

**100 / 100**


---

## إيه اللي في كل محطة · What is in every station

| الجزء | إيه اللي بيعمله |
|---|---|
| **الرسالة على السلك** | بايتات الرسالة الحقيقية بست عشري، وأول كلمة مقسّمة بتة بتة، وجدول بكل حقل: موضعه بالقيمة والمعنى ورقم فقرة الـ RFC. اضغط أي حقل يتظلل في البايتات. |
| **آلة الحالة** | عُقد وحواف، والحالة الحالية مضيئة، والانتقال بيتحرك على الحافة. الحدث اللي مش مسموح من الحالة الحالية بيترفض. |
| **مخطط التسلسل** | رسائل الطرفين بالترتيب، وكل رسالة بتظهر لحظة إرسالها. |
| **سجل الأحداث** | كل خطوة بالتوقيت: إرسال، استلام، انتقال حالة، مؤقت، فقدان. |
| **بطاقات الأرقام** | الحالة، الأرقام، عدد الرسائل، والمؤقتات — بتتحدّث مع كل خطوة. |
| **لوحة التحكم** | خطوات السيراريو، والخيارات اللي بتغيّر السلوك (فقدان، توقيت، إعدادات). |
| **الخلاصة** | الدرس في جملة، والمصدر: رقم الـ RFC والفقرة. |

| Part | What it does |
|---|---|
| **The message on the wire** | The real bytes in hex, the first word split bit by bit, and a table of every field with its bit position, value, meaning and the RFC section. Click a field and its bytes light up. |
| **State machine** | Nodes and edges, the current state lit, the transition animated. An event that is not legal from the current state is refused. |
| **Sequence diagram** | Both sides in order, each message appearing as it is sent. |
| **Event log** | Every step with its time: send, receive, state change, timer, loss. |
| **Metrics** | State, numbers, message count, timers — updated on every step. |
| **Controls** | Scenario steps and the switches that change behaviour (loss, timing, settings). |
| **Takeaway** | The lesson in one sentence, and the source: RFC number and section. |

---

## الأمانة العلمية · Honesty

كل حقل وبتة وتوقيت في المحطات دي متطابق مع الـ RFC المذكور مع المحطة، والملف `SOURCES.md` فيه لكل
محطة: أرقام الـ RFC والفقرة، وأي حاجة اتسهّلت أو اتعرضت بشكل توضيحي. الرسومات توضيحية مش لقطات
من أداة تحليل حقيقية. الرسائل بتتبني بالبايت من الحقول، والمجاميع الاختبارية بتتحسب بالخوارزمية
الحقيقية (ones' complement sum على الهيدر الزائف) — مش رقم مزوّق للعرض.

Every field, bit and timer matches the RFC named with the station, and `SOURCES.md` records for each
station the RFC numbers and sections, plus anything simplified or drawn schematically. The drawings
are schematics, not captures from a real analyser. Messages are built byte by byte from the fields,
and checksums are computed with the real algorithm (ones' complement sum over the pseudo-header) —
not a number invented for display.

---

## بنية المصدر · Source layout

```
Protocol-Lab.html          الملف النهائي (واحد، offline) · the built single file
template.html              هيكل الصفحة + العناصر النائبة · page skeleton with build placeholders
styles.css                 كل التنسيق (RTL/LTR، الوضع الداكن) · all styling
core-01-base.js            اللغة، التنقّل، الهيكل، مكوّنات التحكم · i18n, routing, chrome, controls
core-02-wire.js            عرض الرسالة بايت/بتة + الرسائل النصية · the wire view, text messages
core-03-stage.js           آلة الحالة، مخطط التسلسل، السجل، الرسم البياني، الجدول
core-04-fields.js          قوالب الحقول المشتركة (TCP، IPv4، UDP، IPv6، Ethernet)
core-05-build.js           بناء الرسائل والمجاميع الاختبارية الحقيقية
core-06-fieldmap.js        خريطة الهيدر وأعلام قابلة للتبديل
stations/station-NNN-*.js  محطة واحدة لكل ملف · one file per station
build.mjs                  يدمج الكل في Protocol-Lab.html + يولّد README
SOURCES.md                 مصدر كل محطة وملاحظات التسهيل · sources and simplifications
docs/CODE-GUIDE.ar.md      شرح الكود بالعربي · the code guide in Arabic
docs/CODE-GUIDE.en.md      the code guide in English
```

البناء · Build: `node build.mjs` (Node 18+، بدون أي مكتبات خارجية).

---

## الترخيص · Licence

أداة تدريس. أرقام الـ RFC ملك IETF وتُستخدم هنا كمرجع. الكود يُستخدم ويُعدّل بحرية.
A teaching tool. RFC text belongs to the IETF and is referenced here. The code may be used and
modified freely.

---

## التشغيل على لينكس · Running on Linux

```bash
./run.sh        # يقدّم الملف على http://localhost:8000 ويطبع الرابط
```
أو افتح `Protocol-Lab.html` بالنقر المزدوج: نفس الملف يعمل بدون سيرفر وبدون إنترنت.
الخطوات على ويندوز فوق زي ما هي؛ لينكس محتاج بس `python3` (موجود في أي توزيعة).

![تشغيل المعمل على لينكس · the lab running on Linux](screenshot-linux.png)

### ما تم التحقق منه · What was verified

- بُني الملف واتفتح في Chrome (headless) على لينكس في ٢٧ ديسمبر ٢٠٢٦: الصفحة اترسمت، ومفيش أخطاء JavaScript في الـ console.
- `run.sh` اتجرّب على لينكس وقدّم الصفحة برد 200.
- الصورة أعلاه لقطة من التشغيل الفعلي، مش رسم توضيحي.
- لم يُجرَّب على ويندوز في الجولة دي؛ خطوات ويندوز فوق متوثّقة من قبل.

Verified on Linux on 27 December 2026: the file was built and opened in headless Chrome with no JavaScript
console errors, `run.sh` served the page over HTTP (200), and the screenshot above comes from that run. It was
not re-tested on Windows in this pass; the Windows steps above are the earlier documented ones.
