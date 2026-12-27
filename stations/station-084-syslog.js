// ==========================================================================
// المحطة ٨٤ — Syslog: سطر واحد فيه كل حاجة (RFC 5424 §6)
// رسالة السجل عبارة عن رأس صارم الترتيب: PRI ثم النسخة ثم الوقت ثم الأسماء
// ثم بيانات مهيكلة — وأي خلل في الترتيب بيكسر التحليل.
// ==========================================================================
LAB.define({
  num: 84, id: 'syslog', category: 'telemetry',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 5h16v4H4zM4 11h16v4H4zM4 17h10"/></svg>',
  title: { ar: 'Syslog: رأس صارم ورسالة واحدة', en: 'Syslog: a strict header in one line' },
  subtitle: { ar: 'Syslog · التنسيق ٥٤٢٤', en: 'Syslog · the 5424 format' },
  card: {
    ar: 'PRI بيحمل facility وseverity في رقم واحد، والأسماء بترتيب إلزامي — والناقص بيبقى شرطة.',
    en: 'PRI packs facility and severity into one number, the names follow a fixed order — and a missing field is a dash.'
  },
  fact: {
    ar: 'RFC 5424 §6 عرّف تنسيق رسالة Syslog: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG. الـ PRI = facility×8 + severity: facility (٠ kernel، ١ user، ٣ daemon، ٤ auth، ١٦–٢٣ local0–local7)، وseverity (٠ Emergency، ١ Alert، ٢ Critical، ٣ Error، ٤ Warning، ٥ Notice، ٦ Info، ٧ Debug). مثال: <34> = 4×8 + 2 = auth.critical. الـ VERSION دايمًا ١. الـ TIMESTAMP بصيغة RFC 3339 بـ ٦ أرقام كسرية وTZ: 2025-12-26T02:15:30.123Z، أو "-" لو مش معروف. HOSTNAME (FQDN أو IP أو "-")، APP-NAME (اسم البرنامج)، PROCID (رقم العملية أو "-")، MSGID (نوع الرسالة زي "ID47" أو "-"). STRUCTURED-DATA: "-" لو مفيش، أو عناصر بين قوسين مربعة بالشكل [id@enterprise param="value"] — والقيم المهيكلة بتتفلتر (escape) للعلامات " و\ و]. وأخيرًا MSG — ولو فيه BOM (EF BB BF) يبقى UTF-8، ولو مفيش يبقى الترميز غير محدد. الحد الأقصى للرسالة ٢٠٤٨ بايت في UDP (RFC 5426)، والأكبر بيتقطع أو يتبعت TCP.',
    en: 'RFC 5424 §6 defines the Syslog message format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG. PRI is facility×8 + severity: facility (0 kernel, 1 user, 3 daemon, 4 auth, 16–23 local0–local7) and severity (0 Emergency, 1 Alert, 2 Critical, 3 Error, 4 Warning, 5 Notice, 6 Info, 7 Debug). Example: <34> = 4×8 + 2 = auth.critical. VERSION is always 1. TIMESTAMP is RFC 3339 with six fractional digits and a zone: 2025-12-26T02:15:30.123Z, or “-” when unknown. Then HOSTNAME (FQDN, IP or “-”), APP-NAME (program name), PROCID (process id or “-”), MSGID (a message type such as “ID47” or “-”). STRUCTURED-DATA: “-” when absent, or bracketed elements like [id@enterprise param="value"] — and the values are escaped for ", \\ and ]. Finally MSG — with a BOM (EF BB BF) it is UTF-8, without one the encoding is unspecified. The UDP message limit is 2048 bytes (RFC 5426); larger ones are truncated or sent over TCP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الـ facility والـ severity وشوف الـ PRI بيتغيّر (facility×8 + severity). بعد كده شيل حقل وشوفه بيبقى "-" — الناقص مش بيتشال، بيتملا بشرطة عشان الترتيب يفضل ثابت.',
    en: '<b>Try this:</b> change facility and severity and watch PRI move (facility×8 + severity). Then drop a field and see it become “-” — a missing field is not removed, it is replaced by a dash so the order stays fixed.'
  },
  rfcLabel: 'RFC 5424 §6',
  sourceLabel: 'RFC 5424 §6.2 (header), §6.3 (structured data), §7 (facility and severity), RFC 5426 (UDP transport)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc5424.html#section-6',

  init: function (api) {
    var st = { fac: 4, sev: 2, sd: true, utf8: true };

    var wireBody = api.card('wire', { ar: 'الرسالة على السلك', en: 'The message on the wire' }, 'RFC 5424 §6');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'facility وseverity', en: 'Facility and severity' }, 'RFC 5424 §6.2.1');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'facility', en: 'Facility' }, { ar: 'القيمة', en: 'Value' }, { ar: 'severity', en: 'Severity' }, { ar: 'القيمة', en: 'Value' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mPri = api.metric({ label: { ar: 'PRI', en: 'PRI' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });
    var mFac = api.metric({ label: { ar: 'facility', en: 'facility' } });
    var mSev = api.metric({ label: { ar: 'severity', en: 'severity' } });

    var FACS = { 0: 'kern', 1: 'user', 3: 'daemon', 4: 'auth', 16: 'local0', 23: 'local7' };
    var SEVS = { 0: 'emerg', 1: 'alert', 2: 'crit', 3: 'err', 4: 'warning', 5: 'notice', 6: 'info', 7: 'debug' };

    api.ui.segmented(api.panel, {
      label: { ar: 'facility', en: 'facility' }, value: '4',
      options: [{ value: '0', label: { ar: 'kern', en: 'kern' } },
                { value: '1', label: { ar: 'user', en: 'user' } },
                { value: '4', label: { ar: 'auth', en: 'auth' } },
                { value: '23', label: { ar: 'local7', en: 'local7' } }],
      onchange: function (v) { st.fac = Number(v); build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'severity', en: 'severity' }, value: '2',
      options: [{ value: '0', label: { ar: 'emerg', en: 'emerg' } },
                { value: '2', label: { ar: 'crit', en: 'crit' } },
                { value: '4', label: { ar: 'warning', en: 'warning' } },
                { value: '6', label: { ar: 'info', en: 'info' } },
                { value: '7', label: { ar: 'debug', en: 'debug' } }],
      onchange: function (v) { st.sev = Number(v); build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'بيانات مهيكلة', en: 'Structured data' }, value: true,
      onLabel: { ar: 'موجودة', en: 'present' }, offLabel: { ar: '"-"', en: '"-"' },
      onchange: function (v) { st.sd = v; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'BOM (UTF-8)', en: 'BOM (UTF-8)' }, value: true,
      onLabel: { ar: 'موجود', en: 'present' }, offLabel: { ar: 'غايب', en: 'absent' },
      onchange: function (v) { st.utf8 = v; build(); }
    });

    function build() {
      var pri = st.fac * 8 + st.sev;
      var sd = st.sd ? '[example@32473 iut="3" eventSource="Application" eventID="1011"]' : '-';
      var head = '<' + pri + '>1 2025-12-26T02:15:30.123456+02:00 web01.example.com nginx 4711 ID47 ' + sd + ' ';
      var msg = 'session opened for user ahmed';
      var bytes = [];
      for (var i = 0; i < head.length; i++) bytes.push(head.charCodeAt(i) & 127);
      var offMsg = bytes.length;
      if (st.utf8) bytes = bytes.concat([0xef, 0xbb, 0xbf]);
      for (var k = 0; k < msg.length; k++) bytes.push(msg.charCodeAt(k) & 127);

      var offPri = 0;
      var offTs = ('<' + pri + '>1 ').length;
      var offHost = offTs + 32;
      var offApp = offHost + 'web01.example.com '.length;
      var offSd = offApp + 'nginx 4711 ID47 '.length;
      wire.set({ bytes: bytes, fields: [
        { key: 'pri', name: { ar: 'PRI', en: 'PRI' }, bit: 0, bits: ('<' + pri + '>').length * 8,
          meaning: { ar: '<' + pri + '> = ' + st.fac + '×8 + ' + st.sev + ' = ' + api.pick({ ar: FACS[st.fac] || '—', en: FACS[st.fac] || '—' }) + '.' + SEVS[st.sev] + '.', en: '<' + pri + '> = ' + st.fac + '×8 + ' + st.sev + ' = ' + (FACS[st.fac] || '—') + '.' + SEVS[st.sev] + '.' }, rfc: 'RFC 5424 §6.2.1' },
        { key: 'ver', name: { ar: 'VERSION', en: 'VERSION' }, bit: ('<' + pri + '>').length * 8, bits: 16,
          meaning: { ar: '١ — النسخة الوحيدة في 5424 (والتنسيق القديم 3164 مفيش فيه نسخة).', en: '1 — the only version in 5424 (the old 3164 format has no version field).' }, rfc: 'RFC 5424 §6.2.2' },
        { key: 'ts', name: { ar: 'TIMESTAMP', en: 'TIMESTAMP' }, bit: offTs * 8, bits: 32 * 8,
          meaning: { ar: 'RFC 3339 بـ ٦ أرقام كسرية ومنطقة زمنية — الدقة هنا بتفرق في الترتيب.', en: 'RFC 3339 with six fractional digits and a zone — that precision matters for ordering.' }, rfc: 'RFC 5424 §6.2.3' },
        { key: 'host', name: { ar: 'HOSTNAME', en: 'HOSTNAME' }, bit: offHost * 8, bits: 18 * 8,
          meaning: { ar: 'web01.example.com — الجهاز المصدر (أو "-").', en: 'web01.example.com — the source machine (or “-”).' }, rfc: 'RFC 5424 §6.2.4' },
        { key: 'app', name: { ar: 'APP-NAME · PROCID · MSGID', en: 'APP-NAME · PROCID · MSGID' }, bit: offApp * 8, bits: 20 * 8,
          meaning: { ar: 'nginx و4711 وID47 — البرنامج والعملية ونوع الرسالة، وكلهم ممكن يكونوا "-".', en: 'nginx, 4711 and ID47 — the program, the process and the message type, any of which may be “-”.' }, rfc: 'RFC 5424 §6.2.5' },
        { key: 'sd', name: { ar: 'STRUCTURED-DATA', en: 'STRUCTURED-DATA' }, bit: offSd * 8, bits: sd.length * 8,
          meaning: { ar: st.sd ? '[example@32473 iut="3" …] — أزواج مفتاح/قيمة للفلترة، والـ @ بيضمن إن الأسماء مش متعارضة.' : '"-" — مفيش بيانات مهيكلة، والشرطة ضرورية عشان الترتيب.', en: st.sd ? '[example@32473 iut="3" …] — key/value pairs for filtering, with @ keeping names from colliding.' : '“-” — no structured data, and the dash is required to keep the order.' }, rfc: 'RFC 5424 §6.3' },
        { key: 'msg', name: { ar: 'MSG', en: 'MSG' }, bit: offMsg * 8, bits: (bytes.length - offMsg) * 8,
          meaning: { ar: st.utf8 ? 'BOM (EF BB BF) في الأول = UTF-8 مؤكد. الرسالة نفسها نص حر.' : 'مفيش BOM: الترميز غير محدد — وده مصدر مشاكل الحروف في السجلات.', en: st.utf8 ? 'A BOM (EF BB BF) up front means UTF-8 is asserted. The message itself is free text.' : 'No BOM: the encoding is unspecified — a source of garbled characters in logs.' }, rfc: 'RFC 5424 §6.4' }
      ], bitWords: 4,
        title: { ar: 'Syslog — ' + bytes.length + ' بايت', en: 'Syslog — ' + bytes.length + ' bytes' } });

      tbl.set([
        { cells: ['kern', '0', 'emerg', '0'] },
        { cells: ['user', '1', 'alert', '1'] },
        { cells: ['auth', '4', 'crit', '2'], on: st.fac === 4 && st.sev === 2 },
        { cells: ['local0', '16', 'warning', '4'] },
        { cells: ['local7', '23', 'debug', '7'] }
      ]);
      mPri.set(String(pri));
      mSize.set(String(bytes.length));
      mFac.set(String(st.fac));
      mSev.set(String(st.sev));
      log.clear();
      log.add(api.t('<' + pri + '>1 · ' + (FACS[st.fac] || '—') + '.' + SEVS[st.sev] + ' · ' + bytes.length + ' بايت', '<' + pri + '>1 · ' + (FACS[st.fac] || '—') + '.' + SEVS[st.sev] + ' · ' + bytes.length + ' bytes'), 'send');
      if (!st.utf8) log.add(api.t('بلا BOM: الرسالة ممكن تتفسّر بترميز غلط في الطرف التاني.', 'Without a BOM the far end may decode the text with the wrong charset.'), 'warn');
      if (bytes.length > 2048) log.add(api.t('أكبر من ٢٠٤٨ بايت: UDP هيقطعها — لازم TCP (RFC 6587).', 'Over 2048 bytes: UDP will truncate it — TCP is required (RFC 6587).'), 'err');
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> Syslog تنسيق صارم مش نص حر: PRI بيرمّز التصنيف والخطورة في رقم، والترتيب إلزامي، والناقص بيتكتب "-". والترميز والوقت لازم يكونوا دقيقين — لأن السجلات بتتحلل ببرامج، وأي انحراف بيكسر التحليل أو يلخبط الترتيب.',
      '<b>Takeaway:</b> Syslog is a strict format, not free text: PRI packs the category and severity into one number, the order is mandatory, and a missing field is written “-”. Encoding and timestamps must be exact — logs are parsed by machines, and any deviation breaks parsing or scrambles the order.'));
  }
});
