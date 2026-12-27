// ==========================================================================
// المحطة ٤٦ — SFTP: ملفات جوّه قناة SSH (draft-ietf-secsh-filexfer, الإصدار ٣)
// SFTP مش FTP مشفّر: ده بروتوكول تاني خالص شغّال جوّه قناة SSH.
// كل طلب وردّه حزمة ثنائية ليها رقم طلب، فتقدر تعمل عشر عمليات في نفس الوقت.
// ==========================================================================
LAB.define({
  num: 46, id: 'sftp', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M5 4h9l5 5v11H5z"/><path d="M14 4v5h5"/><path d="M8 14h8"/></svg>',
  title: { ar: 'SFTP: عمليات ملفات جوّه SSH', en: 'SFTP: file operations inside SSH' },
  subtitle: { ar: 'SFTP · حزم وأرقام طلبات', en: 'SFTP · packets and request ids' },
  card: {
    ar: 'مش FTP مشفّر: حزم ثنائية ليها رقم طلب، جوّه قناة SSH — فتقدر تعمل عمليات متوازية على نفس الاتصال.',
    en: 'Not encrypted FTP: binary packets with request ids, inside an SSH channel — so many operations run in parallel on one connection.'
  },
  fact: {
    ar: 'SFTP (الإصدار ٣، الأكثر انتشارًا، من draft-ietf-secsh-filexfer-02) بيشتغل جوّه قناة SSH واحدة، ومفيش فيه قناة بيانات منفصلة — البيانات بتمشي في نفس القناة كحزم. كل حزمة: uint32 الطول (بدون حقل الطول نفسه)، ثم byte النوع، ثم رقم الطلب (uint32)، ثم المعاملات. الأنواع: ١ INIT، ٢ VERSION، ٣ OPEN، ٤ CLOSE، ٥ READ، ٦ WRITE، ١١ OPENDIR، ١٢ READDIR، ١٧ REMOVE، ١٨ MKDIR، ٢٠ RENAME، ٢٢ STAT. الردود بتبدأ من ١٠١: ١٠١ STATUS (كود: ٠ نجاح، ١ نهاية ملف، ٢ لا يوجد، ٣ إذن مرفوض)، ١٠٢ HANDLE، ١٠٣ DATA، ١٠٤ NAME. الترميز الثنائي كله big-endian: uint32، uint64، string (uint32 طول + بايتات). الـ HANDLE هو اللي بيمثل الملف المفتوح — مش مسار، فالعمليات بتشتغل عليه من غير ما تكرر المسار. وأهم ميزة: رقم الطلب بيسمح بعمليات متوازية — تقدر تبعت ٦٤ طلب قراءة قبل ما تستقبل أي رد، والردود ترجع بأي ترتيب حسب أرقامها. ده اللي بيخلي نقل الملفات عبر خط عالي التأخير سريع.',
    en: 'SFTP (version 3, the widely deployed one, from draft-ietf-secsh-filexfer-02) runs inside a single SSH channel with no separate data channel — data travels in the same channel as packets. Every packet: uint32 length (excluding the length field itself), then a byte type, then a uint32 request id, then the parameters. Types: 1 INIT, 2 VERSION, 3 OPEN, 4 CLOSE, 5 READ, 6 WRITE, 11 OPENDIR, 12 READDIR, 17 REMOVE, 18 MKDIR, 20 RENAME, 22 STAT. Replies start at 101: 101 STATUS (code 0 success, 1 end of file, 2 no such file, 3 permission denied), 102 HANDLE, 103 DATA, 104 NAME. The binary encoding is big-endian throughout: uint32, uint64, string (uint32 length plus bytes). The HANDLE represents an open file — not a path — so later operations work on it without repeating the path. And the key property: the request id allows parallel operations — you may send 64 read requests before receiving any reply, and the replies come back in any order, matched by id. That is what makes file transfer fast over a high-latency link.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اختار «READ» وشوف الحزمة: الطول، النوع ٥، رقم الطلب، الـ handle، الإزاحة (uint64)، والطول المطلوب. بعد كده بدّل لـ «STATUS» وشوف الرد بالأكواد. وغيّر رقم الطلب وشوف إنه هو اللي بيربط الرد بالطلب.',
    en: '<b>Try this:</b> pick “READ” and read the packet: length, type 5, request id, the handle, an offset (uint64) and the requested length. Then switch to “STATUS” and read the coded reply. Change the request id and see that it alone ties a reply to its request.'
  },
  rfcLabel: 'draft-ietf-secsh-filexfer-02',
  sourceLabel: 'draft-ietf-secsh-filexfer-02 §3 (general packet format), §6.4 (OPEN), §6.5 (READ), §7 (responses), RFC 4254 (channel)',
  sourceUrl: 'https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02',

  init: function (api) {
    var st = { type: 5, reqId: 2 };

    var wireBody = api.card('wire', { ar: 'الحزمة على السلك', en: 'The packet on the wire' }, 'draft-ietf-secsh-filexfer-02 §3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'الطلبات المتوازية', en: 'Parallel requests' }, '§3');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mType = api.metric({ label: { ar: 'النوع', en: 'Type' } });
    var mSize = api.metric({ label: { ar: 'طول الحزمة', en: 'Packet size' }, unit: 'B' });
    var mReq = api.metric({ label: { ar: 'رقم الطلب', en: 'Request id' } });
    var mWin = api.metric({ label: { ar: 'طلبات مفتوحة', en: 'In flight' } });

    var NAMES = { 1: 'INIT', 2: 'VERSION', 3: 'OPEN', 4: 'CLOSE', 5: 'READ', 6: 'WRITE', 101: 'STATUS', 102: 'HANDLE', 103: 'DATA' };

    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الطلب', en: 'Request type' }, value: '5',
      options: [{ value: '3', label: { ar: 'OPEN', en: 'OPEN' } },
                { value: '5', label: { ar: 'READ', en: 'READ' } },
                { value: '6', label: { ar: 'WRITE', en: 'WRITE' } }],
      onchange: function (v) { st.type = Number(v); build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'رقم الطلب', en: 'Request id' }, min: 1, max: 64, value: 2,
      oninput: function (v) { st.reqId = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'ابعت ٦٤ طلب قراءة', en: 'Send 64 reads' }, kind: 'primary', wide: true,
      onclick: function () { pipeline(); }
    });

    function u32(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }
    function u64(v) { return [0, 0, 0, 0].concat(u32(v)); }
    function str(s) {
      var b = u32(s.length);
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return b;
    }

    function build() {
      var body, fields;
      var handle = str('h1');
      if (st.type === 3) {
        // OPEN: المسار + pflags + attrs (attrs: flags = 0)
        body = u32(st.reqId).concat(str('/var/log/report.pdf'), u32(0x00000001), u32(0));
        fields = [
          { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 0, bits: 32, meaning: { ar: (body.length + 1) + ' بايت — بدون حقل الطول نفسه.', en: (body.length + 1) + ' bytes — excluding the length field itself.' }, rfc: '§3' },
          { key: 'type', name: { ar: 'النوع', en: 'Type' }, bit: 32, bits: 8, meaning: { ar: '٣ = OPEN.', en: '3 = OPEN.' }, rfc: '§6.4' },
          { key: 'id', name: { ar: 'رقم الطلب', en: 'Request id' }, bit: 40, bits: 32, meaning: { ar: String(st.reqId) + ' — الرد هيرجع بنفس الرقم.', en: String(st.reqId) + ' — the reply returns with the same number.' }, rfc: '§3' },
          { key: 'path', name: { ar: 'المسار', en: 'Path' }, bit: 72, bits: (4 + 17) * 8, meaning: { ar: 'string: طول ٤ بايت ثم المسار — ده اللي بيتكرر في كل طلب لو مفيش handle.', en: 'A string: 4-byte length then the path — the thing a handle saves you from repeating.' }, rfc: '§6.4' },
          { key: 'flags', name: { ar: 'pflags', en: 'pflags' }, bit: (72 + 21 * 8), bits: 32, meaning: { ar: '٠x١ = READ — أعلام فتح الملف (READ/WRITE/APPEND/CREAT/TRUNC/EXCL).', en: '0x1 = READ — open flags (READ/WRITE/APPEND/CREAT/TRUNC/EXCL).' }, rfc: '§5' },
          { key: 'attrs', name: { ar: 'attrs', en: 'attrs' }, bit: (72 + 25 * 8), bits: 32, meaning: { ar: 'أعلام الخصائص = ٠ (مفيش خصائص محددة).', en: 'Attribute flags = 0 (none specified).' }, rfc: '§5' }
        ];
      } else if (st.type === 5) {
        body = u32(st.reqId).concat(handle, u64(0), u32(32768));
        fields = [
          { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 0, bits: 32, meaning: { ar: (body.length + 1) + ' بايت.', en: (body.length + 1) + ' bytes.' }, rfc: '§3' },
          { key: 'type', name: { ar: 'النوع', en: 'Type' }, bit: 32, bits: 8, meaning: { ar: '٥ = READ.', en: '5 = READ.' }, rfc: '§6.5' },
          { key: 'id', name: { ar: 'رقم الطلب', en: 'Request id' }, bit: 40, bits: 32, meaning: { ar: String(st.reqId) + '.', en: String(st.reqId) + '.' }, rfc: '§3' },
          { key: 'handle', name: { ar: 'الـ handle', en: 'Handle' }, bit: 72, bits: (4 + 2) * 8, meaning: { ar: 'string "h1" — مرجع للملف المفتوح، مش مسار.', en: 'The string “h1” — a reference to the open file, not a path.' }, rfc: '§6.3' },
          { key: 'offset', name: { ar: 'الإزاحة (uint64)', en: 'Offset (uint64)' }, bit: (72 + 6 * 8), bits: 64, meaning: { ar: '٠ — من أول الملف، ٦٤ بت عشان الملفات الكبيرة.', en: '0 — from the start, 64 bits so huge files work.' }, rfc: '§6.5' },
          { key: 'count', name: { ar: 'الطول المطلوب', en: 'Length' }, bit: (72 + 14 * 8), bits: 32, meaning: { ar: '٣٢٧٦٨ = ٣٢ ك.ب — السيرفر ممكن يرجّع أقل.', en: '32768 = 32 KiB — the server may return less.' }, rfc: '§6.5' }
        ];
      } else {
        var data = str('PDF-1.7 sample bytes');
        body = u32(st.reqId).concat(handle, u64(0), data);
        fields = [
          { key: 'len', name: { ar: 'الطول', en: 'Length' }, bit: 0, bits: 32, meaning: { ar: (body.length + 1) + ' بايت.', en: (body.length + 1) + ' bytes.' }, rfc: '§3' },
          { key: 'type', name: { ar: 'النوع', en: 'Type' }, bit: 32, bits: 8, meaning: { ar: '٦ = WRITE.', en: '6 = WRITE.' }, rfc: '§6.6' },
          { key: 'id', name: { ar: 'رقم الطلب', en: 'Request id' }, bit: 40, bits: 32, meaning: { ar: String(st.reqId) + '.', en: String(st.reqId) + '.' }, rfc: '§3' },
          { key: 'handle', name: { ar: 'الـ handle', en: 'Handle' }, bit: 72, bits: 48, meaning: { ar: '"h1".', en: '“h1”.' }, rfc: '§6.3' },
          { key: 'offset', name: { ar: 'الإزاحة', en: 'Offset' }, bit: (72 + 6 * 8), bits: 64, meaning: { ar: '٠.', en: '0.' }, rfc: '§6.6' },
          { key: 'data', name: { ar: 'البيانات', en: 'Data' }, bit: (72 + 14 * 8), bits: (4 + 19) * 8, meaning: { ar: 'string: الطول ثم البايتات — نفس الترميز في كل مكان.', en: 'A string: length then bytes — the same encoding everywhere.' }, rfc: '§5' }
        ];
      }
      var bytes = u32(body.length + 1).concat([st.type], body);
      wire.set({ bytes: bytes, fields: fields, bitWords: 4,
        title: { ar: NAMES[st.type] + ' — ' + bytes.length + ' بايت', en: NAMES[st.type] + ' — ' + bytes.length + ' bytes' } });
      mType.set(NAMES[st.type]);
      mSize.set(String(bytes.length));
      mReq.set(String(st.reqId));
    }
    build();

    function pipeline() {
      seq.clear();
      var open = 0;
      for (var i = 1; i <= 8; i++) {
        (function (n) {
          setTimeout(function () {
            seq.add({ from: 'c', to: 's', label: { ar: 'READ #' + n + ' (إزاحة ' + (n - 1) * 32768 + ')', en: 'READ #' + n + ' (offset ' + (n - 1) * 32768 + ')' } });
            open++;
            mWin.set(String(open));
            if (n === 8) log.add(api.t('٨ طلبات اتبعتوا قبل أي رد — ده الـ pipelining اللي بيعوّض التأخير.', '8 requests sent before any reply — pipelining, which hides the latency.'), 'ok');
          }, n * 120);
        })(i);
      }
      for (var j = 1; j <= 8; j++) {
        (function (n) {
          setTimeout(function () {
            seq.add({ from: 's', to: 'c', label: { ar: 'DATA #' + n + ' (٣٢ ك.ب)', en: 'DATA #' + n + ' (32 KiB)' }, dashed: true });
            open = Math.max(0, open - 1);
            mWin.set(String(open));
            if (n === 8) mWin.set('0');
          }, 1400 + n * 90);
        })(j);
      }
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SFTP بيحل مشكلة FTP من جذورها: قناة واحدة مشفّرة، مفيش بورت بيانات بيتفتح، وhandle بدل تكرار المسار، ورقم طلب بيسمح بعمليات متوازية. والترميز ثنائي صارم (big-endian) — مفيش سطور نصّية تتفلتر.',
      '<b>Takeaway:</b> SFTP solves FTP’s problems at the root: one encrypted channel, no data port to open, a handle instead of repeating the path, and a request id that allows parallel operations. The encoding is strict binary (big-endian) — no text lines to mangle.'));
  }
});
