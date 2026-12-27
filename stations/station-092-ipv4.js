// ==========================================================================
// المحطة ٩٢ — رأس IPv4 (RFC 791 §3.1)
// ٢٠ بايت بتحدد كل حاجة: النسخة، طول الرأس، الطول الكلي، TTL، البروتوكول،
// وعنوانان — والـ checksum محسوب فعليًا (مجموع متمم الواحد) على الرأس.
// ==========================================================================
LAB.define({
  num: 92, id: 'ipv4', category: 'foundation',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 10h18M8 10v9M3 15h18"/></svg>',
  title: { ar: 'رأس IPv4: ٢٠ بايت بتحكم كل حاجة', en: 'The IPv4 header: 20 bytes that run everything' },
  subtitle: { ar: 'IPv4 · الرأس والـ TTL', en: 'IPv4 · header and TTL' },
  card: {
    ar: 'الـ TTL هو عدّاد بيقل عند كل راوتر — لما يوصل صفر الحزمة بتموت. والـ checksum بيحمي الرأس بس، مش البيانات.',
    en: 'The TTL is a counter that drops at every router — at zero the packet dies. And the checksum protects the header only, not the data.'
  },
  fact: {
    ar: 'رأس IPv4 (RFC 791 §3.1) ٢٠ بايت على الأقل: (١) Version (٤ بت) = 4. (٢) IHL (٤ بت) = طول الرأس بوحدات ٣٢ بت، فـ 5 معناها ٢٠ بايت و15 معناها ٦٠ بايت (أقصى عدد خيارات). (٣) Type of Service — دلوقتي DSCP (٦ بت) وECN (بتان) حسب RFC 2474 وRFC 3168. (٤) Total Length (١٦ بت) = الرأس + البيانات، وأقصى قيمة ٦٥٥٣٥. (٥) Identification (١٦ بت) — رقم بيتكرر في كل جزء لما الحزمة تتفتّت. (٦) Flags (٣ بت): محجوز، DF (لا تفتّت)، MF (في أجزاء بعده). (٧) Fragment Offset (١٣ بت) بوحدات ٨ بايت. (٨) TTL (٨ بت): كل راوتر بيقلّله ١، ولما يوصل صفر بيرمي الحزمة ويبعت ICMP Time Exceeded — وده بالظبط اللي traceroute بيستغله. (٩) Protocol (٨ بت): 1 = ICMP، 6 = TCP، 17 = UDP، 47 = GRE، 50 = ESP، 89 = OSPF. (١٠) Header Checksum (١٦ بت): مجموع متمم الواحد (one’s complement) على الرأس بس، وبيتحسب من جديد عند كل راوتر لأن الـ TTL بيتغيّر. (١١) Source و(١٢) Destination (٣٢ بت لكل واحد). الـ MTU الأدنى اللي أي وصلة لازم تدعمه ٥٧٦ بايت (RFC 791 §3.2)، وأغلب الشبكات ١٥٠٠.',
    en: 'The IPv4 header (RFC 791 §3.1) is at least 20 bytes: (1) Version (4 bits) = 4. (2) IHL (4 bits) = header length in 32-bit words, so 5 means 20 bytes and 15 means 60 (the maximum with options). (3) Type of Service — today DSCP (6 bits) and ECN (2 bits) per RFC 2474 and RFC 3168. (4) Total Length (16 bits) = header plus data, maximum 65535. (5) Identification (16 bits), repeated on every fragment. (6) Flags (3 bits): reserved, DF (do not fragment), MF (more fragments). (7) Fragment Offset (13 bits) in 8-byte units. (8) TTL (8 bits): every router decrements it, and at zero the packet is dropped and ICMP Time Exceeded goes back — exactly what traceroute exploits. (9) Protocol (8 bits): 1 = ICMP, 6 = TCP, 17 = UDP, 47 = GRE, 50 = ESP, 89 = OSPF. (10) Header Checksum (16 bits): the one-complement sum over the header only, recomputed at every router because the TTL changed. (11) Source and (12) Destination, 32 bits each. The minimum MTU any link must carry is 576 bytes (RFC 791 §3.2); most links use 1500.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> نزّل الـ TTL لـ ١ وشوف الحزمة بتموت بعد أول راوتر. بعد كده بدّل البروتوكول لـ UDP وشوف الرقم بيتغيّر — الرقم ده هو اللي بيقول للمستقبل يسلّم البيانات لمين.',
    en: '<b>Try this:</b> drop the TTL to 1 and watch the packet die after the first router. Then switch the protocol to UDP and watch the number change — that number is what tells the receiver which stack to hand the data to.'
  },
  rfcLabel: 'RFC 791 §3.1',
  sourceLabel: 'RFC 791 §3.1 (header), §3.2 (fragmentation and MTU), RFC 2474 §3 (DSCP), RFC 3168 §5 (ECN), RFC 1812 §4.3.2.7 (TTL)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc791.html#section-3.1',

  init: function (api) {
    var st = { ttl: 64, proto: 6, opt: false, hop: 0 };

    var wireBody = api.card('wire', { ar: 'الحزمة على السلك', en: 'The packet on the wire' }, 'RFC 791 §3.1');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var logBody = api.card('log', { ar: 'سجل الرحلة', en: 'The journey' }, 'RFC 791 §3.1');
    var log = LAB.log(logBody);

    var mTtl = api.metric({ label: { ar: 'TTL الحالي', en: 'Current TTL' } });
    var mSum = api.metric({ label: { ar: 'Checksum', en: 'Checksum' } });
    var mSize = api.metric({ label: { ar: 'الطول الكلي', en: 'Total length' }, unit: 'B' });
    var mIhl = api.metric({ label: { ar: 'IHL', en: 'IHL' } });

    var ttl = api.ui.slider(api.panel, {
      label: { ar: 'TTL عند الإرسال', en: 'TTL when sent' }, min: 1, max: 128, step: 1, value: 64,
      oninput: function (v) { st.ttl = v; st.hop = 0; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'البروتوكول', en: 'Protocol' }, value: '6',
      options: [{ value: '6', label: { ar: 'TCP (6)', en: 'TCP (6)' } },
                { value: '17', label: { ar: 'UDP (17)', en: 'UDP (17)' } },
                { value: '1', label: { ar: 'ICMP (1)', en: 'ICMP (1)' } }],
      onchange: function (v) { st.proto = Number(v); build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'خيارات (IHL=6)', en: 'Options (IHL=6)' }, value: false,
      onLabel: { ar: 'موجودة', en: 'present' }, offLabel: { ar: 'مفيش', en: 'none' },
      onchange: function (v) { st.opt = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'راوتر: TTL − 1', en: 'A router: TTL − 1' }, kind: 'primary', wide: true,
      onclick: function () { hop(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'من الأول', en: 'Reset' }, kind: 'ghost',
      onclick: function () { st.hop = 0; log.clear(); build(); }
    });

    // مجموع متمم الواحد: نجمع كلمات ١٦ بت مع اللف (carry)، وبعدين نعكس البتات.
    function checksum(bytes) {
      var sum = 0;
      for (var i = 0; i < bytes.length; i += 2) {
        var w = (bytes[i] << 8) | (bytes[i + 1] == null ? 0 : bytes[i + 1]);
        sum += w;
        if (sum > 0xFFFF) sum = (sum & 0xFFFF) + (sum >>> 16);
      }
      return (~sum) & 0xFFFF;
    }
    function ip(a, b, c, d) { return [a, b, c, d]; }

    function header(ttlLeft) {
      var opts = st.opt ? [0x01, 0x01, 0x01, 0x00] : [];   // NOP, NOP, NOP, EOL
      var ihl = 5 + opts.length / 4;
      var payload = [];
      if (st.proto === 6) payload = [0xD4, 0x31, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00];
      else if (st.proto === 17) payload = [0x00, 0x35, 0x00, 0x35, 0x00, 0x2C, 0x00, 0x00];
      else payload = [0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01];
      var total = ihl * 4 + payload.length;
      var h = [0x40 | ihl, 0x00,
        (total >> 8) & 255, total & 255,
        0x1C, 0x46,
        0x40, 0x00,
        ttlLeft, st.proto,
        0x00, 0x00]
        .concat(ip(10, 0, 0, 5)).concat(ip(93, 184, 216, 34)).concat(opts);
      var c = checksum(h);
      h[10] = (c >> 8) & 255; h[11] = c & 255;
      return { header: h, payload: payload, total: total, ihl: ihl, sum: c };
    }

    function build() {
      var left = Math.max(0, st.ttl - st.hop);
      var r = header(left);
      var bytes = r.header.concat(r.payload);
      var protoName = st.proto === 6 ? 'TCP' : st.proto === 17 ? 'UDP' : 'ICMP';

      wire.set({ bytes: bytes, bitWords: 4,
        title: { ar: 'IPv4 · ' + protoName + ' · ' + bytes.length + ' بايت', en: 'IPv4 · ' + protoName + ' · ' + bytes.length + ' bytes' },
        fields: [
          { key: 'ver', name: { ar: 'Version + IHL', en: 'Version + IHL' }, bit: 0, bits: 8, meaning: { ar: '4 = IPv4، وIHL = ' + r.ihl + ' يعني رأس ' + (r.ihl * 4) + ' بايت (' + (r.ihl - 5) * 4 + ' بايت خيارات).', en: '4 = IPv4, and IHL = ' + r.ihl + ' means a ' + (r.ihl * 4) + '-byte header (' + (r.ihl - 5) * 4 + ' bytes of options).' }, rfc: 'RFC 791 §3.1' },
          { key: 'dscp', name: { ar: 'DSCP + ECN', en: 'DSCP + ECN' }, bit: 8, bits: 8, meaning: { ar: '0x00 = best effort، من غير أي علامة ازدحام. DSCP بيقول للراوترز أولوية الحزمة.', en: '0x00 = best effort with no congestion marking. DSCP tells routers the priority of this packet.' }, rfc: 'RFC 2474 §3' },
          { key: 'len', name: { ar: 'Total Length', en: 'Total length' }, bit: 16, bits: 16, meaning: { ar: r.total + ' بايت — الرأس + البيانات. الراوتر بيستخدمه عشان يعرف فين تنتهي الحمولة.', en: r.total + ' bytes — header plus data. Routers use it to know where the payload ends.' }, rfc: 'RFC 791 §3.1' },
          { key: 'id', name: { ar: 'Identification', en: 'Identification' }, bit: 32, bits: 16, meaning: { ar: '0x1C46 — نفس الرقم بيتكرر في كل جزء لو الحزمة اتفتّت، فالمستقبل يعرف يجمّعها.', en: '0x1C46 — the same value repeats on every fragment so the receiver can reassemble.' }, rfc: 'RFC 791 §3.1' },
          { key: 'flags', name: { ar: 'Flags + Offset', en: 'Flags + offset' }, bit: 48, bits: 16, meaning: { ar: 'DF مرفوع (مش مسموح تفتيت) والـ MF واقع، والـ offset صفر — حزمة كاملة مش جزء.', en: 'DF is set (fragmentation forbidden), MF is clear, offset zero — a whole packet, not a fragment.' }, rfc: 'RFC 791 §3.1' },
          { key: 'ttl', name: { ar: 'TTL', en: 'TTL' }, bit: 64, bits: 8, value: '0x' + left.toString(16).toUpperCase(), meaning: { ar: left + ' — بيفضل يقل عند كل راوتر. عند الصفر: الحزمة تموت وICMP Time Exceeded يرجع للمرسل.', en: left + ' — decremented at every router. At zero the packet dies and ICMP Time Exceeded goes back to the sender.' }, rfc: 'RFC 791 §3.1' },
          { key: 'proto', name: { ar: 'Protocol', en: 'Protocol' }, bit: 72, bits: 8, value: st.proto + ' (' + protoName + ')', meaning: { ar: 'رقم البروتوكول اللي جوه: 1 = ICMP، 6 = TCP، 17 = UDP. ده اللي بيحدد مين هيستلم البيانات.', en: 'The protocol inside: 1 = ICMP, 6 = TCP, 17 = UDP. It decides who receives the data.' }, rfc: 'RFC 791 §3.1' },
          { key: 'sum', name: { ar: 'Header Checksum', en: 'Header checksum' }, bit: 80, bits: 16, value: '0x' + ('0000' + r.sum.toString(16).toUpperCase()).slice(-4), meaning: { ar: 'مجموع متمم الواحد على الرأس بس — بيتحسب من جديد عند كل راوتر لأن الـ TTL اتغيّر.', en: 'The one-complement sum over the header only — recomputed at every router because the TTL changed.' }, rfc: 'RFC 791 §3.1' },
          { key: 'src', name: { ar: 'Source', en: 'Source' }, bit: 96, bits: 32, value: '10.0.0.5', meaning: { ar: 'عنوان المرسل — 10.0.0.5 عنوان خاص (RFC 1918) بيتحوّل بـ NAT قبل الإنترنت.', en: 'The sender — 10.0.0.5 is a private address (RFC 1918) that NAT rewrites before the internet.' }, rfc: 'RFC 1918 §3' },
          { key: 'dst', name: { ar: 'Destination', en: 'Destination' }, bit: 128, bits: 32, value: '93.184.216.34', meaning: { ar: 'عنوان المستقبل — والراوتر بيختار المسار من الرقم ده بس.', en: 'The destination — and the router picks the path from this number alone.' }, rfc: 'RFC 791 §3.1' },
          { key: 'pl', name: { ar: 'الحمولة', en: 'Payload' }, bit: (r.ihl * 32), bits: r.payload.length * 8, meaning: { ar: r.payload.length + ' بايت ' + protoName + ' — الرأس مش عارف عنهم حاجة، والـ checksum مش بيحميهم.', en: r.payload.length + ' bytes of ' + protoName + ' — the header knows nothing about them and the checksum does not cover them.' }, rfc: 'RFC 791 §3.1' }
        ] });

      mTtl.set(String(left));
      mSum.set('0x' + ('0000' + r.sum.toString(16).toUpperCase()).slice(-4));
      mSize.set(String(r.total));
      mIhl.set(String(r.ihl));

      log.clear();
      if (st.hop === 0) {
        log.add(api.t('إرسال: TTL = ' + left + ' · ' + protoName + ' · ' + r.total + ' بايت', 'Sent: TTL = ' + left + ' · ' + protoName + ' · ' + r.total + ' bytes'), 'send');
      }
      for (var i = 1; i <= st.hop; i++) {
        var after = st.ttl - i;
        if (after > 0) log.add(api.t('راوتر ' + i + ': TTL ' + (after + 1) + ' → ' + after + ' · checksum اتحسب من جديد', 'Router ' + i + ': TTL ' + (after + 1) + ' → ' + after + ' · checksum recomputed'), 'ok');
        else log.add(api.t('راوتر ' + i + ': TTL وصل صفر — الحزمة اترمت، وICMP Time Exceeded (النوع ١١) رجع للمرسل.', 'Router ' + i + ': TTL hit zero — the packet is dropped and ICMP Time Exceeded (type 11) goes back to the sender.'), 'err');
      }
      if (left === 0) log.add(api.t('traceroute بيستغل الحكاية دي: بيبعت TTL = 1، 2، 3… ويجمع عناوين الراوترز من ردود ICMP.', 'traceroute exploits exactly this: it sends TTL = 1, 2, 3… and collects router addresses from the ICMP replies.'), 'warn');
    }

    function hop() {
      if (st.ttl - st.hop <= 0) { log.add(api.t('الحزمة ميتة أصلًا — اضغط «من الأول».', 'The packet is already dead — press Reset.'), 'warn'); return; }
      st.hop++;
      build();
    }

    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> رأس IPv4 بسيط لكن كل بايت فيه شغّال: IHL بيقول للراوتر يقرأ منين، Total Length بيقول فين تنتهي الحزمة، والـ TTL بيمنع الحزم إنها تلف للأبد. والـ checksum بيحمي الرأس بس — سلامة البيانات مسؤولية TCP أو UDP.',
      '<b>Takeaway:</b> The IPv4 header is small but every byte works: IHL tells a router where the payload starts, Total Length where it ends, and the TTL stops packets circling forever. The checksum protects the header only — data integrity is TCP or UDP business.'));
  }
});
