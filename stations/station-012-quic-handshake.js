// ==========================================================================
// المحطة ١٢ — مصافحة QUIC (RFC 9000 §7، §17.2؛ RFC 9001 §4)
// QUIC بيدمج مصافحة النقل ومصافحة TLS 1.3 في رحلة واحدة: أول رزمة Initial
// بتحمل ClientHello جوه إطار CRYPTO، والرد بيحمل ServerHello + شهادة.
// ==========================================================================
LAB.define({
  num: 12, id: 'quic-handshake', category: 'transport',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12h4l3-6 4 12 3-6h4"/></svg>',
  title: { ar: 'مصافحة QUIC: TLS جوه النقل، في رحلة واحدة', en: 'The QUIC handshake: TLS inside transport, in one round trip' },
  subtitle: { ar: 'QUIC · بداية الاتصال', en: 'QUIC · connection setup' },
  card: {
    ar: 'مفيش TCP تحتها: أول رزمة Initial بتحمل ClientHello، والرد بيحمل ServerHello والشهادة. رحلة واحدة وبيانات تبدأ.',
    en: 'No TCP underneath: the first Initial carries the ClientHello, the reply carries ServerHello and the certificate. One round trip and data starts.'
  },
  fact: {
    ar: 'رزمة QUIC الطويلة (Long Header) بتبدأ ببايت واحد: Header Form = ١، Fixed Bit = ١ (إلزامية، وبتفرّق QUIC عن البروتوكولات القديمة)، ونوع الرزمة ٢ بت (00 = Initial، 01 = 0-RTT، 10 = Handshake، 11 = Retry)، و٢ بت محجوزة، و٢ بت لطول رقم الرزمة. بعدها الإصدار (٤ بايت، 0x00000001 لـ QUIC v1)، ثم طول ومعرّف اتصال الوجهة DCID، ثم SCID، ثم Token (في Initial)، ثم Length (varint) اللي بيغطي رقم الرزمة والحمولة، ثم رقم الرزمة. الـ Initial بيتحمّل جواه إطارات: إطار CRYPTO (نوع 0x06) فيه ClientHello، وإطارات ACK وPADDING. الأهم: الـ Initial مش مشفّر بالكامل — حمولته مشفّرة بمفاتيح مشتقة من DCID الأولي (RFC 9001 §5.2) عشان أي وسيط يقدر يقرأ الحقول الأساسية، والحماية الحقيقية بتبدأ مع Handshake. Retry (نوع ١١) بيضيف رحلة كاملة لكن بيثبت عنوان العميل ضد انتحال المصدر.',
    en: 'A QUIC long header starts with one byte: Header Form = 1, Fixed Bit = 1 (mandatory, and what separates QUIC from legacy protocols), a 2-bit packet type (00 Initial, 01 0-RTT, 10 Handshake, 11 Retry), two reserved bits, and two bits of packet number length. Then the version (4 bytes, 0x00000001 for QUIC v1), the destination connection ID length and value, the source connection ID, a token in Initial packets, a varint Length covering the packet number and payload, and the packet number. The Initial payload carries frames: a CRYPTO frame (type 0x06) holding the ClientHello, plus ACK and PADDING frames. Crucially the Initial is not fully protected — its payload is encrypted with keys derived from the initial DCID (RFC 9001 §5.2) so any middlebox can read the essential fields, and real protection starts with the Handshake packets. Retry (type 11) costs a full extra round trip but proves the client owns its address.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل «Retry» وابعت من الأول: الرحلة بتبقى تلاتة بدل واحدة، والعميل بيعيد الـ Initial بنفس DCID لكن بـ Token. بص على حقل Length: بيغطي رقم الرزمة + الحمولة، مش الهيدر كله.',
    en: '<b>Try this:</b> switch Retry on and start again: the handshake costs three flights instead of one, and the client resends its Initial with the same DCID but a token. Watch the Length field: it covers the packet number plus the payload, not the whole header.'
  },
  rfcLabel: 'RFC 9000 §17.2',
  sourceLabel: 'RFC 9000 §7, §17.2; RFC 9001 §4, §5.2',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2',

  init: function (api) {
    var phase = 0, retryOn = false, rtts = 0, pn = 0, retried = false;
    var DCID = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    var SCID = [0x11, 0x22, 0x33, 0x44];
    var sDCID = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02];

    var body = api.card('wire', { ar: 'رزمة Initial على السلك', en: 'The Initial packet on the wire' }, 'RFC 9000 §17.2.2');
    var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 2 });

    var seqBody = api.card('stage', { ar: 'المصافحة', en: 'The handshake' }, 'RFC 9001 §4');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'client' } }, { id: 's', label: { ar: 'السيرفر', en: 'server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل الأحداث', en: 'Event log' }, '');
    var log = LAB.log(logBody);

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });
    var mRtt = api.metric({ label: { ar: 'الرحلات', en: 'Round trips' } });
    var mPn = api.metric({ label: { ar: 'رقم الرزمة', en: 'Packet number' } });
    var mKeys = api.metric({ label: { ar: 'المفاتيح', en: 'Keys' } });

    // رزمة Initial: هيدر طويل + حمولة فيها إطار CRYPTO.
    function initialBytes(dcid, token, packetNo, cryptoPayload) {
      var first = 0xC0 | 0x00 | 0x01;   // form=1, fixed=1, type=00, reserved=00, pnlen=1 byte
      var b = [first, 0x00, 0x00, 0x00, 0x01];
      b.push(dcid.length); b = b.concat(dcid);
      b.push(SCID.length); b = b.concat(SCID);
      // Token Length (varint 1 بايت) + Token
      b.push(token.length); b = b.concat(token);
      // Length (varint، ٢ بايت): رقم الرزمة (١) + الحمولة
      var payloadLen = 1 + cryptoPayload.length;
      b.push(0x40 | (payloadLen >> 8), payloadLen & 255);
      b.push(packetNo & 255);
      b = b.concat(cryptoPayload);
      return b;
    }
    // إطار CRYPTO (نوع ٠x06): Offset (varint) + Length (varint) + البيانات
    function cryptoFrame(offset, data) {
      return [0x06, offset, data.length].concat(data);
    }
    function showInitial(label, token, packetNo, frameData) {
      var bytes = initialBytes(DCID, token, packetNo, cryptoFrame(0, frameData));
      var fields = [
        { key: 'first', name: { ar: 'البايت الأول', en: 'First byte' }, bit: 0, bits: 8,
          meaning: { ar: 'Header Form=١، Fixed Bit=١، النوع=00 (Initial)، محجوز=00، طول رقم الرزمة=٠١ (بايت واحد).',
            en: 'Header Form=1, Fixed Bit=1, type=00 (Initial), reserved=00, packet number length=01 (one byte).' }, rfc: 'RFC 9000 §17.2' },
        { key: 'ver', name: { ar: 'الإصدار', en: 'Version' }, bit: 8, bits: 32,
          meaning: { ar: '0x00000001 = QUIC v1.', en: '0x00000001 is QUIC v1.' }, rfc: 'RFC 9000 §15' },
        { key: 'dcil', name: { ar: 'طول DCID', en: 'DCID length' }, bit: 40, bits: 8, meaning: { ar: 'عدد بايتات معرّف اتصال الوجهة (٠–٢٠).', en: 'Destination connection ID length (0–20).' }, rfc: 'RFC 9000 §17.2' },
        { key: 'dcid', name: { ar: 'DCID', en: 'DCID' }, bit: 48, bits: DCID.length * 8, meaning: { ar: 'معرّف الاتصال عند الوجهة. في أول Initial بيُختار عشوائيًا، ومنه تُشتق مفاتيح Initial.', en: 'The destination connection ID. In the first Initial it is random, and the initial keys are derived from it.' }, rfc: 'RFC 9001 §5.2' },
        { key: 'scil', name: { ar: 'طول SCID', en: 'SCID length' }, bit: 48 + DCID.length * 8, bits: 8, meaning: { ar: 'طول معرّف الاتصال المصدر.', en: 'Source connection ID length.' }, rfc: 'RFC 9000 §17.2' },
        { key: 'scid', name: { ar: 'SCID', en: 'SCID' }, bit: 56 + DCID.length * 8, bits: SCID.length * 8, meaning: { ar: 'المعرّف اللي العميل عايز السيرفر يستخدمه في الرد.', en: 'The ID the client wants the server to use when replying.' }, rfc: 'RFC 9000 §17.2' },
        { key: 'token', name: { ar: 'Token', en: 'Token' }, bit: 56 + (DCID.length + SCID.length) * 8, bits: 8 + token.length * 8,
          meaning: { ar: 'طول + توكن من Retry أو NEW_TOKEN؛ فاضي في أول Initial بدون Retry.', en: 'Length plus a token from Retry or NEW_TOKEN; empty in a first Initial with no Retry.' }, rfc: 'RFC 9000 §17.2.2' },
        { key: 'len', name: { ar: 'Length', en: 'Length' }, bit: 64 + (DCID.length + SCID.length + token.length) * 8, bits: 16,
          // القيمة المعروضة هي الطول بعد فك ترميز الـ varint (البادئة 01 معناها قراءتان).
          value: '0x' + LAB.hx(0x4000 | (1 + frameData.length), 4) + ' = ' + (1 + frameData.length) + ' B',
          showDec: false,
          meaning: { ar: 'طول رقم الرزمة + الحمولة بترميز varint (البادئة 01 = قراءتان). الهيدر نفسه مش داخل في الرقم ده.', en: 'Packet number plus payload as a varint (prefix 01 means two bytes). The header itself is not included.' }, rfc: 'RFC 9000 §16, §17.2' },
        { key: 'pn', name: { ar: 'رقم الرزمة', en: 'Packet number' }, bit: 80 + (DCID.length + SCID.length + token.length) * 8, bits: 8,
          meaning: { ar: 'رقم متزايد لكل رزمة؛ بيُستخدم في تأكيد الاستلام وكشف الفقدان.', en: 'Incremented per packet; used for acknowledgments and loss detection.' }, rfc: 'RFC 9000 §12.3' },
        { key: 'crypto', name: { ar: 'إطار CRYPTO', en: 'CRYPTO frame' }, bit: 88 + (DCID.length + SCID.length + token.length) * 8, bits: frameData.length * 8,
          meaning: { ar: 'نوع 0x06، إزاحة، طول، ثم بيانات TLS (ClientHello).', en: 'Type 0x06, offset, length, then the TLS data (ClientHello).' }, rfc: 'RFC 9000 §19.6' }
      ];
      wire.set({ bytes: bytes, fields: fields, bitWords: 2, title: label });
    }

    var bStart = api.ui.button(api.panel, {
      label: { ar: 'ابعت Initial (ClientHello)', en: 'Send the Initial (ClientHello)' },
      onclick: function () { sendInitial(); }
    });
    var bReply = api.ui.button(api.panel, {
      label: { ar: 'رد السيرفر (Initial + Handshake)', en: 'Server reply (Initial + Handshake)' }, kind: 'alt',
      onclick: function () { serverReply(); }
    });
    var bDone = api.ui.button(api.panel, {
      label: { ar: 'العميل يبعت Finished', en: 'Client sends Finished' },
      onclick: function () { finished(); }
    });
    var bReset = api.ui.button(api.panel, { label: { ar: 'إعادة', en: 'Reset' }, kind: 'ghost', onclick: function () { reset(); } });
    api.ui.toggle(api.panel, { label: { ar: 'السيرفر يبعت Retry', en: 'Server sends Retry' }, onchange: function (v) { retryOn = v; } });

    function sendInitial() {
      if (phase !== 0) return;
      var token = retryOn ? [0x74, 0x6f, 0x6b, 0x65, 0x6e] : [];
      showInitial({ ar: 'Initial من العميل — CRYPTO فيه ClientHello', en: 'Client Initial — CRYPTO carrying the ClientHello' },
        token, pn, [0x01, 0x00, 0x00, 0xc8, 0x03, 0x03, 0x9a, 0x8f]);
      seq.add({ from: 'c', to: 's', label: 'Initial  pn=' + pn + '  CRYPTO(ClientHello)', note: { ar: 'مفاتيح Initial من DCID', en: 'initial keys from the DCID' } });
      log.add('→ Initial pn=' + pn + ', DCID ' + LAB.hexdump(DCID) + (token.length ? ', token ' + token.length + ' B' : ', no token'), 'send', rtts);
      log.add('client: initial keys derived from the DCID (RFC 9001 §5.2)', 'state', rtts);
      phase = 1; pn++;
      paint();
    }
    function serverReply() {
      if (phase !== 1) return;
      if (retryOn && !retried) {
        // Retry: رزمة نوع ١١ بتوكن جديد، والعميل بيعيد الـ Initial.
        retried = true;
        seq.add({ from: 's', to: 'c', label: 'Retry  (type 11)', note: { ar: 'توكن يثبت العنوان', en: 'a token that proves the address' }, dashed: true, color: 'rgba(247,178,63,.85)' });
        log.add('← Retry: new connection ID + token; client must resend its Initial', 'recv', rtts);
        rtts += 1;
        seq.add({ from: 'c', to: 's', label: 'Initial  pn=' + pn + '  + token' });
        log.add('→ Initial resent with the token (extra round trip)', 'send', rtts);
        pn++;
        paint();
        return;
      }
      seq.add({ from: 's', to: 'c', label: 'Initial(ACK, CRYPTO SH) + Handshake(cert, Finished)', note: { ar: 'Handshake keys', en: 'handshake keys' } });
      log.add('← Initial + Handshake: ServerHello, certificate, Finished', 'recv', rtts);
      log.add('server: handshake keys installed; client can send 1-RTT data next', 'state', rtts);
      rtts += 1;
      phase = 2;
      paint();
    }
    function finished() {
      if (phase !== 2) return;
      seq.add({ from: 'c', to: 's', label: 'Handshake(Finished) + 1-RTT data', note: { ar: 'أول بيانات في نفس الرحلة', en: 'first data in the same flight' } });
      log.add('→ Handshake Finished, 1-RTT keys in use; application data flows', 'send', rtts);
      phase = 3;
      paint();
    }
    function reset() {
      phase = 0; rtts = 0; pn = 0; retried = false;
      seq.clear(); log.clear();
      wire.set({ bytes: [], fields: [], bitWords: 2, title: { ar: 'ابعت Initial الأول', en: 'Send the first Initial' } });
      paint();
    }
    function paint() {
      bStart.disable(phase !== 0);
      bReply.disable(phase !== 1);
      bDone.disable(phase !== 2);
      mState.set(phase === 0 ? 'idle' : phase === 1 ? 'client initial sent' : phase === 2 ? 'handshake keys' : '1-RTT established');
      mRtt.set(String(rtts));
      mPn.set(String(pn));
      mKeys.set(phase >= 3 ? '1-RTT' : phase === 2 ? 'Handshake + 1-RTT' : 'Initial');
    }
    paint();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> QUIC مش TLS فوق TCP — الاتنين مدموجين: الـ Initial بيحمل ClientHello، ورد السيرفر بيحمل ServerHello والشهادة، والبيانات بتبدأ بعد رحلة واحدة (رحلة إضافية لو فيه Retry). المكسب مش تجميلي: كل رحلة بتوفر RTT كامل، ومعاه بتختفي مشاكل ترتيب الرزم على مستوى النقل.',
      '<b>Takeaway:</b> QUIC is not TLS over TCP: the two are merged. The Initial carries the ClientHello, the reply carries ServerHello and the certificate, and data starts after one round trip (one more with Retry). The gain is not cosmetic: each saved flight is a full RTT, and transport-level head-of-line blocking disappears with it.'));
  }
});
