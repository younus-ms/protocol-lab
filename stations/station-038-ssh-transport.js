// ==========================================================================
// المحطة ٣٨ — طبقة نقل SSH (RFC 4253)
// SSH مش "قشرة آمنة": تحته بروتوكول نقل ليها رأسها وقواعدها: تبادل نسخة،
// ثم KEXINIT، ثم تبادل مفاتيح، ثم كل رسالة في حزمة ليها طول وحشو وMAC.
// ==========================================================================
LAB.define({
  num: 38, id: 'ssh-transport', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 10l2 2-2 2M12 14h5"/></svg>',
  title: { ar: 'SSH: طبقة النقل والحزمة', en: 'SSH: the transport layer and its packet' },
  subtitle: { ar: 'SSH · تبادل المفاتيح والتغليف', en: 'SSH · key exchange and framing' },
  card: {
    ar: 'كل رسالة SSH بتتغلّف: طول، طول الحشو، الحمولة، حشو عشوائي، ثم MAC — والحشو مش ترف، ده إخفاء للحجم.',
    en: 'Every SSH message is wrapped: length, padding length, payload, random padding, then a MAC — and the padding is not decoration, it hides the size.'
  },
  fact: {
    ar: 'SSH (RFC 4253) بيبدأ بتبادل نصّي واضح: كل طرف يبعت "SSH-2.0-<software>\r\n" (النسخة ١.٩٩ محجوزة للتوافق). بعد كده رسالة KEXINIT (رقم ٢٠) فيها قوائم الخوارزميات: تبادل المفاتيح (curve25519-sha256، ecdh-sha2-nistp256، diffie-hellman-group14-sha256)، مفتاح المضيف، التشفير (aes128-gcm@openssh.com، chacha20-poly1305@openssh.com)، الـ MAC، والضغط. كل طرف يختار أول خوارزمية في قائمته موجودة في قائمة التاني. بعد تبادل المفاتيح (KEXDH_INIT ٣٠ وKEXDH_REPLY ٣١، أو KEX_ECDH) بيتبعت NEWKEYS (٢١) في الاتجاهين، وكل رسالة بعده مشفّرة. الحزمة: packet_length (٤ بايت) + padding_length (١ بايت) + payload + random padding، بحيث الطول الكلي (بما فيه الـ MAC لو منفصل) يكون من مضاعفات ٨ أو طول كتلة التشفير، والحشو ٤ بايت على الأقل. الرسائل اللي بعد التشفير: sequence number بيزيد لكل حزمة (مش بيتبعت، الاتنين بيحسبوه)، والـ MAC بيتحسب على sequence_number || packet كامل. رسالة DISCONNECT (١) والـ IGNORE (٢) وDEBUG (٤) وSERVICE_REQUEST (٥) كلها في نفس التغليف. الـ kex hash بيغطي نسخة الطرفين وKEXINIT كامل والمفاتيح، فأي تعديل بيفشل التبادل.',
    en: 'SSH (RFC 4253) begins with a plaintext version exchange: each side sends “SSH-2.0-<software>\\r\\n” (version 1.99 is reserved for compatibility). Then KEXINIT (message 20) lists algorithms: key exchange (curve25519-sha256, ecdh-sha2-nistp256, diffie-hellman-group14-sha256), host key, cipher (aes128-gcm@openssh.com, chacha20-poly1305@openssh.com), MAC, and compression. Each side picks the first algorithm in its own list that the other also offers. After the key exchange (KEXDH_INIT 30 and KEXDH_REPLY 31, or KEX_ECDH), each direction sends NEWKEYS (21), and every message after that is encrypted. The packet: packet_length (4 bytes) + padding_length (1 byte) + payload + random padding, sized so the whole packet (including a separate MAC) is a multiple of 8 or of the cipher block size, with at least 4 bytes of padding. After encryption: a sequence number increments per packet (it is not sent — both sides count it), and the MAC covers sequence_number || the whole packet. DISCONNECT (1), IGNORE (2), DEBUG (4) and SERVICE_REQUEST (5) all use the same framing. The kex hash covers both version strings, the whole KEXINIT and the keys, so any edit fails the exchange.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك «حجم الحمولة» وشوف الحشو بيتغيّر عشان الطول يفضل من مضاعفات ٨. بعد كده بدّل التشفير لـ aes128-ctr وشوف الـ MAC المنفصل بيرجع، وبدّل لـ aes128-gcm وشوفه بيتشال (التشفير بقى AEAD).',
    en: '<b>Try this:</b> move “payload size” and watch the padding change so the length stays a multiple of 8. Then switch the cipher to aes128-ctr and watch a separate MAC reappear, and to aes128-gcm and watch it vanish (the cipher is AEAD now).'
  },
  rfcLabel: 'RFC 4253 §6',
  sourceLabel: 'RFC 4253 §4.2 (version exchange), §6 (binary packet), §7 (key exchange), §9 (algorithms), RFC 5656 (ECDH)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc4253.html#section-6',

  init: function (api) {
    var st = { payload: 32, cipher: 'gcm' };

    var wireBody = api.card('wire', { ar: 'حزمة SSH مشفّرة', en: 'An encrypted SSH packet' }, 'RFC 4253 §6');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'من النسخة لـ NEWKEYS', en: 'From version string to NEWKEYS' }, 'RFC 4253 §4.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'الخوارزميات المختارة', en: 'Negotiated algorithms' }, '');
    var log = LAB.log(logBody);

    var mPad = api.metric({ label: { ar: 'الحشو', en: 'Padding' }, unit: 'B' });
    var mTotal = api.metric({ label: { ar: 'طول الحزمة', en: 'Packet size' }, unit: 'B' });
    var mMac = api.metric({ label: { ar: 'MAC', en: 'MAC' }, unit: 'B' });
    var mMod = api.metric({ label: { ar: 'باقي القسمة على ٨', en: 'mod 8' } });

    api.ui.slider(api.panel, {
      label: { ar: 'حجم الحمولة', en: 'Payload size' }, min: 8, max: 96, step: 1, value: 32,
      format: function (v) { return v + ' B'; },
      oninput: function (v) { st.payload = v; build(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'التشفير', en: 'Cipher' }, value: 'gcm',
      options: [{ value: 'ctr', label: { ar: 'aes128-ctr', en: 'aes128-ctr' } },
                { value: 'gcm', label: { ar: 'aes128-gcm', en: 'aes128-gcm' } }],
      onchange: function (v) { st.cipher = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'امشي خطوة', en: 'Next step' }, kind: 'primary', wide: true,
      onclick: function () { step(); }
    });

    var stepIdx = 0;
    var STEPS = [
      { from: 'c', to: 's', ar: 'SSH-2.0-OpenSSH_9.6 (نص واضح)', en: 'SSH-2.0-OpenSSH_9.6 (plaintext)' },
      { from: 's', to: 'c', ar: 'SSH-2.0-OpenSSH_9.6 (نص واضح)', en: 'SSH-2.0-OpenSSH_9.6 (plaintext)' },
      { from: 'c', to: 's', ar: 'KEXINIT ٢٠ — قوائم الخوارزميات', en: 'KEXINIT 20 — algorithm lists' },
      { from: 's', to: 'c', ar: 'KEXINIT ٢٠', en: 'KEXINIT 20' },
      { from: 'c', to: 's', ar: 'KEX_ECDH_INIT ٣٠ — المفتاح العام', en: 'KEX_ECDH_INIT 30 — ephemeral public key' },
      { from: 's', to: 'c', ar: 'KEX_ECDH_REPLY ٣١ — مفتاح + توقيع + kex hash', en: 'KEX_ECDH_REPLY 31 — key, signature, kex hash' },
      { from: 'c', to: 's', ar: 'NEWKEYS ٢١', en: 'NEWKEYS 21' },
      { from: 's', to: 'c', ar: 'NEWKEYS ٢١ — من هنا كله مشفّر', en: 'NEWKEYS 21 — everything after is encrypted' }
    ];
    function step() {
      if (stepIdx >= STEPS.length) return;
      var s = STEPS[stepIdx];
      seq.add({ from: s.from, to: s.to, label: api.pick({ ar: s.ar, en: s.en }), dashed: stepIdx >= 7 });
      log.add(s.en, stepIdx >= 7 ? 'ok' : 'send');
      stepIdx++;
    }

    function build() {
      var mac = st.cipher === 'gcm' ? 0 : 32; // GCM: التشفير نفسه بيعمل المصادقة
      var block = 8;
      var base = 1 + st.payload; // padding_length + payload
      var pad = block - ((4 + base) % block);
      if (pad < 4) pad += block;
      var total = 4 + base + pad;
      var bytes = [];
      // packet_length (٤ بايت) = الطول بدون حقل الطول نفسه، ومش شامل الـ MAC المنفصل
      bytes.push(0, 0, (base + pad) >> 8 & 255, (base + pad) & 255);
      bytes.push(pad);
      for (var i = 0; i < st.payload; i++) bytes.push((0x50 + i) & 255); // حمولة: رسالة SERVICE_REQUEST مثلاً
      var padStart = bytes.length;
      for (var j = 0; j < pad; j++) bytes.push((0xa0 + j * 7) & 255);
      for (var k = 0; k < mac; k++) bytes.push((0x30 + k) & 255); // MAC منفصل (aes128-ctr)
      var seqNo = 0x00000001;
      wire.set({ bytes: bytes, fields: [
        { key: 'len', name: { ar: 'طول الحزمة', en: 'Packet length' }, bit: 0, bits: 32,
          meaning: { ar: (base + pad) + ' بايت — الطول من غير الحقل نفسه ومن غير الـ MAC المنفصل.', en: (base + pad) + ' bytes — excludes this field and any separate MAC.' }, rfc: 'RFC 4253 §6' },
        { key: 'padlen', name: { ar: 'طول الحشو', en: 'Padding length' }, bit: 32, bits: 8,
          meaning: { ar: pad + ' بايت — لازم ٤ على الأقل، والطول الكلي من مضاعفات ' + block + '.', en: pad + ' bytes — at least 4, with the whole packet a multiple of ' + block + '.' }, rfc: 'RFC 4253 §6' },
        { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: 40, bits: st.payload * 8,
          meaning: { ar: 'رسالة SSH (رقم الرسالة أول بايت). كل رسائل ١–٤٩ تحكّم، و٥٠+ بروتوكول المستخدم.', en: 'An SSH message (its number is the first byte). Messages 1–49 are transport control, 50+ are user protocol.' }, rfc: 'RFC 4253 §6' },
        { key: 'pad', name: { ar: 'الحشو العشوائي', en: 'Random padding' }, bit: 40 + st.payload * 8, bits: pad * 8,
          meaning: { ar: 'بايتات عشوائية — بتخفي الحجم الحقيقي وتخلّي الطول من مضاعفات الكتلة.', en: 'Random bytes — they hide the real size and round the length up to the block size.' }, rfc: 'RFC 4253 §6' },
        { key: 'mac', name: { ar: 'MAC (لو منفصل)', en: 'MAC (if separate)' }, bit: (40 + st.payload * 8 + pad * 8), bits: mac * 8,
          meaning: { ar: mac ? 'HMAC-SHA2-256 على sequence_number || الحزمة كاملة. seq مش بيتبعت — الاتنين بيحسبوه.' : 'مفيش: aes128-gcm بيصادق على البيانات بنفسه (AEAD)، فالـ MAC جوّه التشفير.', en: mac ? 'HMAC-SHA2-256 over sequence_number || the whole packet. The sequence number is not sent — both sides count it.' : 'None: aes128-gcm authenticates the data itself (AEAD), so the tag rides inside the encryption.' }, rfc: 'RFC 4253 §6.4' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'حزمة SSH — ' + bytes.length + ' بايت (' + st.cipher + ')', en: 'SSH packet — ' + bytes.length + ' bytes (' + st.cipher + ')' } });

      mPad.set(String(pad));
      mTotal.set(String(total));
      mMac.set(mac ? '32' : '0 (AEAD)');
      mMod.set(String(total % block));
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> SSH بروتوكول بطبقات: النقل بيعمل مصافحة وتشفير وتغليف، وفوقه المصادقة، وفوقهم القنوات. والحشو العشوائي وحساب رقم التسلسل عند الطرفين (بدل إرساله) حاجتين صغيرين بيمنعوا تسريب الحجم ومنع إعادة الإرسال.',
      '<b>Takeaway:</b> SSH is layered: the transport does the handshake, encryption and framing, authentication sits on top, and channels above that. Random padding and counting the sequence number on both sides instead of sending it are two small choices that stop size leakage and replay.'));
  }
});
