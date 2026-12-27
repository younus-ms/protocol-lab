// ==========================================================================
// المحطة ٦٩ — CoAP: Observe وBlock-wise (RFC 7641, RFC 7959)
// مشكلتين: إزاي تعرف إن قيمة اتغيّرت من غير ما تسأل كل شوية؟ وإزاي تبعت
// جسم أكبر من حزمة UDP؟ الاتنين اتحلّوا بخيار واحد لكل مشكلة.
// ==========================================================================
LAB.define({
  num: 69, id: 'coap-observe', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="2"/><path d="M8 16a6 6 0 0 1 0-8M16 8a6 6 0 0 1 0 8"/><path d="M5 19a10 10 0 0 1 0-14M19 5a10 10 0 0 1 0 14"/></svg>',
  title: { ar: 'Observe وBlock-wise: تحديثات وملفات كبيرة', en: 'Observe and block-wise: updates and big files' },
  subtitle: { ar: 'CoAP · خياران لحل مشكلتين', en: 'CoAP · two options, two problems' },
  card: {
    ar: 'Observe بيربط الاشتراك بالطلب نفسه، وBlock-wise بيقسّم الجسم لأجزاء مرقّمة — من غير رسائل إضافية.',
    en: 'Observe ties a subscription to the request itself, and block-wise splits a body into numbered blocks — with no extra messages.'
  },
  fact: {
    ar: 'Observe (RFC 7641): العميل بيضيف خيار Observe (رقم ٦) بقيمة ٠ على طلب GET، والسيرفر بيرد بالحالة الحالية، وبعد كده بيبعت ردود من غير طلب كل ما القيمة تتغيّر — وكل رد فيه Observe بقيمة متزايدة (٤٨ بت بترميز متغير)، والعميل بيقارن القيم عشان يعرف الأحدث (المقارنة بترميز serial number: الفرق أقل من ٢^٢٣ معناه أحدث). الإلغاء: طلب GET بنفس الـ token بخيار Observe = ١، أو RST. والميزة إنه مش بيسأل: توفير بطارية وشبكة. Block-wise (RFC 7959): خيار Block1 (رقم ٢٧) للطلبات وBlock2 (رقم ٢٣) للردود، والقيمة ٤ بايت: NUM (٤ بت أو ٢٠ بت مع امتداد)، M (bit "فيه كتلة بعدها")، SZX (٣ بت = حجم الكتلة = ٢^(SZX+4)، من ١٦ لـ ١٠٢٤ بايت). الطلب: العميل بيطلب Block2 بقيمة NUM=٠ وSZX، والسيرفر بيرد أول كتلة بـ M=1، والعميل بيكمّل. وفيها ETag عشان السيرفر ما يبعتش نفس الكتلة تاني لو الجسم اتغيّر. والنتيجة إن ملف ١٠ كيلوبايت بيتنقل في ٢٠ حزمة ٥١٢ بايت — كلها جوّه CoAP العادي.',
    en: 'Observe (RFC 7641): the client adds the Observe option (number 6) with value 0 to a GET, the server answers with the current state, and from then on sends unsolicited responses whenever the value changes — each carrying Observe with an increasing value (48 bits, variable-length encoded), which the client compares to tell which is newer (serial-number comparison: a difference under 2^23 means newer). Cancelling: a GET with the same token and Observe = 1, or an RST. The gain is that nothing polls: battery and network saved. Block-wise (RFC 7959): Block1 (number 27) for requests and Block2 (number 23) for responses, with a 4-byte value: NUM (4 bits, or 20 with extension), M (a bit meaning “more blocks follow”), and SZX (3 bits giving the block size as 2^(SZX+4), from 16 to 1024 bytes). The client asks for Block2 with NUM=0 and an SZX, the server replies with the first block and M=1, and the client continues. ETag is included so the server need not resend an unchanged block. The result: a 10 KB file moves in twenty 512-byte blocks — all inside ordinary CoAP.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> في Observe اضغط «غيّر القيمة» وشوف ردود بتيجي من غير طلب. بعد كده روح لـ Block-wise واختار حجم كتلة ٥١٢ وشوف عدد الكتل بيرتفع لـ ٢٠ — وصغّرها لـ ١٠٢٤ وشوفه بينزل لـ ١٠.',
    en: '<b>Try this:</b> under Observe press “change the value” and watch responses arrive without a request. Then switch to block-wise, set the block size to 512 and watch the block count rise to 20 — set it to 1024 and watch it fall to 10.'
  },
  rfcLabel: 'RFC 7641 §2',
  sourceLabel: 'RFC 7641 §2 (Observe option), §3.4 (cancellation), RFC 7959 §2 (Block options), §2.2 (sizes), §2.4 (ETag)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc7641.html#section-2',

  init: function (api) {
    var st = { mode: 'observe', seq: 0, szx: 2 };

    var wireBody = api.card('wire', { ar: 'الرسالة', en: 'The message' }, 'RFC 7641 §2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var tblBody = api.card('stage', { ar: 'الكتل', en: 'The blocks' }, 'RFC 7959 §2');
    var tbl = LAB.table(tblBody, { cols: [{ ar: 'NUM', en: 'NUM' }, { ar: 'M', en: 'M' }, { ar: 'البايتات', en: 'Bytes' }, { ar: 'الحالة', en: 'State' }], rows: [] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mSize = api.metric({ label: { ar: 'حجم الكتلة', en: 'Block size' }, unit: 'B' });
    var mCount = api.metric({ label: { ar: 'عدد الكتل', en: 'Blocks' } });
    var mObs = api.metric({ label: { ar: 'Observe', en: 'Observe' } });
    var mTotal = api.metric({ label: { ar: 'الحجم الكلي', en: 'Total' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'الوضع', en: 'Mode' }, value: 'observe',
      options: [{ value: 'observe', label: { ar: 'Observe', en: 'Observe' } },
                { value: 'block', label: { ar: 'Block-wise', en: 'Block-wise' } }],
      onchange: function (v) { st.mode = v; build(); }
    });
    api.ui.slider(api.panel, {
      label: { ar: 'حجم الكتلة', en: 'Block size' }, min: 0, max: 6, value: 2,
      format: function (v) { return (16 * Math.pow(2, v)) + ' B'; },
      oninput: function (v) { st.szx = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'غيّر القيمة', en: 'Change the value' }, kind: 'primary', wide: true,
      onclick: function () { changed(); }
    });

    function build() {
      var b0 = (1 << 6) | (2 << 4) | 4; // Ver=1، ACK، TKL=4
      var mid = [0x7d, 0x40 + (st.seq & 15)];
      var token = [0x9a, 0x2b, 0x3c, 0x4d];
      var opts = [], prev = 0;
      function push(n, bytes) {
        var delta = n - prev;
        opts.push(((delta & 0x0f) << 4) | (bytes.length & 0x0f));
        opts = opts.concat(bytes);
        prev = n;
      }
      if (st.mode === 'observe') {
        // Observe (6) بقيمة متزايدة، ثم Content-Format (12)
        var val = st.seq + 1;
        push(6, val < 256 ? [val] : [0x21, val & 255]);
        push(12, [0]);
        var payload = [0xff].concat((function () { var b = []; ('21.' + (5 + st.seq)).split('').forEach(function (c) { b.push(c.charCodeAt(0)); }); return b; })());
        var bytes = [b0, 0x45, mid[0], mid[1]].concat(token, opts, payload);
        wire.set({ bytes: bytes, fields: [
          { key: 'hdr', name: { ar: 'Ver · Type · TKL', en: 'Ver · Type · TKL' }, bit: 0, bits: 8, meaning: { ar: 'ACK مع TKL=4 — رد على طلب GET الأصلي.', en: 'ACK with TKL=4 — a response to the original GET.' }, rfc: 'RFC 7252 §3' },
          { key: 'code', name: { ar: 'Code 2.05', en: 'Code 2.05' }, bit: 8, bits: 8, meaning: { ar: '0x45 = 2.05 Content.', en: '0x45 = 2.05 Content.' }, rfc: 'RFC 7252 §5.9' },
          { key: 'mid', name: { ar: 'Message ID', en: 'Message id' }, bit: 16, bits: 16, meaning: { ar: 'بيتغيّر مع كل إشعار.', en: 'Changes with every notification.' }, rfc: 'RFC 7252 §4' },
          { key: 'token', name: { ar: 'Token', en: 'Token' }, bit: 32, bits: 32, meaning: { ar: 'نفس الـ token بتاع طلب الاشتراك — ده اللي بيربط الإشعارات بالاشتراك.', en: 'The same token as the subscribing GET — this is what ties notifications to the subscription.' }, rfc: 'RFC 7641 §2' },
          { key: 'obs', name: { ar: 'Observe', en: 'Observe' }, bit: 64, bits: (2 + (st.seq + 1 < 256 ? 1 : 2)) * 8, meaning: { ar: 'الخيار ٦ = ' + (st.seq + 1) + ' — بيزيد كل إشعار، والعميل بياخد الأحدث بس.', en: 'Option 6 = ' + (st.seq + 1) + ' — it increases per notification, and the client keeps only the newest.' }, rfc: 'RFC 7641 §4.4' },
          { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: (bytes.length - payload.length) * 8, bits: payload.length * 8, meaning: { ar: 'القيمة الجديدة — من غير أي طلب من العميل.', en: 'The new value — with no request from the client.' }, rfc: 'RFC 7641 §2' }
        ], bitWords: 4, title: { ar: 'Observe notification — ' + bytes.length + ' بايت', en: 'Observe notification — ' + bytes.length + ' bytes' } });
        mObs.set(String(st.seq + 1));
        mSize.set(String(bytes.length));
        mCount.set('—');
        mTotal.set(String(bytes.length));
        tbl.set([]);
      } else {
        var szx = st.szx, blockSize = 16 * Math.pow(2, szx);
        var total = 10240;
        var blocks = Math.ceil(total / blockSize);
        push(23, [(0 << 4) | (0x08) | szx]); // Block2: NUM=0، M=1، SZX
        var bytes2 = [b0, 0x45, mid[0], mid[1]].concat(token, opts, [0xff]).concat((function () {
          var b = []; for (var i = 0; i < Math.min(blockSize, 24); i++) b.push((0x41 + i) & 255); return b;
        })());
        wire.set({ bytes: bytes2, fields: [
          { key: 'hdr', name: { ar: 'Ver · Type · TKL', en: 'Ver · Type · TKL' }, bit: 0, bits: 8, meaning: { ar: 'ACK، TKL=4.', en: 'ACK, TKL=4.' }, rfc: 'RFC 7252 §3' },
          { key: 'code', name: { ar: 'Code 2.05', en: 'Code 2.05' }, bit: 8, bits: 8, meaning: { ar: '0x45 = 2.05 Content.', en: '0x45 = 2.05 Content.' }, rfc: 'RFC 7252 §5.9' },
          { key: 'mid', name: { ar: 'Message ID', en: 'Message id' }, bit: 16, bits: 16, meaning: { ar: 'لكل كتلة رقم رسالة خاص.', en: 'Each block has its own message id.' }, rfc: 'RFC 7252 §4' },
          { key: 'token', name: { ar: 'Token', en: 'Token' }, bit: 32, bits: 32, meaning: { ar: 'نفس الـ token لكل الكتل — هو اللي بيجمعها في نقل واحد.', en: 'The same token for all blocks — that is what makes them one transfer.' }, rfc: 'RFC 7959 §2.2' },
          { key: 'block', name: { ar: 'Block2', en: 'Block2' }, bit: 64, bits: 24, meaning: { ar: 'NUM=٠، M=١ (فيه بعدها)، SZX=' + szx + ' (حجم ' + blockSize + ' بايت).', en: 'NUM=0, M=1 (more follow), SZX=' + szx + ' (a ' + blockSize + '-byte block).' }, rfc: 'RFC 7959 §2.2' },
          { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: (bytes2.length - 25) * 8, bits: 25 * 8, meaning: { ar: 'أول كتلة من الملف.', en: 'The first block of the file.' }, rfc: 'RFC 7959 §2.3' }
        ], bitWords: 4, title: { ar: 'Block2 — ' + bytes2.length + ' بايت', en: 'Block2 — ' + bytes2.length + ' bytes' } });
        var rows = [];
        for (var i = 0; i < Math.min(blocks, 8); i++) {
          rows.push({ cells: [String(i), i === blocks - 1 ? '0' : '1', String(blockSize), i === 0 ? api.t('الحالية', 'current') : api.t('منتظرة', 'pending')], on: i === 0 });
        }
        if (blocks > 8) rows.push({ cells: ['…', '…', '…', String(blocks - 8) + api.t(' كتلة كمان', ' more blocks')] });
        tbl.set(rows);
        mSize.set(String(blockSize));
        mCount.set(String(blocks));
        mObs.set('—');
        mTotal.set(String(total));
      }
      log.clear();
      log.add(api.t(st.mode === 'observe' ? 'إشعار Observe رقم ' + (st.seq + 1) + ' — من غير طلب.' : 'Block2: كتلة ' + (16 * Math.pow(2, st.szx)) + ' بايت × ' + Math.ceil(10240 / (16 * Math.pow(2, st.szx))), st.mode === 'observe' ? 'Observe notification ' + (st.seq + 1) + ' — with no request.' : 'Block2: ' + (16 * Math.pow(2, st.szx)) + '-byte blocks × ' + Math.ceil(10240 / (16 * Math.pow(2, st.szx)))), 'send');
    }
    build();

    function changed() {
      st.seq++;
      build();
      log.add(api.t('السيرفر بعت القيمة الجديدة لوحده — مفيش polling خالص.', 'The server sent the new value on its own — no polling at all.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> Observe وBlock-wise بيحلّوا مشكلتين بفكرة واحدة: خيار في الرسالة نفسها، مش بروتوكول جديد. Observe بيلغي الـ polling (وده اللي بيوفّر بطارية)، وBlock-wise بيكسّر حد الحزمة من غير ما يحتاج TCP — والاتنين شغالين على UDP.',
      '<b>Takeaway:</b> Observe and block-wise solve two problems with one idea: an option inside the message, not a new protocol. Observe removes polling (that is the battery saving), and block-wise breaks the datagram limit without needing TCP — both on UDP.'));
  }
});
