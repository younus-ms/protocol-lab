// ==========================================================================
// المحطة ٣٧ — استئناف الجلسة و0-RTT (RFC 8446 §2.2, §4.6, §8)
// العميل يقدر يستأنف جلسة قديمة بـ PSK من تذكرة، ويبعت بيانات في أول رسالة
// (0-RTT). الفايدة رحلة كاملة، والثمن إن أول بيانات قابلة لإعادة الإرسال.
// ==========================================================================
LAB.define({
  num: 37, id: 'tls-resumption', category: 'security',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12a8 8 0 1 0 2.4-5.7"/><path d="M4 4v4h4"/><path d="M12 8v4l3 2"/></svg>',
  title: { ar: 'الاستئناف و0-RTT: سرعة بثمن', en: 'Resumption and 0-RTT: speed at a price' },
  subtitle: { ar: 'TLS 1.3 · تذاكر وPSK', en: 'TLS 1.3 · tickets and PSK' },
  card: {
    ar: 'تذكرة من الجلسة القديمة بتخلي المصافحة تخلص بدون شهادة — و0-RTT بيبعت البيانات مع أول رسالة.',
    en: 'A ticket from the old session lets the handshake finish without a certificate — and 0-RTT sends data with the very first message.'
  },
  fact: {
    ar: 'بعد مصافحة ناجحة السيرفر بيبعت NewSessionTicket (نوع المصافحة ٤) فيها تذكرة ولها عمر ومدة صلاحية، ومفتاح PSK مشتق من resumption_master_secret. العميل في المرة الجاية بيبعت إضافة pre_shared_key (0x0029) ومعاها هوية التذكرة وbinder — وده MAC على أول رسالة بالمفتاح المشتق من التذكرة، عشان السيرفر يتأكد إن العميل هو صاحب التذكرة. لو السيرفر قبل، بيرد بـ pre_shared_key في ServerHello ومش بيبعت Certificate ولا CertificateVerify — المصافحة بقت PSK مش شهادة. و0-RTT (early_data، إضافة 0x002a) بيسمح للعميل يبعت بيانات تطبيق مشفّرة بمفتاح Early، بس: (١) البيانات دي مش forward secret — مفتاحها مشتق من PSK، (٢) وقابلة لإعادة الإرسال (replay) لأن السيرفر ما عندهوش أي غيرنس يمنع تكرارها — فالسيرفر لازم يحدد سياسة: يرفضها، أو يقبلها بس للطلبات الآمنة التكرار (GET)، أو يستخدم anti-replay window. الـ binder بيتحسب على transcript معين (Truncate) عشان ما يدورش على نفسه. ودي السبب إن 0-RTT ممنوعة تمامًا للطلبات اللي بتغيّر حاجة (POST اللي بيدفع فلوس مثلاً).',
    en: 'After a successful handshake the server sends NewSessionTicket (handshake type 4) with a ticket, a lifetime and an age add, and a PSK derived from resumption_master_secret. Next time the client sends the pre_shared_key extension (0x0029) with the ticket identity and a binder — a MAC over the first message under the key derived from the ticket, so the server can tell the client really holds it. If the server accepts, it answers with pre_shared_key in ServerHello and sends no Certificate and no CertificateVerify — the handshake is PSK, not certificate based. 0-RTT (early_data, extension 0x002a) lets the client send application data encrypted under the Early key, but: (1) that data is not forward secret, since its key derives from the PSK, and (2) it is replayable, because the server has no nonce to stop a repeat — so the server must set a policy: reject it, accept it only for safely repeatable requests (GET), or keep an anti-replay window. The binder is computed over a truncated transcript so it does not cover itself. That is why 0-RTT is banned outright for requests that change anything (a POST that pays, for instance).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شغّل «0-RTT» وشوف عدد الرحلات بينزل لصفر — والتحذير بيظهر في السجل. بعد كده بدّل لـ «طلب POST» وشوف السيرفر بيرفض 0-RTT: الطلب اللي بيغيّر حاجة ما ينفعش يتكرر.',
    en: '<b>Try this:</b> turn on “0-RTT” and watch the round trips drop to zero — and the warning appear in the log. Then switch to a “POST” and watch the server refuse 0-RTT: a request that changes something must not be repeatable.'
  },
  rfcLabel: 'RFC 8446 §4.6.1',
  sourceLabel: 'RFC 8446 §2.2, §4.2.11 (pre_shared_key), §4.6.1 (NewSessionTicket), §8 (0-RTT and replay)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.1',

  init: function (api) {
    var st = { early: false, method: 'GET' };

    var wireBody = api.card('wire', { ar: 'إضافة pre_shared_key', en: 'The pre_shared_key extension' }, 'RFC 8446 §4.2.11');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'المصافحة المستأنفة', en: 'The resumed handshake' }, 'RFC 8446 §2.2');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'c', label: { ar: 'العميل', en: 'Client' } },
              { id: 's', label: { ar: 'السيرفر', en: 'Server' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mRtt = api.metric({ label: { ar: 'الرحلات', en: 'Round trips' }, unit: 'RTT' });
    var mCert = api.metric({ label: { ar: 'شهادة', en: 'Certificate' } });
    var mReplay = api.metric({ label: { ar: 'قابل للتكرار', en: 'Replayable' } });
    var mFs = api.metric({ label: { ar: 'Forward secret', en: 'Forward secret' } });

    api.ui.segmented(api.panel, {
      label: { ar: 'الوضع', en: 'Mode' }, value: 'resume',
      options: [{ value: 'full', label: { ar: 'مصافحة كاملة', en: 'Full' } },
                { value: 'resume', label: { ar: 'استئناف PSK', en: 'PSK resume' } }],
      onchange: function (v) { st.mode = v; render(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: '0-RTT (early data)', en: '0-RTT (early data)' }, value: false,
      onLabel: { ar: 'مفعّل', en: 'on' }, offLabel: { ar: 'مقفول', en: 'off' },
      onchange: function (v) { st.early = v; render(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'نوع الطلب', en: 'Request type' }, value: 'GET',
      options: [{ value: 'GET', label: { ar: 'GET', en: 'GET' } },
                { value: 'POST', label: { ar: 'POST', en: 'POST' } }],
      onchange: function (v) { st.method = v; render(); }
    });

    function render() {
      seq.clear(); log.clear();
      var resumed = st.mode !== 'full';
      if (!resumed) {
        seq.add({ from: 'c', to: 's', label: { ar: 'ClientHello (بلا PSK)', en: 'ClientHello (no PSK)' } });
        seq.add({ from: 's', to: 'c', label: { ar: 'ServerHello + {Certificate, CV, Finished}', en: 'ServerHello + {Certificate, CV, Finished}' }, dashed: true });
        seq.add({ from: 'c', to: 's', label: { ar: '{Finished}', en: '{Finished}' }, dashed: true });
        seq.add({ from: 's', to: 'c', label: { ar: '{NewSessionTicket}', en: '{NewSessionTicket}' }, dashed: true });
        mRtt.set('1'); mCert.set(api.t('نعم', 'yes')); mReplay.set(api.t('لأ', 'no')); mFs.set(api.t('نعم', 'yes'));
        log.add(api.t('مصافحة كاملة: شهادة + تحقق، وبعدها تذكرة للاستئناف.', 'Full handshake: certificate plus verification, then a ticket to resume with.'), 'send');
      } else {
        var accept = !(st.early && st.method === 'POST');
        seq.add({ from: 'c', to: 's', label: { ar: 'ClientHello + pre_shared_key + binder' + (st.early && accept ? ' + early_data' : ''), en: 'ClientHello + pre_shared_key + binder' + (st.early && accept ? ' + early_data' : '') } });
        seq.add({ from: 's', to: 'c', label: { ar: 'ServerHello + pre_shared_key' + (accept ? ' (بلا شهادة)' : ''), en: 'ServerHello + pre_shared_key' + (accept ? ' (no certificate)' : '') } });
        seq.add({ from: 's', to: 'c', label: { ar: '{Finished} + {NewSessionTicket}', en: '{Finished} + {NewSessionTicket}' }, dashed: true });
        if (st.early && accept) seq.add({ from: 'c', to: 's', label: { ar: '[Early Data] مع أول رسالة', en: '[Early Data] with the first message' }, dashed: true });
        mRtt.set(st.early && accept ? '0' : '1');
        mCert.set(api.t('لأ', 'no'));
        mReplay.set(st.early && accept ? api.t('نعم — خطر', 'yes — risky') : api.t('لأ', 'no'));
        mFs.set(st.early && accept ? api.t('لا للبيانات المبكرة', 'not for early data') : api.t('نعم', 'yes'));
        log.add(api.t('الاستئناف نجح بالـ PSK: مفيش شهادة، والسيرفر عرف العميل من الـ binder.', 'Resumption succeeded on the PSK: no certificate, and the server recognised the client from the binder.'), 'ok');
        if (st.early && !accept) log.add(api.t('السيرفر رفض 0-RTT لطلب POST — البيانات المبكرة قابلة للتكرار، والطلب ده بيغيّر حاجة.', 'The server refused 0-RTT for a POST — early data is replayable and this request changes something.'), 'err');
        if (st.early && accept) log.add(api.t('تحذير: أول بيانات مش forward secret وقابلة لإعادة الإرسال. مقبولة هنا لأن الطلب GET.', 'Warning: the early data is not forward secret and is replayable. Accepted here because the request is a GET.'), 'warn');
      }
      // بايتات إضافة pre_shared_key: النوع 0x0029، الطول، هوية التذكرة، العمر، الـ binder
      var ticket = [];
      for (var i = 0; i < 32; i++) ticket.push((0xc0 + i * 3) & 255);
      var binder = [];
      for (var j = 0; j < 32; j++) binder.push((0x70 + j * 5) & 255);
      var ident = [(ticket.length >> 8) & 255, ticket.length & 255].concat(ticket, [0x00, 0x00, 0x0e, 0x10]); // عمر التذكرة ٣٦٠٠ ثانية
      var binders = [0x00, 0x21, (binder.length >> 8) & 255, binder.length & 255].concat(binder);
      var body = [(ident.length >> 8) & 255, ident.length & 255].concat(ident, binders);
      var ext = [0x00, 0x29, (body.length >> 8) & 255, body.length & 255].concat(body);
      wire.set({ bytes: ext, fields: [
        { key: 'type', name: { ar: 'نوع الإضافة', en: 'Extension type' }, bit: 0, bits: 16,
          meaning: { ar: '0x0029 = pre_shared_key.', en: '0x0029 = pre_shared_key.' }, rfc: 'RFC 8446 §4.2' },
        { key: 'len', name: { ar: 'طول الإضافة', en: 'Extension length' }, bit: 16, bits: 16,
          meaning: { ar: body.length + ' بايت.', en: body.length + ' bytes.' }, rfc: 'RFC 8446 §4.2' },
        { key: 'idlen', name: { ar: 'طول قائمة الهويات', en: 'Identities length' }, bit: 32, bits: 16,
          meaning: { ar: ident.length + ' بايت (هوية واحدة).', en: ident.length + ' bytes (one identity).' }, rfc: 'RFC 8446 §4.2.11' },
        { key: 'ticket', name: { ar: 'هوية التذكرة', en: 'Ticket identity' }, bit: 48, bits: (ticket.length + 2) * 8,
          meaning: { ar: '٣٢ بايت سرّية بين العميل والسيرفر — مفيش حد تاني يفهمها.', en: '32 opaque bytes between client and server — nobody else reads them.' }, rfc: 'RFC 8446 §4.6.1' },
        { key: 'age', name: { ar: 'عمر التذكرة', en: 'Ticket age' }, bit: 48 + (ticket.length + 2) * 8, bits: 32,
          meaning: { ar: '٣٦٠٠ ثانية = ساعة من إصدارها (obfuscated_ticket_age).', en: '3600 seconds = an hour since issue (obfuscated_ticket_age).' }, rfc: 'RFC 8446 §4.2.11' },
        { key: 'binder', name: { ar: 'الـ binder', en: 'Binder' }, bit: 80 + (ticket.length + 2) * 8, bits: (binder.length + 4) * 8,
          meaning: { ar: 'MAC على أول رسالة بمفتاح التذكرة — إثبات إن العميل صاحبها.', en: 'A MAC over the first message under the ticket key — proof the client holds it.' }, rfc: 'RFC 8446 §4.2.11.2' }
      ], bitWords: 4,
        title: { ar: 'pre_shared_key — ' + ext.length + ' بايت', en: 'pre_shared_key — ' + ext.length + ' bytes' } });
    }
    render();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الاستئناف بيرجع رحلة كاملة، و0-RTT بيرجع كمان زمن أول بايت — بس بيسلّم سرّية البيانات الأولى (مش forward secret) وقابلية التكرار. القاعدة العملية: 0-RTT للقراءة بس، وما ينفعش أبدًا لطلب بيغيّر حاجة أو بيدفع.',
      '<b>Takeaway:</b> Resumption buys back a round trip, and 0-RTT buys back the time to first byte too — but it gives up the secrecy of that first data (no forward secrecy) and its non-repeatability. The practical rule: 0-RTT for reads only, never for a request that changes something or pays.'));
  }
});
