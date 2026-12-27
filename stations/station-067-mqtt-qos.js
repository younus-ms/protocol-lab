// ==========================================================================
// المحطة ٦٧ — MQTT QoS (3 مستويات) — MQTT 3.1.1 §4.3
// QoS 0: ابعته وخلاص. QoS 1: على الأقل مرة (ممكن يتكرر). QoS 2: مرة واحدة
// بالظبط (أربع رسائل). والفرق بينهم هو اللي بيحدد كفاءة الجهاز.
// ==========================================================================
LAB.define({
  num: 67, id: 'mqtt-qos', category: 'messaging',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h4M10 12h4M16 12h4"/><circle cx="8" cy="12" r="2"/><circle cx="16" cy="12" r="2"/></svg>',
  title: { ar: 'MQTT QoS: مرة ولا أكتر ولا بالظبط', en: 'MQTT QoS: maybe once, at least once, exactly once' },
  subtitle: { ar: 'MQTT · مستويات الضمان', en: 'MQTT · the delivery levels' },
  card: {
    ar: 'QoS ٠ ممكن يضيع، QoS ١ ممكن يتكرر، QoS ٢ بيمنع التكرار بأربع رسائل — والتكلفة بتيجي في الشبكة.',
    en: 'QoS 0 may be lost, QoS 1 may duplicate, QoS 2 prevents duplicates with four messages — and the cost lands on the network.'
  },
  fact: {
    ar: 'QoS في MQTT (3.1.1 §4.3): (٠) At most once — PUBLISH وبس، مفيش تأكيد، ومفيش packet id. ممكن يضيع، وممكن يوصل. مناسب للقياسات اللي بتتكرر كل ثانية. (١) At least once — PUBLISH + PUBACK. لو الـ PUBACK ما وصلش، العميل بيعيد الإرسال مع DUP=1 — فيمكن يوصل مرتين. ده "على الأقل مرة" بالظبط. (٢) Exactly once — أربع خطوات: PUBLISH، PUBREC (استلمت)، PUBREL (اتفضل اكمل)، PUBCOMP (خلصت). والرسالة بتتحفظ عند السيرفر لحد ما الـ PUBCOMP يوصل، فمفيش تكرار للـ application. تمنه: ٤ رسائل لكل رسالة، وحالة محفوظة على الطرفين. الـ packet id (١٦ بت) مطلوب في QoS ١ و٢، وبيتكرر استخدامه بعد ما المعاملة تخلص. الفرق المهم اللي بيتنسي: الـ QoS بيغطي التسليم من العميل للسيرفر (أو العكس)، لكنه ما بيغطيش الاشتراك نفسه — لو الاشتراك QoS ٠، الرسالة ممكن تضيع بعد السيرفر. وDowngrade: الرسالة بتتسلّم بأقل QoS بين النشر والاشتراك.',
    en: 'MQTT QoS (3.1.1 §4.3): (0) At most once — a PUBLISH and nothing else, no acknowledgement, no packet id. It may be lost or may arrive. Fine for readings that repeat every second. (1) At least once — PUBLISH plus PUBACK. If the PUBACK does not arrive, the client retransmits with DUP=1, so it can arrive twice. That is exactly “at least once”. (2) Exactly once — four steps: PUBLISH, PUBREC (received), PUBREL (go ahead), PUBCOMP (done). The message is held at the broker until PUBCOMP arrives, so the application sees no duplicate. The price: four messages per message and state kept on both sides. The packet id (16 bits) is required for QoS 1 and 2, and is reused once the exchange completes. The distinction people forget: QoS covers delivery from client to broker (or back), not the subscription itself — a QoS 0 subscription can lose the message after the broker. And there is downgrade: a message is delivered at the lower QoS of the publish and the subscription.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> بدّل بين المستويات الثلاثة وشوف عدد الرسائل بيرتفع: ١ ثم ٢ ثم ٤. بعد كده فعّل «الـ PUBACK ضاع» في QoS ١ وشوف الرسالة بتتعاد بـ DUP=1 — ده معنى "على الأقل مرة" بالظبط.',
    en: '<b>Try this:</b> switch between the three levels and watch the message count rise: 1, then 2, then 4. Then make “the PUBACK is lost” at QoS 1 and watch the message repeat with DUP=1 — the exact meaning of “at least once”.'
  },
  rfcLabel: 'MQTT 3.1.1 §4.3',
  sourceLabel: 'OASIS MQTT 3.1.1 §4.3 (QoS), §3.3 (PUBLISH), §4.4 (message ordering), §3.6 (PUBREL)',
  sourceUrl: 'https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc398718099',

  init: function (api) {
    var st = { qos: 1, loseAck: false };

    var wireBody = api.card('wire', { ar: 'PUBLISH على السلك', en: 'PUBLISH on the wire' }, 'MQTT §3.3');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'التسليم', en: 'The delivery' }, 'MQTT §4.3');
    var seq = LAB.seq(seqBody, {
      peers: [{ id: 'p', label: { ar: 'الناشر', en: 'Publisher' } },
              { id: 'b', label: { ar: 'الوسيط', en: 'Broker' } }]
    });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mQos = api.metric({ label: { ar: 'QoS', en: 'QoS' } });
    var mMsgs = api.metric({ label: { ar: 'رسائل لكل نشرة', en: 'Messages per publish' } });
    var mDup = api.metric({ label: { ar: 'تكرار ممكن؟', en: 'Duplicates?' } });
    var mSize = api.metric({ label: { ar: 'الحجم', en: 'Size' }, unit: 'B' });

    api.ui.segmented(api.panel, {
      label: { ar: 'مستوى الضمان', en: 'QoS level' }, value: '1',
      options: [{ value: '0', label: { ar: 'QoS ٠', en: 'QoS 0' } },
                { value: '1', label: { ar: 'QoS ١', en: 'QoS 1' } },
                { value: '2', label: { ar: 'QoS ٢', en: 'QoS 2' } }],
      onchange: function (v) { st.qos = Number(v); build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'التأكيد ضاع', en: 'The acknowledgement is lost' }, value: false,
      onLabel: { ar: 'ضاع', en: 'lost' }, offLabel: { ar: 'وصل', en: 'arrives' },
      onchange: function (v) { st.loseAck = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'انشر', en: 'Publish' }, kind: 'primary', wide: true,
      onclick: function () { publish(); }
    });

    function str(s) {
      var b = [(s.length >> 8) & 255, s.length & 255];
      for (var i = 0; i < s.length; i++) b.push(s.charCodeAt(i) & 255);
      return b;
    }
    function varint(n) {
      var out = [];
      do { var d = n % 128; n = Math.floor(n / 128); if (n > 0) d |= 0x80; out.push(d); } while (n > 0);
      return out;
    }

    function build() {
      var topic = str('sensors/42/temp');
      var payload = str('21.5');
      var pid = [0x00, 0x0a];
      var body = topic.concat(st.qos > 0 ? pid : [], payload);
      var rem = varint(body.length);
      var flags = (st.qos << 1) | (st.loseAck && st.qos === 1 ? 0x08 : 0);
      var bytes = [0x30 | flags].concat(rem, body);
      var offTopic = 1 + rem.length;
      var offPid = offTopic + topic.length;
      var offPayload = offPid + (st.qos > 0 ? 2 : 0);
      wire.set({ bytes: bytes, fields: [
        { key: 'hdr', name: { ar: 'النوع + flags', en: 'Type and flags' }, bit: 0, bits: 8,
          meaning: { ar: '0x3' + flags.toString(16) + ' = PUBLISH، QoS ' + st.qos + (st.loseAck && st.qos === 1 ? '، DUP=1 (إعادة إرسال)' : ''), en: '0x3' + flags.toString(16) + ' = PUBLISH, QoS ' + st.qos + (st.loseAck && st.qos === 1 ? ', DUP=1 (retransmission)' : '') }, rfc: 'MQTT §3.3.1' },
        { key: 'rem', name: { ar: 'الطول المتبقي', en: 'Remaining length' }, bit: 8, bits: rem.length * 8,
          meaning: { ar: body.length + ' بايت.', en: body.length + ' bytes.' }, rfc: 'MQTT §2.2.3' },
        { key: 'topic', name: { ar: 'الموضوع', en: 'Topic' }, bit: offTopic * 8, bits: topic.length * 8,
          meaning: { ar: 'sensors/42/temp — الاشتراكات بتتطابق معاه (فيه wildcards في الاشتراك مش في النشر).', en: 'sensors/42/temp — subscriptions match against it (wildcards belong to subscriptions, not publishes).' }, rfc: 'MQTT §4.7' },
        { key: 'pid', name: { ar: 'Packet ID', en: 'Packet id' }, bit: offPid * 8, bits: st.qos > 0 ? 16 : 0,
          meaning: { ar: st.qos > 0 ? '10 — مطلوب في QoS ١ و٢ عشان يطابق التأكيد بالرسالة.' : 'غايب في QoS ٠: مفيش تأكيد، فمفيش معرّف.', en: st.qos > 0 ? '10 — required at QoS 1 and 2 so the acknowledgement can be matched.' : 'Absent at QoS 0: no acknowledgement, so no identifier.' }, rfc: 'MQTT §2.3.1' },
        { key: 'payload', name: { ar: 'الحمولة', en: 'Payload' }, bit: offPayload * 8, bits: (bytes.length - offPayload) * 8,
          meaning: { ar: '"21.5" — MQTT مش بيفسّرها، ممكن تكون نص أو بايتات.', en: '“21.5” — MQTT does not interpret it; it may be text or bytes.' }, rfc: 'MQTT §3.3.3' }
      ].filter(function (f) { return f.bits > 0; }), bitWords: 4,
        title: { ar: 'PUBLISH QoS ' + st.qos + ' — ' + bytes.length + ' بايت', en: 'PUBLISH QoS ' + st.qos + ' — ' + bytes.length + ' bytes' } });

      mQos.set(String(st.qos));
      mMsgs.set(st.qos === 0 ? '1' : st.qos === 1 ? (st.loseAck ? '2' : '2') : (st.loseAck ? '6' : '4'));
      mDup.set(st.qos === 2 ? api.t('لأ — مضمون', 'no — guaranteed') : st.qos === 1 ? api.t('نعم', 'yes') : api.t('ممكن يضيع', 'may be lost'));
      mSize.set(String(bytes.length));
      log.clear();
      log.add(api.t('PUBLISH QoS ' + st.qos + ' · ' + bytes.length + ' بايت · ' + (st.qos === 0 ? 'بلا تأكيد' : 'packet id 10'), 'PUBLISH QoS ' + st.qos + ' · ' + bytes.length + ' bytes · ' + (st.qos === 0 ? 'no acknowledgement' : 'packet id 10')), 'send');
      if (st.qos === 1 && st.loseAck) log.add(api.t('الـ PUBACK ضاع → إعادة إرسال بـ DUP=1 → السيرفر ممكن يستلم الرسالة مرتين.', 'The PUBACK was lost → retransmission with DUP=1 → the broker may receive the message twice.'), 'warn');
      if (st.qos === 2) log.add(api.t('QoS ٢ بيمنع التكرار عند التطبيق، لكن بتمن ٤ رسائل وحالة محفوظة — ومش بيحمي من التكرار لو الرسالة نفسها اتنشرت مرتين من الأصل.', 'QoS 2 prevents duplicates at the application, at the cost of four messages and stored state — and it cannot stop a duplicate the publisher itself sent twice.'), 'ok');
    }
    build();

    function publish() {
      seq.clear();
      seq.add({ from: 'p', to: 'b', label: { ar: 'PUBLISH QoS ' + st.qos + (st.loseAck && st.qos === 1 ? ' (DUP=1)' : ''), en: 'PUBLISH QoS ' + st.qos + (st.loseAck && st.qos === 1 ? ' (DUP=1)' : '') } });
      if (st.qos === 0) {
        log.add(api.t('QoS ٠: خلاص. لو ضاعت في الشبكة محدش هيعرف.', 'QoS 0: done. If it was lost in the network, nobody knows.'), 'warn');
        return;
      }
      if (st.qos === 1) {
        if (st.loseAck) {
          seq.add({ from: 'p', to: 'b', label: { ar: 'إعادة PUBLISH بـ DUP=1', en: 'PUBLISH again with DUP=1' } });
          seq.add({ from: 'b', to: 'p', label: { ar: 'PUBACK', en: 'PUBACK' }, dashed: true });
          log.add(api.t('اتسلمت مرتين — التطبيق لازم يتحمّل ده.', 'Delivered twice — the application has to cope.'), 'err');
        } else {
          seq.add({ from: 'b', to: 'p', label: { ar: 'PUBACK', en: 'PUBACK' }, dashed: true });
          log.add(api.t('QoS ١: رسالتان — على الأقل مرة.', 'QoS 1: two messages — at least once.'), 'ok');
        }
        return;
      }
      seq.add({ from: 'b', to: 'p', label: { ar: 'PUBREC', en: 'PUBREC' }, dashed: true });
      seq.add({ from: 'p', to: 'b', label: { ar: 'PUBREL', en: 'PUBREL' } });
      seq.add({ from: 'b', to: 'p', label: { ar: 'PUBCOMP', en: 'PUBCOMP' }, dashed: true });
      log.add(api.t('QoS ٢: أربع رسائل — السيرفر بيحتفظ بالرسالة لحد PUBCOMP، فمفيش تكرار للتطبيق.', 'QoS 2: four messages — the broker holds the message until PUBCOMP, so the application sees no duplicate.'), 'ok');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> QoS مش "أعلى أحسن": كل مستوى بيشتري ضمان بتمن. QoS ٠ للقياسات المتكررة، وQoS ١ لما التكرار مقبول (وده الغالب في إنترنت الأشياء)، وQoS ٢ لما التكرار مضر فعلًا. ولاحظ إن الـ QoS بيغطي التسليم للسيرفر، مش الاشتراك.',
      '<b>Takeaway:</b> QoS is not “higher is better”: each level buys a guarantee at a price. QoS 0 for repeating readings, QoS 1 where a duplicate is tolerable (most of IoT), QoS 2 where a duplicate actually hurts. And note the QoS covers delivery to the broker, not the subscription.'));
  }
});
