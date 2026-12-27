// ==========================================================================
// المحطة ٩٨ — هجرة اتصال QUIC (RFC 9000 §9)
// الاتصال في QUIC مربوط بـ Connection ID مش بالعنوان — فلو الشبكة اتغيّرت
// الاتصال بيكمل، بس لازم إثبات ملكية المسار الجديد قبل ما يتبعت عليه بيانات.
// ==========================================================================
LAB.define({
  num: 98, id: 'quic-migration', category: 'web',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h9a4 4 0 0 1 0 8H9"/><path d="M11 4l-3 3 3 3"/><path d="M15 17h5"/></svg>',
  title: { ar: 'QUIC: هجرة الاتصال', en: 'QUIC: migrating a connection' },
  subtitle: { ar: 'QUIC · Connection ID والمسار', en: 'QUIC · connection id and path' },
  card: {
    ar: 'غيّرت الشبكة من واي فاي لـ 4G؟ الاتصال بيكمل لأن الهوية Connection ID مش العنوان — بس المسار الجديد بيتحقق منه الأول.',
    en: 'Switched from wifi to 4G? The connection survives because identity is a Connection ID, not an address — but the new path is validated first.'
  },
  fact: {
    ar: 'QUIC بيفصل هوية الاتصال عن عنوان الشبكة (RFC 9000 §5.1 و§9). كل طرف بيختار Connection ID، والطرف التاني بيستخدمه في ترويسة كل حزمة. النتيجة: لو العنوان أو البورت اتغيّر — واي فاي لـ 4G، أو NAT غيّر البورت — الاتصال بيكمل من غير مصافحة جديدة. §9 بتحكم الهجرة: (١) الكلاينت بس هو اللي بيبدأ الهجرة (السيرفر بيبعت preferred_address أو NEW_CONNECTION_ID). (٢) بعد التغيير، الكلاينت بيبعت حزم على المسار الجديد، والسيرفر لازم يتحقق من المسار قبل ما يبعت بيانات حقيقية عليه. (٣) التحقق بـ PATH_CHALLENGE (إطار فيه ٨ بايت عشوائية) وPATH_RESPONSE بنفس البيانات — §8.2. ده بيمنع هجوم تحويل الترافيك (traffic redirection). (٤) لحد ما التحقق يخلص، السيرفر بيبعت على المسار القديم كمان (لو لسه شغال) عشان ما يخسرش حزم. (٥) لو المسار القديم بان ميت، الاتصال بيقفل بعد مهلة idle timeout. (٦) كل مسار جديد بتبدأ عنده congestion control وRTT من الصفر — لأن سرعة المسار الجديد مش معروفة. الفرق عن TCP: اتصال TCP هو ٤ عناصر (src IP, src port, dst IP, dst port)، فأي تغيير معناه اتصال جديد ومصافحة جديدة (مع TLS كمان). QUIC خلى الهوية رقم، فالهجرة بقت ممكنة أصلاً — وده اللي بيخلي المكالمة ما تقطعش لما تخرج من البيت.',
    en: 'QUIC separates connection identity from network address (RFC 9000 §5.1 and §9). Each side picks a Connection ID and the peer puts it in every packet header. The result: when the address or port changes — wifi to 4G, or NAT rebinding the port — the connection carries on with no new handshake. §9 governs migration: (1) only the client starts a migration (a server offers preferred_address or NEW_CONNECTION_ID). (2) After the change the client sends on the new path, and the server must validate that path before sending real data on it. (3) Validation uses PATH_CHALLENGE (a frame with 8 random bytes) and PATH_RESPONSE echoing them — §8.2. That stops traffic redirection attacks. (4) Until validation completes the server also sends on the old path when it still works, so packets are not lost. (5) If the old path is dead, the connection closes after the idle timeout. (6) Every new path starts with fresh congestion control and RTT, because the new path speed is unknown. The difference from TCP: a TCP connection is four things (source IP, source port, destination IP, destination port), so any change means a new connection and a new handshake (TLS included). QUIC made identity a number, so migration is possible at all — which is why a call does not drop when you walk out of the house.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «هاجر المسار» وشوف PATH_CHALLENGE وPATH_RESPONSE. بعد كده فعّل «المسار القديم مات» — وشوف الحزم اللي كانت رايحة للمسار القديم بتتوقف إمتى.',
    en: '<b>Try this:</b> press migrate and watch the PATH_CHALLENGE and PATH_RESPONSE. Then turn on the old path dying and see when the packets to the old path stop.'
  },
  rfcLabel: 'RFC 9000 §9',
  sourceLabel: 'RFC 9000 §5.1 (connection ID), §8.2 (path validation), §9 (migration), §9.3 (server preferred address), RFC 9001 §4 (key update)',
  sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9000.html#section-9',

  init: function (api) {
    var st = { migrated: false, oldDead: false };

    var wireBody = api.card('wire', { ar: 'حزمة على المسار الجديد', en: 'A packet on the new path' }, 'RFC 9000 §17.2');
    var wire = LAB.wire(wireBody, { bytes: [], fields: [], bitWords: 4 });

    var seqBody = api.card('stage', { ar: 'الهجرة', en: 'The migration' }, 'RFC 9000 §9');
    var seq = LAB.seq(seqBody, { peers: [{ id: 'c', label: { ar: 'الكلاينت', en: 'Client' } }, { id: 's', label: { ar: 'السيرفر', en: 'Server' } }] });

    var logBody = api.card('log', { ar: 'سجل', en: 'Log' }, '');
    var log = LAB.log(logBody);

    var mCid = api.metric({ label: { ar: 'Connection ID', en: 'Connection id' } });
    var mPath = api.metric({ label: { ar: 'المسار', en: 'Path' } });
    var mRtt = api.metric({ label: { ar: 'RTT الجديد', en: 'New RTT' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });

    api.ui.button(api.panel, {
      label: { ar: 'هاجر المسار (واي فاي → 4G)', en: 'Migrate (wifi → 4G)' }, kind: 'primary', wide: true,
      onclick: function () { st.migrated = true; build(); }
    });
    api.ui.toggle(api.panel, {
      label: { ar: 'المسار القديم مات', en: 'Old path died' }, value: false,
      onLabel: { ar: 'مات', en: 'dead' }, offLabel: { ar: 'شغّال', en: 'alive' },
      onchange: function (v) { st.oldDead = v; build(); }
    });
    api.ui.button(api.panel, {
      label: { ar: 'من الأول', en: 'Reset' }, kind: 'ghost',
      onclick: function () { st.migrated = false; st.oldDead = false; build(); }
    });

    var CID = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    function build() {
      // حزمة QUIC قصيرة الرأس: flags، DCID (٨ بايت)، PN (رقم الحزمة)، ثم إطار.
      var frame = st.migrated ? [0x1A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]  // PATH_CHALLENGE + 8 بايت
                              : [0x08, 0x01, 0x02, 0x03, 0x04];                          // STREAM + بيانات
      var bytes = [0x40 | 0x03].concat(CID).concat([0x00, 0x00, 0x00, 0x2A]).concat(frame);

      wire.set({ bytes: bytes, bitWords: 4,
        title: { ar: (st.migrated ? 'PATH_CHALLENGE' : 'STREAM') + ' — ' + bytes.length + ' بايت', en: (st.migrated ? 'PATH_CHALLENGE' : 'STREAM') + ' — ' + bytes.length + ' bytes' },
        fields: [
          { key: 'hdr', name: { ar: 'Flags', en: 'Flags' }, bit: 0, bits: 8, value: '0x43', meaning: { ar: '0x40 = رأس قصير (1-RTT)، و0x03 = طول رقم الحزمة ٤ بايت. الرأس القصير مش فيه نسخة ولا نوع.', en: '0x40 = short header (1-RTT), 0x03 = a 4-byte packet number. The short header carries no version and no type.' }, rfc: 'RFC 9000 §17.3' },
          { key: 'dcid', name: { ar: 'Connection ID', en: 'Connection ID' }, bit: 8, bits: 64, value: '8394c8f03e5108', showDec: false, meaning: { ar: 'الهوية الحقيقية للاتصال. هي اللي بتخلي الهجرة ممكنة: العنوان بيتغيّر والرقم ده ثابت.', en: 'The real identity of the connection. It is what makes migration possible: the address changes, this number does not.' }, rfc: 'RFC 9000 §5.1' },
          { key: 'pn', name: { ar: 'Packet Number', en: 'Packet number' }, bit: 72, bits: 32, value: '42', meaning: { ar: '٤٢ — بيكبر مع كل حزمة، والترقيم مش بيتصفّر عند الهجرة، فالسيرفر بيعرف إنها نفس الاتصال.', en: '42 — it grows with every packet and does not reset on migration, so the server knows it is the same connection.' }, rfc: 'RFC 9000 §17.1' },
          { key: 'fr', name: { ar: 'الإطار', en: 'The frame' }, bit: 104, bits: frame.length * 8, meaning: { ar: st.migrated ? 'PATH_CHALLENGE ومعاه ٨ بايت عشوائية — السيرفر لازم يرجّع نفس البايتات في PATH_RESPONSE عشان يثبت إنه شايف المسار الجديد.' : 'STREAM — بيانات عادية على مسار متحقق منه.', en: st.migrated ? 'PATH_CHALLENGE carrying 8 random bytes — the server must echo them in PATH_RESPONSE to prove it can see the new path.' : 'STREAM — ordinary data on a validated path.' }, rfc: st.migrated ? 'RFC 9000 §19.17' : 'RFC 9000 §19.8' }
        ] });

      seq.clear();
      seq.add({ from: 'c', to: 's', label: 'STREAM (واي فاي)', note: 'المسار القديم' });
      if (st.migrated) {
        seq.add({ from: 'c', to: 's', label: 'PATH_CHALLENGE', note: 'من المسار الجديد', color: 'rgba(247,178,63,.9)' });
        seq.add({ from: 's', to: 'c', label: 'PATH_RESPONSE', note: 'نفس البايتات' });
        if (!st.oldDead) seq.add({ from: 's', to: 'c', label: 'STREAM (المسار القديم كمان)', note: 'لحد ما التحقق يخلص', dashed: true });
        seq.add({ from: 'c', to: 's', label: 'STREAM (4G)', note: 'بعد التحقق', color: 'rgba(90,220,140,.9)' });
      }

      mCid.set('8394c8f03e5108');
      mPath.set(st.migrated ? '4G' : 'wifi');
      mRtt.set(st.migrated ? 'من الصفر' : '120 ms');
      mState.set(st.migrated ? (st.oldDead ? 'مهاجر' : 'مهاجر + قديم') : 'مستقر');

      log.clear();
      if (!st.migrated) {
        log.add(api.t('اتصال شغّال على واي فاي · Connection ID 8394c8f03e5108 · RTT ١٢٠ مللي.', 'A live connection on wifi · Connection ID 8394c8f03e5108 · RTT 120 ms.'), 'send');
      } else {
        log.add(api.t('العنوان اتغيّر لـ 4G، والـ Connection ID زي ما هو — فالاتصال مكمل من غير مصافحة.', 'The address changed to 4G and the Connection ID is unchanged — so the connection continues with no handshake.'), 'ok');
        log.add(api.t('قبل أي بيانات حقيقية: PATH_CHALLENGE بـ ٨ بايت عشوائية، ولازم PATH_RESPONSE يرجّعها زي ما هي — ده يمنع تحويل الترافيك على مسار مغشوش.', 'Before any real data: PATH_CHALLENGE with 8 random bytes, and PATH_RESPONSE must echo them — that blocks traffic redirection onto a forged path.'), 'ok');
        log.add(api.t('congestion control وRTT بيبدأوا من الصفر على المسار الجديد: سرعة 4G مش معروفة، فما ينفعش تكمل بنفس معدل الواي فاي.', 'Congestion control and RTT start fresh on the new path: 4G speed is unknown, so the wifi rate cannot be assumed.'), 'warn');
        if (st.oldDead) log.add(api.t('المسار القديم مات: السيرفر بيوقف الإرسال عليه، والاتصال بيفضل شغّال على الجديد لحد الـ idle timeout.', 'The old path is dead: the server stops sending on it, and the connection lives on the new one until the idle timeout.'), 'warn');
      }
    }
    build();

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> QUIC فصل الهوية عن العنوان، فالهجرة بقت ممكنة — بس مش مجانية: تحقق من المسار الجديد، وإعادة بدء تقدير الشبكة، وتعامل حذر مع المسار القديم لحد ما يتأكد.',
      '<b>Takeaway:</b> QUIC separated identity from address, which makes migration possible — but not free: validate the new path, restart the network estimate, and treat the old path carefully until it is settled.'));
  }
});
