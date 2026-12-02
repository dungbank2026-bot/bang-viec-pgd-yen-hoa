/* Mã hóa, giải mã dữ liệu bảng việc PGD Yên Hòa.
   AES-256-GCM, khóa dẫn từ mật khẩu bằng PBKDF2-SHA256.
   Dùng chung cho trang xem (web/index.html) và trang quản trị (quan-tri.html). */
(function (global) {
  'use strict';
  var VONG_LAP = 310000;          // số vòng PBKDF2
  var te = new TextEncoder();
  var td = new TextDecoder();

  function sangB64(u8) {
    var s = '';
    for (var i = 0; i < u8.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }
  function tuB64(s) {
    var raw = atob(s), u8 = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) u8[i] = raw.charCodeAt(i);
    return u8;
  }
  function ngauNhien(n) { return crypto.getRandomValues(new Uint8Array(n)); }

  function danKhoa(matKhau, muoi, vongLap) {
    return crypto.subtle
      .importKey('raw', te.encode(matKhau), 'PBKDF2', false, ['deriveKey'])
      .then(function (km) {
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: muoi, iterations: vongLap, hash: 'SHA-256' },
          km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      });
  }

  function maHoa(matKhau, duLieu) {
    var muoi = ngauNhien(16), iv = ngauNhien(12);
    return danKhoa(matKhau, muoi, VONG_LAP).then(function (k) {
      return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, k,
        te.encode(JSON.stringify(duLieu)));
    }).then(function (ct) {
      return {
        kdf: 'PBKDF2-SHA256', vong_lap: VONG_LAP, thuat_toan: 'AES-256-GCM',
        muoi: sangB64(muoi), iv: sangB64(iv), du_lieu: sangB64(new Uint8Array(ct))
      };
    });
  }

  function giaiMa(matKhau, goi) {
    return danKhoa(matKhau, tuB64(goi.muoi), goi.vong_lap || VONG_LAP).then(function (k) {
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: tuB64(goi.iv) }, k,
        tuB64(goi.du_lieu));
    }).then(function (pt) {
      return JSON.parse(td.decode(pt));
    });
  }

  global.MaHoaBangViec = { maHoa: maHoa, giaiMa: giaiMa, VONG_LAP: VONG_LAP };
})(window);
