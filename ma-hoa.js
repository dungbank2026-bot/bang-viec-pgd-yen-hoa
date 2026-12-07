/* Mã hóa, giải mã dữ liệu bảng việc PGD Yên Hòa.
   AES-256-GCM, khóa dẫn từ mật khẩu bằng PBKDF2-SHA256.
   Dùng chung cho trang xem (web/index.html) và trang quản trị (quan-tri.html). */
(function (global) {
  'use strict';
  var VONG_LAP = 310000;          // số vòng PBKDF2
  var BAN_BOC_KHOA = 2;           // nhãn `ban` của tệp bọc khóa từng người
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

  /* ------------------------------------------------------------------
     Bản 2 — bọc khóa cho từng người. CHỈ có ở bản trên GitHub Pages.

     Bản gốc trong vault vẫn là bản 1 (hai mật khẩu chung); quan-tri.html
     đọc và ghi bản 1, không dùng hàm nào dưới đây. Bản 2 do
     Scripts/ops/boc_khoa_bang_viec.py dựng lúc xuất bản — ba công thức
     băm và số vòng PBKDF2 ở đây phải khớp với script đó, đổi một bên là
     cả phòng không đăng nhập được.
     ------------------------------------------------------------------ */

  function chuanUser(u) { return String(u || '').trim().toLowerCase(); }

  function bamHex(s) {
    return crypto.subtle.digest('SHA-256', te.encode(s)).then(function (b) {
      var u8 = new Uint8Array(b), h = '';
      for (var i = 0; i < u8.length; i++) h += (u8[i] + 0x100).toString(16).slice(1);
      return h;
    });
  }

  /* Nhãn công khai của một người trong tệp — băm tên đăng nhập, 32 ký tự hex.
     Cố ý KHÔNG phải họ tên: tệp nằm trên kho GitHub công khai, in cả danh
     sách nhân sự ra đó là tự dâng dữ liệu cá nhân cho internet. */
  function nhanUser(user) {
    return bamHex('bv-user:' + chuanUser(user))
      .then(function (h) { return h.slice(0, 32); });
  }

  /* Thẻ gửi lên điểm nhận Apps Script, thay cho mã cá nhân gõ tay.
     Điểm nhận chỉ giữ băm của thẻ, không giữ mật khẩu của ai. */
  function theDiemNhan(user, matKhau) {
    return bamHex('bv-diem-nhan:' + chuanUser(user) + ':' + matKhau);
  }

  function moPhan(khoaTho, phan) {
    return crypto.subtle.importKey('raw', khoaTho, 'AES-GCM', false, ['decrypt'])
      .then(function (k) {
        return crypto.subtle.decrypt({ name: 'AES-GCM', iv: tuB64(phan.iv) }, k,
          tuB64(phan.du_lieu));
      })
      .then(function (pt) { return JSON.parse(td.decode(pt)); });
  }

  function bocMot(user, matKhau, goi) {
    return nhanUser(user).then(function (nhan) {
      var ds = goi.nguoi || [], g = null, i;
      for (i = 0; i < ds.length; i++) {
        if (ds[i] && ds[i].nhan === nhan) { g = ds[i]; break; }
      }
      if (!g) return Promise.reject(new Error('khong-co-nguoi'));
      if (!goi.phan || !goi.phan[g.vai]) {
        return Promise.reject(new Error('thieu-phan-cua-vai'));
      }
      return danKhoa(matKhau, tuB64(g.muoi), g.vong_lap || VONG_LAP)
        .then(function (kb) {
          return crypto.subtle.decrypt({ name: 'AES-GCM', iv: tuB64(g.iv) }, kb,
            tuB64(g.goi));
        })
        .then(function (tho) {
          /* Gói nhỏ của một người: { khoa, ten }. Họ tên nằm TRONG gói đã mã
             hóa — trang cần tên để biết việc nào của người đang đăng nhập, mà
             tệp trên GitHub vẫn không in danh sách nhân sự ra ngoài. */
          var nho = JSON.parse(td.decode(tho));
          return moPhan(tuB64(nho.khoa), goi.phan[g.vai]).then(function (noi) {
            return {
              vai: g.vai, ten: String(nho.ten || ''), noi_dung: noi,
              mat_khau: matKhau
            };
          });
        });
    });
  }

  /* Mở bản 2 bằng tên đăng nhập và mật khẩu riêng.
     Trả { vai, ten, noi_dung, the } — `ten` là họ tên lấy từ trong gói đã mã
     hóa, `the` dựng từ đúng dạng mật khẩu đã mở được, để gửi điểm nhận.

     Thử nguyên văn trước, rồi thử IN HOA: mã cá nhân chỉ gồm chữ in hoa và
     số (hằng CHU trong Scripts/ops/nguoi_dung_bang_viec.py), nên ai gõ chữ
     thường vẫn vào được, mà không thể nhận sai sang mật khẩu nào khác vì
     trong bộ chữ ấy không có chữ thường. Lần thử hai chỉ chạy khi lần đầu
     sai mật khẩu — sai TÊN thì báo luôn, không dò thêm. */
  function moTheoNguoi(user, matKhau, goi) {
    if (!goi || goi.ban !== BAN_BOC_KHOA || !goi.nguoi) {
      return Promise.reject(new Error('khong-phai-ban-2'));
    }
    var mk = String(matKhau == null ? '' : matKhau).trim();
    var hoa = mk.toUpperCase();
    return bocMot(user, mk, goi)
      .catch(function (e) {
        if (hoa === mk || (e && e.message === 'khong-co-nguoi')) throw e;
        return bocMot(user, hoa, goi);
      })
      .then(function (r) {
        return theDiemNhan(user, r.mat_khau).then(function (the) {
          return { vai: r.vai, ten: r.ten, noi_dung: r.noi_dung, the: the };
        });
      });
  }

  global.MaHoaBangViec = {
    maHoa: maHoa, giaiMa: giaiMa,
    moTheoNguoi: moTheoNguoi, nhanUser: nhanUser, theDiemNhan: theDiemNhan,
    VONG_LAP: VONG_LAP, BAN_BOC_KHOA: BAN_BOC_KHOA
  };
})(window);
