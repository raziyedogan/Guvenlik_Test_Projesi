"""
Gizli Notlar - güvenlik testi yapılan EĞİTİM uygulaması.

Kullanıcılar kayıt olur, giriş yapar, kendilerine özel notlar tutar ve
isterlerse bir notu herkese açık bağlantıyla paylaşır.

UYARI: Bu uygulamada bilerek bırakılmış 2 güvenlik açığı var
(docs/hata_raporlari.md). Sadece kendi bilgisayarında, test amacıyla çalıştır.

Elle çalıştırmak için:  python -m app.not_app
Adres:                  http://127.0.0.1:5000
"""
import re
import secrets
import sqlite3
import threading

from flask import Flask, jsonify, render_template_string, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["DEBUG"] = False

MAX_HATALI_GIRIS = 5
kilit = threading.Lock()
db = sqlite3.connect(":memory:", check_same_thread=False)
db.row_factory = sqlite3.Row
tokenlar = {}            # token -> kullanıcı id
hatali_giris = {}        # e-posta -> sayı


def reset_data():
    with kilit:
        db.executescript("""
            DROP TABLE IF EXISTS notlar;
            DROP TABLE IF EXISTS kullanicilar;
            CREATE TABLE kullanicilar (
                id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
                sifre_hash TEXT NOT NULL, ad TEXT NOT NULL, rol TEXT NOT NULL DEFAULT 'kullanici');
            CREATE TABLE notlar (
                id INTEGER PRIMARY KEY, sahip_id INTEGER NOT NULL REFERENCES kullanicilar(id),
                baslik TEXT NOT NULL, icerik TEXT NOT NULL, paylasim_kodu TEXT);
        """)
        db.commit()
    tokenlar.clear()
    hatali_giris.clear()


reset_data()


# ---------- yardımcılar ----------

def hata(mesaj, kod):
    return jsonify({"error": mesaj}), kod


def oturum():
    """İstekteki token geçerliyse kullanıcı satırını döner."""
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    kid = tokenlar.get(token)
    if kid is None:
        return None
    return db.execute("SELECT * FROM kullanicilar WHERE id = ?", (kid,)).fetchone()


def guclu_sifre(sifre):
    return isinstance(sifre, str) and len(sifre) >= 8 and re.search(r"[A-Za-z]", sifre) and re.search(r"\d", sifre)


@app.after_request
def guvenlik_basliklari(yanit):
    yanit.headers["X-Content-Type-Options"] = "nosniff"
    yanit.headers["X-Frame-Options"] = "DENY"
    yanit.headers["Content-Security-Policy"] = "default-src 'self'"
    yanit.headers["Referrer-Policy"] = "no-referrer"
    yanit.headers.pop("Server", None)
    return yanit


@app.errorhandler(Exception)
def beklenmeyen_hata(e):
    # Kullanıcıya iç ayrıntı (stack trace, SQL) gösterme
    kod = getattr(e, "code", 500)
    return hata("Bir hata oluştu" if kod == 500 else "İstek işlenemedi", kod if isinstance(kod, int) else 500)


# ---------- kimlik ----------

@app.post("/api/register")
def register():
    v = request.get_json(silent=True) or {}
    email, sifre, ad = v.get("email"), v.get("sifre"), v.get("ad")
    if not email or not ad:
        return hata("E-posta ve ad zorunlu", 400)
    if not guclu_sifre(sifre):
        return hata("Şifre en az 8 karakter olmalı, harf ve rakam içermeli", 400)
    try:
        with kilit:
            # Rol istekten alınmaz: herkes 'kullanici' olarak kaydolur
            cur = db.execute("INSERT INTO kullanicilar (email, sifre_hash, ad) VALUES (?, ?, ?)",
                             (email, generate_password_hash(sifre), ad))
            db.commit()
    except sqlite3.IntegrityError:
        return hata("Bu e-posta kullanılamıyor", 400)
    return jsonify({"id": cur.lastrowid, "email": email, "ad": ad}), 201


@app.post("/api/login")
def login():
    v = request.get_json(silent=True) or {}
    email, sifre = v.get("email", ""), v.get("sifre", "")
    if hatali_giris.get(email, 0) >= MAX_HATALI_GIRIS:
        return hata("Çok fazla hatalı deneme. Hesap geçici olarak kilitlendi", 429)
    k = db.execute("SELECT * FROM kullanicilar WHERE email = ?", (email,)).fetchone()
    if k is None or not check_password_hash(k["sifre_hash"], sifre):
        hatali_giris[email] = hatali_giris.get(email, 0) + 1
        return hata("E-posta veya şifre hatalı", 401)     # hangisinin yanlış olduğu söylenmez
    hatali_giris[email] = 0
    token = secrets.token_urlsafe(32)
    tokenlar[token] = k["id"]
    return jsonify({"token": token})


@app.post("/api/logout")
def logout():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    tokenlar.pop(token, None)
    return "", 204


@app.get("/api/profil")
def profil():
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    return jsonify({"id": k["id"], "email": k["email"], "ad": k["ad"], "rol": k["rol"]})


@app.put("/api/profil")
def profil_guncelle():
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    v = request.get_json(silent=True) or {}
    # Sadece izin verilen alan güncellenir; 'rol' gibi alanlar yok sayılır
    if "ad" in v:
        with kilit:
            db.execute("UPDATE kullanicilar SET ad = ? WHERE id = ?", (v["ad"], k["id"]))
            db.commit()
    return profil()


@app.get("/api/admin/kullanicilar")
def admin_kullanicilar():
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    if k["rol"] != "admin":
        return hata("Bu işlem için yetkiniz yok", 403)
    satirlar = db.execute("SELECT id, email, ad, rol FROM kullanicilar").fetchall()
    return jsonify([dict(s) for s in satirlar])


# ---------- notlar ----------

@app.post("/api/notlar")
def not_ekle():
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    v = request.get_json(silent=True)
    if not isinstance(v, dict) or not v.get("baslik") or not isinstance(v.get("icerik"), str):
        return hata("Başlık ve içerik zorunlu", 400)
    with kilit:
        cur = db.execute("INSERT INTO notlar (sahip_id, baslik, icerik) VALUES (?, ?, ?)",
                         (k["id"], v["baslik"], v["icerik"]))
        db.commit()
    return jsonify({"id": cur.lastrowid, "baslik": v["baslik"], "icerik": v["icerik"]}), 201


@app.get("/api/notlar")
def notlarim():
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    satirlar = db.execute("SELECT id, baslik, icerik FROM notlar WHERE sahip_id = ?", (k["id"],)).fetchall()
    return jsonify([dict(s) for s in satirlar])


@app.get("/api/notlar/<int:not_id>")
def not_getir(not_id):
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    # HATA-002: notun bu kullanıcıya ait olup olmadığı kontrol edilmiyor (IDOR).
    satir = db.execute("SELECT id, baslik, icerik FROM notlar WHERE id = ?", (not_id,)).fetchone()
    if satir is None:
        return hata("Not bulunamadı", 404)
    return jsonify(dict(satir))


@app.delete("/api/notlar/<int:not_id>")
def not_sil(not_id):
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    with kilit:
        cur = db.execute("DELETE FROM notlar WHERE id = ? AND sahip_id = ?", (not_id, k["id"]))
        db.commit()
    if cur.rowcount == 0:
        return hata("Not bulunamadı", 404)
    return "", 204


@app.get("/api/notlar/ara")
def not_ara():
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    q = request.args.get("q", "")
    # HATA-001: kullanıcı girdisi SQL sorgusuna doğrudan ekleniyor (SQL injection).
    sorgu = f"SELECT id, baslik, icerik FROM notlar WHERE sahip_id = {k['id']} AND baslik LIKE '%{q}%'"
    try:
        satirlar = db.execute(sorgu).fetchall()
    except sqlite3.Error:
        return hata("Arama yapılamadı", 400)
    return jsonify([dict(s) for s in satirlar])


@app.post("/api/notlar/<int:not_id>/paylas")
def not_paylas(not_id):
    k = oturum()
    if k is None:
        return hata("Giriş yapmanız gerekiyor", 401)
    kod = secrets.token_urlsafe(16)
    with kilit:
        cur = db.execute("UPDATE notlar SET paylasim_kodu = ? WHERE id = ? AND sahip_id = ?",
                         (kod, not_id, k["id"]))
        db.commit()
    if cur.rowcount == 0:
        return hata("Not bulunamadı", 404)
    return jsonify({"adres": f"/paylasim/{kod}"})


SAYFA = """<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>{{ baslik }}</title></head>
<body><h1>{{ baslik }}</h1><div class="icerik">{{ icerik }}</div></body></html>"""


@app.get("/paylasim/<kod>")
def paylasim_sayfasi(kod):
    satir = db.execute("SELECT baslik, icerik FROM notlar WHERE paylasim_kodu = ?", (kod,)).fetchone()
    if satir is None:
        return "Bulunamadı", 404
    # Jinja şablonu içeriği otomatik kaçışlar (escape): <script> etiket olarak çalışmaz
    return render_template_string(SAYFA, baslik=satir["baslik"], icerik=satir["icerik"])


@app.post("/api/test/reset")
def test_reset():
    reset_data()
    return jsonify({"status": "ok"})


@app.post("/api/test/admin")
def test_admin_yap():
    """Test hazırlığı: verilen e-postayı admin yapar. Gerçek sistemde olmaz."""
    email = (request.get_json(silent=True) or {}).get("email")
    with kilit:
        db.execute("UPDATE kullanicilar SET rol = 'admin' WHERE email = ?", (email,))
        db.commit()
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    print("Gizli Notlar (eğitim uygulaması): http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000)
