"""
OWASP A05 - Güvenlik Yapılandırma Hataları (Security Misconfiguration)
Güvenlik başlıkları ve hata mesajlarında iç bilgi sızıntısı.
"""
import pytest


@pytest.mark.smoke
@pytest.mark.parametrize("baslik, deger", [
    ("X-Content-Type-Options", "nosniff"),          # tarayıcı dosya türünü tahmin etmesin
    ("X-Frame-Options", "DENY"),                    # site başka bir sitenin içine gömülemesin (clickjacking)
    ("Content-Security-Policy", "default-src 'self'"),  # sadece kendi kaynaklarından kod çalışsın
    ("Referrer-Policy", "no-referrer"),             # gidilen siteye adres bilgisi sızmasın
])
def test_guvenlik_basliklari_var(client, baslik, deger):
    yanit = client.sayfa("/api/notlar")             # 401 cevabında bile olmalı
    assert yanit.headers.get(baslik) == deger


@pytest.mark.parametrize("metot, yol, govde", [
    ("GET", "/olmayan/sayfa", None),
    ("PATCH", "/api/login", None),
    ("POST", "/api/login", "bu json degil"),
])
def test_hata_cevaplari_ic_bilgi_sizdirmaz(client, metot, yol, govde):
    yanit = client.session.request(metot, client._url(yol), data=govde)
    assert yanit.status_code >= 400
    for iz in ["Traceback", "sqlite3", "File \"", "werkzeug", "SELECT"]:
        assert iz not in yanit.text


def test_bozuk_not_istegi_sunucuyu_cokertmez(ayse):
    yanit = ayse.session.post(ayse._url("/api/notlar"), data="{bozuk json",
                              headers={"Content-Type": "application/json"})
    assert yanit.status_code == 400
    assert "Traceback" not in yanit.text
