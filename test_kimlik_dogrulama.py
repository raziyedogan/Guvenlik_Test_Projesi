"""
OWASP A07 - Kimlik Doğrulama Hataları (Identification and Authentication Failures)
Giriş, şifre, oturum ve kaba kuvvet (brute force) korumaları.
"""
import pytest

from app import not_app
from tests.conftest import AYSE


@pytest.mark.smoke
def test_dogru_bilgilerle_giris(client, ayse):
    yanit = client.login(AYSE["email"], AYSE["sifre"])
    assert yanit.status_code == 200
    assert len(yanit.json()["token"]) >= 32


def test_hata_mesaji_hangi_bilginin_yanlis_oldugunu_soylemez(client, ayse):
    """Kullanıcı numaralandırma (user enumeration): saldırgan hangi e-postaların
    kayıtlı olduğunu hata mesajından öğrenememeli."""
    yanlis_sifre = client.login(AYSE["email"], "YanlisSifre1")
    olmayan_kullanici = client.login("kimse@ornek.com", "YanlisSifre1")
    assert yanlis_sifre.status_code == olmayan_kullanici.status_code == 401
    assert yanlis_sifre.json() == olmayan_kullanici.json() == {"error": "E-posta veya şifre hatalı"}


def test_bes_hatali_denemeden_sonra_hesap_kilitlenir(client, ayse):
    """Kaba kuvvet (brute force) koruması."""
    for _ in range(5):
        assert client.login(AYSE["email"], "YanlisSifre1").status_code == 401
    yanit = client.login(AYSE["email"], AYSE["sifre"])            # doğru şifre bile
    assert yanit.status_code == 429


@pytest.mark.parametrize("zayif_sifre", ["123456", "abcdefgh", "12345678", "Ab1", ""])
def test_zayif_sifre_ile_kayit_olunamaz(client, zayif_sifre):
    yanit = client.register("yeni@ornek.com", zayif_sifre)
    assert yanit.status_code == 400
    assert "en az 8 karakter" in yanit.json()["error"]


def test_sifreler_veritabaninda_acik_metin_tutulmaz(ayse):
    kayit = not_app.db.execute("SELECT sifre_hash FROM kullanicilar WHERE email = ?",
                               (AYSE["email"],)).fetchone()
    assert AYSE["sifre"] not in kayit["sifre_hash"]
    assert kayit["sifre_hash"].startswith(("scrypt:", "pbkdf2:"))        # özetlenmiş (hash)


@pytest.mark.parametrize("metot, yol", [
    ("GET", "/api/profil"),
    ("GET", "/api/notlar"),
    ("POST", "/api/notlar"),
    ("GET", "/api/notlar/1"),
    ("DELETE", "/api/notlar/1"),
    ("GET", "/api/notlar/ara?q=a"),
    ("GET", "/api/admin/kullanicilar"),
])
def test_korumali_uc_noktalar_girissiz_kullanilamaz(client, metot, yol):
    yanit = client.session.request(metot, client._url(yol))
    assert yanit.status_code == 401


def test_sahte_token_kabul_edilmez(client):
    client.session.headers["Authorization"] = "Bearer sahte-token-123"
    assert client.profil().status_code == 401


def test_cikis_yapinca_token_gecersiz_olur(ayse):
    assert ayse.profil().status_code == 200
    ayse.logout()
    assert ayse.profil().status_code == 401


def test_her_giriste_farkli_token_uretilir(client, ayse):
    t1 = client.login(AYSE["email"], AYSE["sifre"]).json()["token"]
    t2 = client.login(AYSE["email"], AYSE["sifre"]).json()["token"]
    assert t1 != t2
