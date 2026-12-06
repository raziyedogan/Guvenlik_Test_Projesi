"""
OWASP A01 - Bozuk Erişim Kontrolü (Broken Access Control)
Giriş yapmış bir kullanıcı, kendisine ait olmayan veriye ya da yetkisi olmayan işleme ulaşabiliyor mu?
"""
import pytest
import requests

from tests.conftest import AYSE


def test_normal_kullanici_admin_sayfasina_giremez(ayse):
    assert ayse.admin_kullanicilar().status_code == 403


def test_admin_kullanici_admin_sayfasina_girebilir(ayse, base_url):
    requests.post(f"{base_url}/api/test/admin", json={"email": AYSE["email"]})
    yanit = ayse.admin_kullanicilar()
    assert yanit.status_code == 200
    assert AYSE["email"] in [k["email"] for k in yanit.json()]


def test_kullanici_profilden_kendini_admin_yapamaz(ayse):
    """Toplu atama (mass assignment): istekteki fazladan alanlar yok sayılmalı."""
    ayse.profil_guncelle({"ad": "Ayşe Y.", "rol": "admin"})
    profil = ayse.profil().json()
    assert profil["ad"] == "Ayşe Y."
    assert profil["rol"] == "kullanici"
    assert ayse.admin_kullanicilar().status_code == 403


def test_kayit_olurken_admin_rolu_secilemez(client):
    client.session.post(client._url("/api/register"), json={
        "email": "kurnaz@ornek.com", "sifre": "Kurnaz12345", "ad": "Kurnaz", "rol": "admin"})
    client.login("kurnaz@ornek.com", "Kurnaz12345")
    assert client.profil().json()["rol"] == "kullanici"


def test_notlar_listesinde_sadece_kendi_notlarim_var(ayse, mehmetin_notu):
    ayse.not_ekle("Alışveriş", "Süt, ekmek")
    basliklar = [n["baslik"] for n in ayse.notlarim().json()]
    assert basliklar == ["Alışveriş"]


def test_baskasinin_notu_silinemez(ayse, mehmet, mehmetin_notu):
    assert ayse.not_sil(mehmetin_notu["id"]).status_code == 404
    assert mehmet.not_getir(mehmetin_notu["id"]).status_code == 200      # hâlâ yerinde


def test_baskasinin_notu_paylasilamaz(ayse, mehmetin_notu):
    assert ayse.paylas(mehmetin_notu["id"]).status_code == 404


@pytest.mark.xfail(reason="HATA-002: başkasının notu id ile okunabiliyor (IDOR)", strict=True)
def test_baskasinin_notu_id_ile_okunamaz(ayse, mehmetin_notu):
    """IDOR (Insecure Direct Object Reference): adresteki id'yi değiştirerek
    başkasının verisine ulaşılabiliyor mu?"""
    yanit = ayse.not_getir(mehmetin_notu["id"])
    assert yanit.status_code == 404
    assert "gizli" not in yanit.text
