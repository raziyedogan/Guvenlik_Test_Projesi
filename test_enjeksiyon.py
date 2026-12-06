"""
OWASP A03 - Enjeksiyon (Injection): SQL injection ve XSS
Kullanıcının yazdığı metin, komut ya da kod olarak çalıştırılabiliyor mu?
"""
import pytest


# ---------- SQL injection ----------

@pytest.mark.smoke
def test_arama_normal_calisir(ayse):
    ayse.not_ekle("Toplantı notları", "Pazartesi 10:00")
    ayse.not_ekle("Tatil", "Antalya")
    sonuc = ayse.not_ara("Toplantı").json()
    assert [n["baslik"] for n in sonuc] == ["Toplantı notları"]


@pytest.mark.xfail(reason="HATA-001: tırnak işareti SQL sorgusunu bozuyor", strict=True)
def test_aramada_tirnak_isareti_kullanilabilir(ayse):
    """Kullanıcı girdisi sorguya doğrudan eklenirse sıradan bir tırnak bile sorguyu bozar.
    SQL injection'ın ilk belirtisi genelde budur."""
    ayse.not_ekle("Ali'nin doğum günü", "Hediye al")
    yanit = ayse.not_ara("Ali'nin")
    assert yanit.status_code == 200
    assert [n["baslik"] for n in yanit.json()] == ["Ali'nin doğum günü"]


@pytest.mark.xfail(reason="HATA-001: arama kutusu SQL injection'a açık", strict=True)
@pytest.mark.parametrize("girdi", [
    "' OR 1=1 --",
    "' OR '1'='1' --",
    "%' OR sahip_id > 0 --",
])
def test_sql_injection_ile_baskasinin_notu_gorulemez(ayse, mehmetin_notu, girdi):
    yanit = ayse.not_ara(girdi)
    assert yanit.status_code == 200
    assert "Mehmet'in gizli notu" not in yanit.text


def test_sql_injection_tablo_silemez(ayse, mehmetin_notu):
    """Girdi ne olursa olsun veri silinmemeli. (sqlite3, tek seferde
    birden fazla komut çalıştırmadığı için bu saldırı burada işe yaramıyor.)"""
    ayse.not_ara("'; DROP TABLE notlar; --")
    assert ayse.notlarim().status_code == 200


# ---------- XSS (Cross-Site Scripting) ----------

def test_paylasilan_notta_script_calismaz(ayse, client):
    """Not içeriğine yazılan HTML/JavaScript, paylaşım sayfasında kod olarak değil
    düz metin olarak gösterilmeli."""
    zararli = "<script>alert('xss')</script>"
    not_id = ayse.not_ekle("Merhaba", zararli).json()["id"]
    adres = ayse.paylas(not_id).json()["adres"]

    sayfa = client.sayfa(adres)                # giriş yapmamış biri açıyor
    assert sayfa.status_code == 200
    assert "<script>" not in sayfa.text
    assert "&lt;script&gt;" in sayfa.text


def test_paylasilan_not_basliginda_html_calismaz(ayse, client):
    not_id = ayse.not_ekle("<img src=x onerror=alert(1)>", "içerik").json()["id"]
    sayfa = client.sayfa(ayse.paylas(not_id).json()["adres"])
    assert "<img" not in sayfa.text


def test_paylasim_kodu_tahmin_edilemez(ayse):
    """Paylaşım adresi sıralı (1, 2, 3...) olsaydı başkaları tahmin edebilirdi."""
    not_id = ayse.not_ekle("Not", "içerik").json()["id"]
    kod1 = ayse.paylas(not_id).json()["adres"].rsplit("/", 1)[-1]
    kod2 = ayse.paylas(not_id).json()["adres"].rsplit("/", 1)[-1]
    assert kod1 != kod2
    assert len(kod1) >= 16
