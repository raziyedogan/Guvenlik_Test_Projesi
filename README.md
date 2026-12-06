# Gizli Notlar – Güvenlik Testi Projesi

Bir not uygulamasının güvenliğini **OWASP Top 10** kategorilerine göre test eden otomasyon projesi: **Python + pytest + requests**.

Test edilen uygulama (`app/not_app.py`) projenin içinde gelen, bilerek açık bırakılmış bir **eğitim uygulamasıdır** ve testler başlarken yerelde kendiliğinden açılır.

> ⚠️ Güvenlik testi yalnızca sahibi olduğun ya da yazılı izin aldığın sistemlerde yapılır. Bu projedeki testleri başka bir siteye uygulama.

## Neler test ediliyor?

| OWASP | Konu | Örnek kontrol |
|---|---|---|
| A01 | Erişim kontrolü | Kullanıcı başkasının notunu okuyabiliyor mu? Kendini admin yapabiliyor mu? |
| A02 | Şifreleme | Şifreler veritabanında açık metin mi duruyor? |
| A03 | Enjeksiyon | Arama kutusu SQL injection'a, paylaşım sayfası XSS'e açık mı? |
| A04 | Güvensiz tasarım | Paylaşım adresi tahmin edilebilir mi? |
| A05 | Yapılandırma | Güvenlik başlıkları var mı? Hata mesajları iç bilgi sızdırıyor mu? |
| A07 | Kimlik doğrulama | Kaba kuvvet koruması, zayıf şifre, kullanıcı numaralandırma, token geçerliliği |

Ayrıntılı tablo: `docs/test_plani.md`

## Sonuçlar

- 44 otomasyon testi: 39 geçti, 5'i 2 bilinen açık yüzünden beklendiği gibi kaldı (xfail)
- 2 güvenlik açığı raporu (`docs/hata_raporlari.md`):
  - **HATA-001 (A03):** Not aramasında SQL injection. Herhangi bir kullanıcı tüm kullanıcıların notlarını görebiliyor.
  - **HATA-002 (A01):** IDOR. Adresteki id değiştirilerek başkasının notu okunabiliyor.
- Önerilen düzeltmeler bir kopyada denendi: 5 testin hepsi geçti, diğer testler bozulmadı.

## Proje yapısı

```
app/not_app.py                    Test edilen eğitim uygulaması (Flask + SQLite)
api/not_client.py                 API istemcisi
tests/conftest.py                 Sunucu, iki kullanıcı (Ayşe ve Mehmet), veri sıfırlama
tests/test_kimlik_dogrulama.py    A02, A07
tests/test_yetkilendirme.py       A01
tests/test_enjeksiyon.py          A03, A04
tests/test_yapilandirma.py        A05
docs/                             Test planı ve açık raporları
```

## Çalıştırma

Windows: `calistir.bat` dosyasına çift tıkla.
Mac/Linux: `./calistir.sh`

Elle:

```bash
python -m venv .venv
.venv\Scripts\activate          # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
pytest
pytest -m smoke
```

Rapor: `reports/rapor.html`
