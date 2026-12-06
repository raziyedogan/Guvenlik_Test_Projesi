# Güvenlik Test Planı

## Kapsam

Test edilen sistem: projenin içindeki "Gizli Notlar" eğitim uygulaması (`app/not_app.py`). Testler sadece yerelde açılan bu uygulamaya istek gönderir.

Referans: [OWASP Top 10 (2021)](https://owasp.org/Top10/) – web uygulamalarında en sık görülen 10 güvenlik riski.

## OWASP kategorilerine göre testler

| OWASP | Kontrol | Test dosyası | Sonuç |
|---|---|---|---|
| A01 Broken Access Control | Normal kullanıcı admin sayfasına giremez | `test_yetkilendirme.py` | Geçti |
| A01 | Profil güncellerken rol değiştirilemez (mass assignment) | `test_yetkilendirme.py` | Geçti |
| A01 | Kayıt olurken admin rolü seçilemez | `test_yetkilendirme.py` | Geçti |
| A01 | Başkasının notu listelenemez, silinemez, paylaşılamaz | `test_yetkilendirme.py` | Geçti |
| A01 | Başkasının notu id ile okunamaz (IDOR) | `test_yetkilendirme.py` | **Kaldı – HATA-002** |
| A02 Cryptographic Failures | Şifreler özetlenmiş (hash) saklanır | `test_kimlik_dogrulama.py` | Geçti |
| A03 Injection | Aramada tırnak işareti sorguyu bozmaz | `test_enjeksiyon.py` | **Kaldı – HATA-001** |
| A03 | SQL injection ile başkasının verisi görülemez (3 girdi) | `test_enjeksiyon.py` | **Kaldı – HATA-001** |
| A03 | Paylaşılan notta HTML/JavaScript çalışmaz (XSS) | `test_enjeksiyon.py` | Geçti |
| A04 Insecure Design | Paylaşım adresi tahmin edilemez | `test_enjeksiyon.py` | Geçti |
| A05 Security Misconfiguration | Güvenlik başlıkları var (4 başlık) | `test_yapilandirma.py` | Geçti |
| A05 | Hata cevapları iç bilgi (stack trace, SQL) sızdırmaz | `test_yapilandirma.py` | Geçti |
| A07 Authentication Failures | Hata mesajı hangi bilginin yanlış olduğunu söylemez | `test_kimlik_dogrulama.py` | Geçti |
| A07 | 5 hatalı denemede hesap kilitlenir (brute force) | `test_kimlik_dogrulama.py` | Geçti |
| A07 | Zayıf şifreyle kayıt olunamaz (5 örnek) | `test_kimlik_dogrulama.py` | Geçti |
| A07 | Korumalı uç noktalar girişsiz kullanılamaz (7 uç nokta) | `test_kimlik_dogrulama.py` | Geçti |
| A07 | Sahte token reddedilir, çıkışta token geçersiz olur | `test_kimlik_dogrulama.py` | Geçti |

## Kapsam dışı

- Ağ katmanı (HTTPS/TLS yapılandırması): uygulama yerelde HTTP ile çalışıyor.
- Bağımlılık açıkları (A06): `pip-audit` gibi bir araçla ayrıca taranabilir.
- Otomatik tarayıcılar (OWASP ZAP, Burp Suite): bu proje, aynı kontrollerin pytest ile nasıl otomatikleştirileceğini gösteriyor.

## Etik kural

Güvenlik testi **yalnızca sahibi olduğun ya da yazılı izin aldığın sistemlerde** yapılır. Bu projedeki girdiler sadece yerel eğitim uygulamasına gönderilir; başka bir siteye denemek yasa dışıdır.
