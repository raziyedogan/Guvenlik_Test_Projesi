# Güvenlik Açığı Raporları

## HATA-001: Not aramasında SQL injection

| Alan | Değer |
|---|---|
| OWASP kategorisi | A03 – Injection |
| Uç nokta | `GET /api/notlar/ara?q=` |
| Önem | Kritik |
| Öncelik | Acil |
| Durum | Açık |
| Testler | `tests/test_enjeksiyon.py` → `test_aramada_tirnak_isareti_kullanilabilir`, `test_sql_injection_ile_baskasinin_notu_gorulemez` |

**Belirti:** İçinde tırnak işareti olan bir arama (`Ali'nin`) "Arama yapılamadı" hatası veriyor. Sıradan bir kullanıcı girdisinin sorguyu bozması, girdinin sorguya doğrudan eklendiğinin işaretidir.

**Etkisi:** Arama kutusuna özel hazırlanmış bir metin yazan giriş yapmış herhangi bir kullanıcı, **tüm kullanıcıların** notlarını görebiliyor. Testte Ayşe'nin araması, Mehmet'in gizli notunu döndürdü.

**Kök neden:** Arama metni SQL sorgusuna metin birleştirme (f-string) ile ekleniyor:
```python
sorgu = f"SELECT ... WHERE sahip_id = {k['id']} AND baslik LIKE '%{q}%'"
```
Kullanıcının yazdığı metin, sorgunun bir parçası olarak yorumlanıyor.

**Öneri:** Parametreli sorgu kullan. Veritabanı sürücüsü girdiyi her zaman veri olarak ele alır, komut olarak asla:
```python
db.execute("SELECT ... WHERE sahip_id = ? AND baslik LIKE ?", (k["id"], f"%{q}%"))
```
Uygulamanın diğer tüm sorguları zaten bu şekilde yazılmış; sadece arama sorgusu kuralın dışında kalmış.

---

## HATA-002: Başkasının notu id ile okunabiliyor (IDOR)

| Alan | Değer |
|---|---|
| OWASP kategorisi | A01 – Broken Access Control |
| Uç nokta | `GET /api/notlar/{id}` |
| Önem | Yüksek |
| Öncelik | Acil |
| Durum | Açık |
| Test | `tests/test_yetkilendirme.py::test_baskasinin_notu_id_ile_okunamaz` |

**Adımlar:**
1. Kullanıcı A ve kullanıcı B olarak iki hesap aç.
2. B olarak bir not oluştur; notun id'si cevapta görünür (örneğin `1`).
3. A olarak giriş yap ve `GET /api/notlar/1` isteği gönder.

**Beklenen:** `404 Not bulunamadı` (A, B'nin notunun varlığını bile öğrenmemeli).
**Gerçekleşen:** `200` ve B'nin notunun tamamı.

**Etkisi:** Id'ler sıralı olduğu için 1, 2, 3... diye denenerek tüm kullanıcıların notları okunabilir.

**Kök neden:** Sorgu notu sadece id ile arıyor, sahibine bakmıyor. Silme ve paylaşma uç noktalarında sahiplik kontrolü var, okuma uç noktasında unutulmuş.

**Öneri:** Sorguya sahiplik koşulu ekle:
```python
db.execute("SELECT ... FROM notlar WHERE id = ? AND sahip_id = ?", (not_id, k["id"]))
```
Başkasına ait kayıt için `403` yerine `404` dönmek, kaydın var olup olmadığı bilgisini de saklar.

---

## Doğrulama

İki öneri uygulanan bir kopyada, bu açıkları hedefleyen 5 testin tamamı geçti (pytest bunları `XPASS` olarak raporladı) ve diğer 39 testten hiçbiri bozulmadı.
