# totp

**Sıfırdan TOTP/HOTP üreteci ve doğrulayıcı — RFC 4226 ve RFC 6238.**

İki adımlı doğrulama (2FA) kodlarını sıfırdan hesaplar: Base32 gizli anahtar,
HMAC-SHA1/256/512, dinamik kesme ve TOTP zaman penceresi. Sıfır bağımlılık —
sadece Python standart kütüphanesi.

## Kurulum

```bash
pip install .
# veya kurmadan:
python3 -m totp --help
```

## Kullanım

```bash
# rastgele gizli anahtar üret (base32, 20 bayt)
totp secret

# anlık 6 haneli kod
totp code GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ

# kalan saniye ile birlikte
totp code GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --show-remaining

# kodu doğrula (±1 adım tolerans)
totp verify GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ 287082

# HOTP (sayaç tabanlı)
totp code GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --counter 0

# farklı algoritma / hane / adım
totp code <secret> --algo SHA256 --digits 8 --step 60

# belirli bir zamanda kod (epoch veya ISO 8601)
totp code GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ --at 59 --digits 8
# -> 94287082  (RFC 6238 test vektörü)

# JSON yok, düz çıktı; çıkış kodu: 0 geçerli, 1 geçersiz, 2 hatalı girdi
```

## Nasıl çalışır

1. Gizli anahtar Base32'den baytlara çözülür (boşluklar ve eksik dolgu tolere
   edilir).
2. Sayaç = `zaman // adım` (HOTP'de doğrudan sayaç).
3. `HMAC(algoritma, anahtar, 8 baytlık büyük-uçlu sayaç)` hesaplanır.
4. **Dinamik kesme**: özetin son baytının alt 4 biti ofset olur; ofsetten
   itibaren 4 bayt alınır, en anlamlı bit temizlenir, `10^digits` modu alınır.
5. Kod, hane sayısına göre baştan sıfırla doldurulur.

Doğrulama, `hmac.compare_digest` ile sabit zamanlı karşılaştırma yapar ve
`--window` kadar ±adım tolerans tanır (saat kayması için).

## Güvenlik notları

- Gizli anahtar komut satırı argümanı olarak verilir; kabuk geçmişine düşebilir.
  Üretimde dosyadan/ortam değişkeninden okumak daha iyi olur (bu araç
  öğrenme/CLI kolaylığı için argüman kullanır).
- Kodlar `secrets` ile üretilen rastgele anahtarlarla çalışır; sabit zamanlı
  karşılaştırma kullanılır.
- Ağa hiçbir şey gönderilmez; tümü yerelde hesaplanır.

## Test

```bash
python3 -m unittest discover -s tests -t . -v
```

26 test: RFC 4226 HOTP vektörleri (sayaç 0–9), RFC 6238 TOTP vektörleri
(SHA1/SHA256/SHA512), base32 çözme/üretme, doğrulama penceresi, kalan saniye
ve CLI çıktı/çıkış kodları.

## Sınırlar

- `otpauth://` URI'ları ayrıştırılmaz; gizli anahtar doğrudan verilir.
- QR kod üretimi yok.
- Şifreli/parola korumalı anahtar saklama yok (düz base32).

## Lisans

MIT — [LICENSE](LICENSE)
