# Bangun Parser ASN.1 DER + X.509 Sendiri (Python)

Parser ASN.1 DER (ITU-T X.690) yang **ketat** dari nol dengan
Python murni, plus parser sertifikat X.509 (RFC 5280) di
atasnya. DER yang sama yang membuat satu struktur hanya punya
satu enkode sah — parser ini menolak panjang tak-terbatas,
panjang bentuk-panjang untuk nilai pendek, dan INTEGER
berbantalan berlebih — lalu membedah tiga sertifikat nyata
field-demi-field melawan pustaka `cryptography`.

Bagian dari seri [build-your-own-x](https://github.com/h0c0de/build-your-own-x)
— build #53. Lihat `CATATAN.md` untuk temuan per irisan dan
`RENCANA.md` untuk pagar penyelesaiannya.

## Isi

- `asn1ku.py` — inti DER: `baca()`/`baca_satu()` (TLV semua
  kelas tag, termasuk nomor tag tinggi), pembangun `der_int`,
  `der_oid`, `der_seq`, …, pengurai nilai `ke_int`, `ke_oid`,
  `ke_bitstring`, `ke_waktu_utc`, `ke_waktu_umum`, dan
  `sandi_ulang()` untuk tulis-ulang kanonik.
- `sertifikat.py` — parser X.509: versi, serial, algoritma,
  penerbit/subjek (RDN), masa berlaku, SPKI (RSA dibedah ke
  `(n, e)`; EC ke kurva + titik), ekstensi, SAN, dan
  BasicConstraints.
- `uji_irisan1.py` — vektor emas DER rakitan tangan +
  tulis-ulang byte-identik (36 cek).
- `uji_irisan2.py` — penolakan bentuk non-kanonik (12 cek).
- `uji_irisan3.py` — tiga sertifikat nyata vs `cryptography`
  (36 cek; sertifikat RSA dari jejak TLS 1.3 RFC 8448 yang
  sama dengan build #50, CA RSA, dan daun EC ber-SAN).

## Cara menjalankan

```bash
python3 uji_irisan1.py
python3 uji_irisan2.py
# irisan 3 butuh pustaka cryptography sebagai wasit:
<python-dengan-cryptography> uji_irisan3.py
```

## Contoh pakai

```python
from sertifikat import Sertifikat

s = Sertifikat(open("sertifikat.der", "rb").read())
print(s.serial, s.subjek, s.berlaku_sampai)
print(s.san())               # (['uji.example'], ['192.0.2.1'])
print(s.basic_constraints()) # (False, None)
```

## Keputusan lingkup

- **Parser, bukan penverifikasi.** Tanda tangan sertifikat
  tidak diverifikasi di sini — parser membuktikan strukturnya
  terbaca persis; verifikasi kriptografisnya adalah wilayah
  build #38/#44/#50.
- **Keketatan DER penuh** untuk aturan yang diuji: panjang
  dan INTEGER minimal, tanpa bentuk tak-terbatas, tag
  universal primitif/terkonstruksi sesuai kewajibannya.
  Urutan anggota SET diperiksa saat *menulis* (diurutkan),
  tidak dipaksakan saat membaca.
