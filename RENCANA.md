# Rencana — Build 53: ASN.1 DER + Parser Sertifikat X.509

Seri build-your-own-x, build ke-53. Panduan = ITU-T X.690
(pengkodean DER) dan RFC 5280 (profil sertifikat X.509).
Lapisan DER ketat (panjang minimal, tanpa bentuk tak-terbatas)
di bawah parser sertifikat yang membaca sertifikat sungguhan.

## Irisan

1. **Inti DER** — baca/tulis TLV semua kelas tag, INTEGER
   komplemen-dua, OID basis-128, BIT STRING, waktu UTC/Umum;
   vektor emas rakitan tangan + tulis-ulang byte-identik.
2. **Keketatan DER** — penolakan bentuk non-kanonik: panjang
   tak-terbatas, panjang panjang untuk nilai pendek, INTEGER
   tak minimal, sisa sampah, panjang melampaui data.
3. **Sertifikat X.509** — tiga sertifikat nyata (RSA RFC 8448
   dari build 50, CA RSA, daun EC dengan SAN) dibedah
   field-demi-field melawan pustaka `cryptography`.

## Pagar selesai

- [x] Irisan 1 lulus uji
- [x] Irisan 2 lulus uji
- [x] Irisan 3 lulus uji
- [x] README + CATATAN lengkap
- [x] Total 84 cek, semua lulus
