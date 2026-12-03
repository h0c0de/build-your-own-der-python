# Catatan Build 53 — ASN.1 DER + X.509

## Irisan 1 — Inti DER

Konsep inti: DER adalah BER yang dibuang semua kebebasannya.
Satu nilai = satu urutan byte. Seluruh parser bertumpu pada
satu pengamatan: TLV (tag–panjang–isi) yang sama berulang di
setiap lapisan, jadi satu fungsi `baca_satu` rekursif membaca
segalanya — dari INTEGER terkecil sampai sertifikat 800 byte.

Temuan kecil tapi khas: OID mengemas dua arka pertama menjadi
satu subpengenal (`40·a + b`), dan subpengenal itu sendiri
bisa multi-byte bila arka kedua besar (mis. 2.999.…). Parser
yang mengasumsikan subpengenal pertama selalu satu byte akan
diam-diam salah di sana; uji menyertakannya.

## Irisan 2 — Keketatan DER

Konsep inti: menerima enkode non-kanonik bukan sekadar
kotor — untuk data bertanda tangan itu berbahaya, karena dua
enkode berbeda dari nilai yang "sama" memecah asumsi hash.
Maka setiap kelonggaran BER klasik ditolak eksplisit:
tak-terbatas, bentuk-panjang untuk < 128, byte nol depan pada
panjang, bantalan INTEGER berlebih.

Catatan jujur: penolakan INTEGER tak minimal hidup di
`ke_int` (saat nilai dibaca), bukan di pembaca TLV generik —
TLV mentahnya tetap bisa dibaca sebagai byte. Itu memang
lapisan yang benar: ketetatan nilai adalah urusan tipe,
bukan urusan bingkai.

## Irisan 3 — Sertifikat X.509

Tiga sertifikat, tiga sumber kebenaran berbeda:

- **RFC 8448** — sertifikat RSA dari jejak TLS 1.3 build #50,
  diekstrak dari pesan Certificate-nya. Seri ini jadi saling
  menguji: byte yang di-hash build #50 kini dibedah strukturnya.
- **CA RSA-2048** dan **daun EC P-256 ber-SAN** — dibuat
  dengan `cryptography`, lalu setiap field hasil parserku
  dibandingkan dengan hasil parser `cryptography`: serial,
  RDN subjek/penerbit (berurutan), masa berlaku (UTCTime dan
  GeneralizedTime sama-sama muncul), (n, e) RSA, kurva + titik
  EC, SAN DNS/IP, BasicConstraints, dan byte tanda tangan.

Pemeriksaan terkuat bukan per-field: `sandi_ulang` menulis
ulang **seluruh sertifikat** dari struktur hasil parse dan
harus byte-identik dengan aslinya — bukti parser tidak
kehilangan atau menggeser satu byte pun di 1.930 byte total
ketiga sertifikat.

Detail yang mudah lolos: versi sertifikat disimpan sebagai
[0] eksplisit berisi INTEGER 2 untuk v3; dan masa berlaku
memaksa parser siap dua format waktu — RFC 5280 mewajibkan
UTCTime sampai 2049 dan GeneralizedTime mulai 2050. CA
sengaja dibuat berlaku s.d. 2055 supaya GeneralizedTime
benar-benar muncul di fixture (tanggal mulainya tetap
UTCTime), dan kelima tanggal lain di dua sertifikat sisanya
UTCTime — keduanya teruji melawan `cryptography`.
