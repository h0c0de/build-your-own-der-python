"""Irisan 1: inti DER — vektor emas rakitan tangan untuk tiap
tipe, pembacaan kembali, dan tulis-ulang byte-identik."""
import asn1ku
from asn1ku import (baca, der_bitstring, der_bool, der_ia5,
                    der_int, der_konteks, der_null, der_octet,
                    der_oid, der_seq, der_set, der_utf8, ke_bitstring,
                    ke_int, ke_oid, sandi_ulang)

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


# INTEGER: nilai batas komplemen-dua dua arah.
for nilai, heks in ((0, "020100"), (127, "02017f"),
                    (128, "02020080"), (255, "020200ff"),
                    (256, "02020100"), (65536, "0203010000"),
                    (-1, "0201ff"), (-128, "020180"),
                    (-129, "0202ff7f")):
    mentah = bytes.fromhex(heks)
    cek(der_int(nilai) == mentah, f"der_int({nilai}) = {heks}")
    cek(ke_int(baca(mentah)) == nilai, f"ke_int({heks}) = {nilai}")

# OID: sha256WithRSAEncryption dan CN.
oid_rsa = (1, 2, 840, 113549, 1, 1, 11)
cek(der_oid(oid_rsa) == bytes.fromhex("06092a864886f70d01010b"),
    "OID 1.2.840.113549.1.1.11 terenkode persis")
cek(ke_oid(baca(der_oid(oid_rsa))) == oid_rsa, "OID terbaca balik")
cek(ke_oid(baca(der_oid((2, 5, 4, 3)))) == (2, 5, 4, 3),
    "OID 2.5.4.3 (arka pertama gabungan 85)")
cek(ke_oid(baca(der_oid((2, 999, 3)))) == (2, 999, 3),
    "OID arka-2 besar (subpengenal pertama multi-byte)")

# Tipe primitif lain.
cek(der_bool(True) == bytes.fromhex("0101ff"), "BOOLEAN true = FF")
cek(der_null() == bytes.fromhex("0500"), "NULL kosong")
tak, data = ke_bitstring(baca(der_bitstring(b"\xa0", 5)))
cek((tak, data) == (5, b"\xa0"), "BIT STRING 3 bit terpakai")
cek(baca(der_utf8("halo")).isi == "halo".encode(), "UTF8String")
cek(baca(der_ia5("uji.example")).nomor == 22, "IA5String tag 22")

# Bentuk panjang: isi 200 byte octet string -> 04 81 C8.
besar = der_octet(bytes(200))
cek(besar[:3] == bytes.fromhex("0481c8"), "panjang 200 bentuk 81")
cek(baca(besar).isi == bytes(200), "octet 200 byte terbaca")
raksasa = der_octet(bytes(70000))
cek(raksasa[1] == 0x83, "panjang 70000 bentuk 83 (3 byte)")

# Struktur bersarang + konteks eksplisit ala [0] versi X.509.
dokumen = der_seq(
    der_konteks(0, der_int(2)),
    der_int(0xC0FFEE),
    der_seq(der_oid((2, 5, 4, 3)), der_utf8("CA Uji")),
    der_set(der_int(3), der_int(1)),
)
node = baca(dokumen)
cek(node.anak[0].anak[0].isi == b"\x02", "[0] eksplisit berisi INTEGER 2")
cek(ke_int(node.anak[1]) == 0xC0FFEE, "serial di dalam SEQUENCE")
cek([ke_int(a) for a in node.anak[3].anak] == [1, 3],
    "SET terurut kanonik saat ditulis (1 sebelum 3)")
cek(sandi_ulang(node) == dokumen, "tulis-ulang byte-identik")

# Tag bernomor besar (bentuk nomor-tinggi).
mentah = asn1ku.tlv(2, False, 31, b"\x07")
cek(baca(mentah).nomor == 31, "tag konteks 31 bentuk tinggi")
cek(sandi_ulang(baca(mentah)) == mentah, "tag tinggi tulis-ulang")

print(f"IRISAN 1 LULUS: {lulus} cek")
