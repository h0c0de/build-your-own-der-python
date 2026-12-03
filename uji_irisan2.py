"""Irisan 2: ketetatan DER — setiap bentuk non-kanonik harus
ditolak dengan GalatDER."""
from asn1ku import GalatDER, baca, ke_int

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


def tolak(heks, pesan):
    try:
        baca(bytes.fromhex(heks))
    except GalatDER:
        cek(True, pesan)
        return
    cek(False, pesan + " — DITERIMA, seharusnya ditolak")


# Panjang tak-terbatas (gaya BER) dilarang di DER.
tolak("30800201000000", "panjang tak-terbatas ditolak")
# Nilai 100 ditulis bentuk-panjang.
tolak("048164" + "00" * 100, "panjang 100 bentuk-panjang ditolak")
# Bentuk-panjang dengan byte nol di depan.
tolak("04820080" + "00" * 128, "panjang berbyte nol depan ditolak")
# Panjang mengklaim melebihi data.
tolak("0405aabb", "isi melampaui data ditolak")
# Sampah sesudah nilai teratas.
tolak("02010000", "sisa sampah ditolak")
# SEQUENCE ditulis primitif.
tolak("1000", "SEQUENCE primitif ditolak")
# INTEGER terkonstruksi.
tolak("220100", "INTEGER terkonstruksi ditolak")

# INTEGER tak minimal hanya tertangkap saat nilai dibaca.
for heks, pesan in (("0202007f", "bantalan 00 berlebih ditolak"),
                    ("0202ff80", "bantalan FF berlebih ditolak"),
                    ("0200", "INTEGER kosong ditolak")):
    try:
        ke_int(baca(bytes.fromhex(heks)))
        cek(False, pesan + " — DITERIMA")
    except GalatDER:
        cek(True, pesan)

# Yang sah tetap diterima: -128 memang butuh dua byte? Tidak:
# -128 = 80 satu byte; 128 butuh bantalan 00 yang SAH.
cek(ke_int(baca(bytes.fromhex("02020080"))) == 128,
    "bantalan 00 yang memang perlu diterima")
cek(ke_int(baca(bytes.fromhex("0201ff"))) == -1,
    "INTEGER -1 satu byte diterima")

print(f"IRISAN 2 LULUS: {lulus} cek")
