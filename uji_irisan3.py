"""Irisan 3: sertifikat X.509 nyata dibedah field-demi-field
melawan pustaka cryptography (wasit). Dijalankan dengan python
venv wasit (cryptography)."""
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID

import asn1ku
from sertifikat import Sertifikat
from uji_bersama import SERT_CA, SERT_EC, SERT_RFC8448

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


def nama_rata(nama):
    return [(atv[0][0], atv[0][1]) for atv in nama]


for mentah, label in ((SERT_RFC8448, "RFC 8448"),
                      (SERT_CA, "CA RSA"),
                      (SERT_EC, "daun EC")):
    ku = Sertifikat(mentah)
    wasit = x509.load_der_x509_certificate(mentah)
    cek(ku.serial == wasit.serial_number, f"{label}: serial cocok")
    cek(ku.versi == wasit.version.value + 1, f"{label}: versi cocok")
    cek([int(x) for x in
         wasit.signature_algorithm_oid.dotted_string.split(".")]
        == list(ku.algoritma_tanda),
        f"{label}: OID algoritma tanda cocok")
    cek(nama_rata(ku.subjek) == [
        (tuple(int(x) for x in a.oid.dotted_string.split(".")),
         a.value) for a in wasit.subject],
        f"{label}: subjek RDN cocok")
    cek(nama_rata(ku.penerbit) == [
        (tuple(int(x) for x in a.oid.dotted_string.split(".")),
         a.value) for a in wasit.issuer],
        f"{label}: penerbit RDN cocok")
    cek(ku.berlaku_dari == wasit.not_valid_before_utc,
        f"{label}: berlaku-dari cocok")
    cek(ku.berlaku_sampai == wasit.not_valid_after_utc,
        f"{label}: berlaku-sampai cocok")
    kunci = wasit.public_key()
    if isinstance(kunci, rsa.RSAPublicKey):
        angka = kunci.public_numbers()
        cek(ku.kunci_rsa == (angka.n, angka.e),
            f"{label}: kunci RSA (n, e) cocok")
    else:
        angka = kunci.public_numbers()
        cek(angka.curve.name == "secp256r1"
            and ku.kurva_ec == (1, 2, 840, 10045, 3, 1, 7),
            f"{label}: kurva EC cocok")
        cek(ku.titik_ec[0] == 4 and len(ku.titik_ec) == 65,
            f"{label}: titik EC tak-terkompresi 65 byte")
    cek(asn1ku.sandi_ulang(asn1ku.baca(mentah)) == mentah,
        f"{label}: tulis-ulang seluruh sertifikat byte-identik")
    cek(ku.tanda == wasit.signature, f"{label}: byte tanda cocok")

# SAN dan BasicConstraints pada daun EC.
ku = Sertifikat(SERT_EC)
wasit = x509.load_der_x509_certificate(SERT_EC)
san_w = wasit.extensions.get_extension_for_oid(
    ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
dns, ips = ku.san()
cek(dns == san_w.get_values_for_type(x509.DNSName),
    "SAN: nama DNS cocok")
cek(ips == [str(i) for i in
            san_w.get_values_for_type(x509.IPAddress)],
    "SAN: alamat IP cocok")
bc_w = wasit.extensions.get_extension_for_oid(
    ExtensionOID.BASIC_CONSTRAINTS).value
cek(ku.basic_constraints() == (bc_w.ca, bc_w.path_length),
    "BasicConstraints daun cocok")
ca = Sertifikat(SERT_CA)
cek(ca.basic_constraints() == (True, 0), "BasicConstraints CA cocok")
cek(Sertifikat(SERT_RFC8448).basic_constraints() == (False, None),
    "BasicConstraints RFC 8448 (bukan CA) cocok")

print(f"IRISAN 3 LULUS: {lulus} cek")
