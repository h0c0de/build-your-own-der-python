"""Parser sertifikat X.509 (RFC 5280) di atas DER build 53.

Membaca struktur Certificate -> TBSCertificate lengkap:
versi, nomor seri, algoritma, penerbit, masa berlaku,
subjek, kunci publik (RSA dibedah menjadi (n, e); EC menjadi
kurva + titik), dan ekstensi termasuk SAN dan BasicConstraints.
Tidak memverifikasi tanda tangan — itu pekerjaan kriptografi,
bukan parser (verifikasi dibuktikan terpisah di build 44/50).
"""

import ipaddress

import asn1ku
from asn1ku import GalatDER, ke_bitstring, ke_int, ke_oid, ke_teks

OID_SAN = (2, 5, 29, 17)
OID_BC = (2, 5, 29, 19)
OID_KU = (2, 5, 29, 15)
OID_RSA = (1, 2, 840, 113549, 1, 1, 1)
OID_EC = (1, 2, 840, 10045, 2, 1)


def _nama(node_seq):
    """Name (RDNSequence) -> list[list[(oid, nilai_str)]]."""
    hasil = []
    for rdn in node_seq.anak:
        pasangan = []
        for atv in rdn.anak:
            oid = ke_oid(atv.anak[0])
            pasangan.append((oid, ke_teks(atv.anak[1])))
        hasil.append(pasangan)
    return hasil


def _waktu(node):
    if node.nomor == 23:
        return asn1ku.ke_waktu_utc(node)
    return asn1ku.ke_waktu_umum(node)


class Sertifikat:
    def __init__(self, mentah):
        self.mentah = mentah
        akar = asn1ku.baca(mentah)
        if akar.kelas != 0 or akar.nomor != 16 or len(akar.anak) != 3:
            raise GalatDER("bukan Certificate SEQUENCE")
        self.tbs, alg_luar, bit_tanda = akar.anak
        self.algoritma_tanda = ke_oid(alg_luar.anak[0])
        _, self.tanda = ke_bitstring(bit_tanda)

        anak = self.tbs.anak
        i = 0
        self.versi = 1
        if anak[0].kelas == 2 and anak[0].nomor == 0:
            self.versi = ke_int(anak[0].anak[0]) + 1
            i = 1
        self.serial = ke_int(anak[i]); i += 1
        alg_tbs = ke_oid(anak[i].anak[0]); i += 1
        if alg_tbs != self.algoritma_tanda:
            raise GalatDER("algoritma di TBS dan luar berbeda")
        self.penerbit = _nama(anak[i]); i += 1
        masa = anak[i]; i += 1
        self.berlaku_dari = _waktu(masa.anak[0])
        self.berlaku_sampai = _waktu(masa.anak[1])
        self.subjek = _nama(anak[i]); i += 1

        spki = anak[i]; i += 1
        self.spki_algoritma = ke_oid(spki.anak[0].anak[0])
        self.spki_parameter = (spki.anak[0].anak[1]
                               if len(spki.anak[0].anak) > 1
                               else None)
        _, bit_kunci = ke_bitstring(spki.anak[1])
        self.kunci_rsa = None
        self.kurva_ec = None
        self.titik_ec = None
        if self.spki_algoritma == OID_RSA:
            seq = asn1ku.baca(bit_kunci)
            self.kunci_rsa = (ke_int(seq.anak[0]),
                              ke_int(seq.anak[1]))
        elif self.spki_algoritma == OID_EC:
            self.kurva_ec = ke_oid(self.spki_parameter)
            self.titik_ec = bit_kunci

        self.ekstensi = {}
        for sisa in anak[i:]:
            if sisa.kelas == 2 and sisa.nomor == 3:
                seq_ekst = sisa.anak[0]
                for e in seq_ekst.anak:
                    oid = ke_oid(e.anak[0])
                    kritis = False
                    nilai_node = e.anak[1]
                    if len(e.anak) == 3:
                        kritis = e.anak[1].isi == b"\xff"
                        nilai_node = e.anak[2]
                    nilai = asn1ku.baca(nilai_node.isi)
                    self.ekstensi[oid] = (kritis, nilai)

    # -- ekstensi yang sering ditanya ------------------------------
    def san(self):
        """-> (daftar DNS, daftar IP) dari SubjectAltName."""
        if OID_SAN not in self.ekstensi:
            return [], []
        _, nilai = self.ekstensi[OID_SAN]
        dns, ips = [], []
        for gn in nilai.anak:
            if gn.kelas == 2 and gn.nomor == 2:
                dns.append(gn.isi.decode("ascii"))
            elif gn.kelas == 2 and gn.nomor == 7:
                ips.append(str(ipaddress.ip_address(gn.isi)))
        return dns, ips

    def basic_constraints(self):
        """-> (ca: bool, pathlen: int | None) atau None."""
        if OID_BC not in self.ekstensi:
            return None
        _, nilai = self.ekstensi[OID_BC]
        ca, pathlen = False, None
        for a in nilai.anak:
            if a.nomor == 1:
                ca = a.isi == b"\xff"
            elif a.nomor == 2:
                pathlen = ke_int(a)
        return ca, pathlen
