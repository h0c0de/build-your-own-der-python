"""ASN.1 DER (ITU-T X.690) dari nol — build 53 seri
build-your-own-x.

DER adalah bentuk kanonik BER: satu nilai punya tepat satu
enkode. Keketatan itu yang membuat tanda tangan digital di
atas struktur ASN.1 mungkin — dan yang membuat parser ini
menolak bentuk non-minimal yang akan diterima parser BER
biasa: panjang tak-terbatas, panjang bentuk-panjang untuk
nilai pendek, dan INTEGER dengan byte bantalan berlebih.

API:
  baca(data) -> Node            (menolak sisa sampah)
  baca_satu(data, offset) -> (Node, offset_baru)
  sandi_ulang(node) -> bytes    (tulis ulang kanonik)
  pembangun: tlv, der_int, der_oid, der_seq, ...
  pengurai nilai: ke_int, ke_oid, ke_bitstring, ke_waktu_*
"""

from datetime import datetime, timedelta, timezone

__all__ = ["GalatDER", "Node", "baca", "baca_satu", "sandi_ulang",
           "tlv", "der_bool", "der_int", "der_oid", "der_null",
           "der_octet", "der_bitstring", "der_utf8", "der_ia5",
           "der_seq", "der_set", "der_konteks",
           "ke_int", "ke_oid", "ke_bitstring", "ke_teks",
           "ke_waktu_utc", "ke_waktu_umum"]

# Tag universal yang di DER wajib primitif / terkonstruksi.
_PRIMITIF_WAJIB = {1, 2, 3, 4, 5, 6, 9, 10, 12, 19, 20, 21, 22,
                   23, 24, 25, 26, 27, 28, 30}
_KONSTRUKSI_WAJIB = {16, 17}


class GalatDER(ValueError):
    """Data melanggar aturan DER."""


class Node:
    __slots__ = ("kelas", "terkonstruksi", "nomor", "isi", "anak",
                 "mentah")

    def __init__(self, kelas, terkonstruksi, nomor, isi=b"",
                 anak=None, mentah=b""):
        self.kelas = kelas            # 0 universal, 1 aplikasi,
        #                               2 konteks, 3 privat
        self.terkonstruksi = terkonstruksi
        self.nomor = nomor
        self.isi = isi                # byte isi (primitif)
        self.anak = anak              # list[Node] (terkonstruksi)
        self.mentah = mentah          # TLV utuh apa adanya

    def __repr__(self):
        if self.terkonstruksi:
            return (f"<Node k{self.kelas} t{self.nomor} "
                    f"[{len(self.anak)} anak]>")
        return (f"<Node k{self.kelas} t{self.nomor} "
                f"{self.isi.hex()}>")

    # Pencari anak universal bernomor tertentu.
    def cari(self, nomor):
        for a in self.anak or []:
            if a.kelas == 0 and a.nomor == nomor:
                return a
        return None


def _baca_panjang(data, pos):
    if pos >= len(data):
        raise GalatDER("panjang hilang")
    b0 = data[pos]
    pos += 1
    if b0 < 0x80:
        return b0, pos
    n = b0 & 0x7F
    if n == 0:
        raise GalatDER("panjang tak-terbatas bukan DER")
    if n > 4 or pos + n > len(data):
        raise GalatDER("panjang bentuk-panjang rusak")
    if data[pos] == 0:
        raise GalatDER("panjang bentuk-panjang tak minimal")
    nilai = int.from_bytes(data[pos:pos + n], "big")
    if nilai < 0x80:
        raise GalatDER("nilai pendek ditulis bentuk-panjang")
    return nilai, pos + n


def baca_satu(data, pos=0):
    awal = pos
    if pos >= len(data):
        raise GalatDER("data habis sebelum tag")
    b0 = data[pos]
    pos += 1
    kelas = b0 >> 6
    terkonstruksi = bool(b0 & 0x20)
    nomor = b0 & 0x1F
    if nomor == 0x1F:
        nomor = 0
        pertama = True
        while True:
            if pos >= len(data):
                raise GalatDER("nomor tag terpotong")
            b = data[pos]
            pos += 1
            if pertama and (b & 0x7F) == 0:
                raise GalatDER("nomor tag tak minimal")
            pertama = False
            nomor = (nomor << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
    panjang, pos = _baca_panjang(data, pos)
    akhir = pos + panjang
    if akhir > len(data):
        raise GalatDER("isi melampaui data yang tersedia")
    isi = data[pos:akhir]
    if kelas == 0:
        if nomor in _PRIMITIF_WAJIB and terkonstruksi:
            raise GalatDER(f"tag universal {nomor} harus primitif")
        if nomor in _KONSTRUKSI_WAJIB and not terkonstruksi:
            raise GalatDER(f"tag universal {nomor} harus "
                           "terkonstruksi")
    if terkonstruksi:
        anak = []
        p = 0
        while p < len(isi):
            node, p = baca_satu(isi, p)
            anak.append(node)
        node = Node(kelas, True, nomor, anak=anak,
                    mentah=data[awal:akhir])
    else:
        node = Node(kelas, False, nomor, isi=isi,
                    mentah=data[awal:akhir])
    return node, akhir


def baca(data):
    node, pos = baca_satu(data, 0)
    if pos != len(data):
        raise GalatDER("sisa sampah sesudah nilai teratas")
    return node


# -- penulisan ------------------------------------------------------

def _tulis_panjang(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tulis_tag(kelas, terkonstruksi, nomor):
    b0 = (kelas << 6) | (0x20 if terkonstruksi else 0)
    if nomor < 0x1F:
        return bytes([b0 | nomor])
    digit = []
    n = nomor
    while True:
        digit.append(n & 0x7F)
        n >>= 7
        if not n:
            break
    keluar = [b0 | 0x1F]
    for i, d in enumerate(reversed(digit)):
        keluar.append(d | (0x80 if i < len(digit) - 1 else 0))
    return bytes(keluar)


def tlv(kelas, terkonstruksi, nomor, isi):
    return (_tulis_tag(kelas, terkonstruksi, nomor)
            + _tulis_panjang(len(isi)) + isi)


def sandi_ulang(node):
    """Tulis ulang Node persis secara kanonik; untuk data DER
    yang sah hasilnya harus byte-identik dengan aslinya."""
    if node.terkonstruksi:
        isi = b"".join(sandi_ulang(a) for a in node.anak)
    else:
        isi = node.isi
    return tlv(node.kelas, node.terkonstruksi, node.nomor, isi)


def der_bool(v):
    return tlv(0, False, 1, b"\xff" if v else b"\x00")


def der_int(n):
    if n == 0:
        isi = b"\x00"
    else:
        lebar = 1
        while True:
            try:
                isi = n.to_bytes(lebar, "big", signed=True)
                break
            except OverflowError:
                lebar += 1
    return tlv(0, False, 2, isi)


def der_null():
    return tlv(0, False, 5, b"")


def der_octet(data):
    return tlv(0, False, 4, data)


def der_bitstring(data, tak_terpakai=0):
    return tlv(0, False, 3, bytes([tak_terpakai]) + data)


def _isi_oid(arka):
    if len(arka) < 2 or arka[0] > 2 or (arka[0] < 2 and arka[1] > 39):
        raise GalatDER("dua arka pertama OID tidak sah")
    sub = [40 * arka[0] + arka[1]] + list(arka[2:])
    keluar = bytearray()
    for s in sub:
        digit = [s & 0x7F]
        s >>= 7
        while s:
            digit.append(0x80 | (s & 0x7F))
            s >>= 7
        keluar.extend(reversed(digit))
    return bytes(keluar)


def der_oid(arka):
    return tlv(0, False, 6, _isi_oid(arka))


def der_utf8(teks):
    return tlv(0, False, 12, teks.encode("utf-8"))


def der_ia5(teks):
    return tlv(0, False, 22, teks.encode("ascii"))


def der_seq(*anak_der):
    return tlv(0, True, 16, b"".join(anak_der))


def der_set(*anak_der):
    # DER: anggota SET diurutkan menurut enkodanya.
    return tlv(0, True, 17, b"".join(sorted(anak_der)))


def der_konteks(nomor, isi, terkonstruksi=True):
    return tlv(2, terkonstruksi, nomor, isi)


# -- pengurai nilai ---------------------------------------------------

def _cek_universal(node, nomor):
    if node.kelas != 0 or node.nomor != nomor:
        raise GalatDER(f"bukan tag universal {nomor}")


def ke_int(node):
    _cek_universal(node, 2)
    isi = node.isi
    if not isi:
        raise GalatDER("INTEGER kosong")
    if len(isi) > 1:
        if isi[0] == 0x00 and not (isi[1] & 0x80):
            raise GalatDER("INTEGER tak minimal (bantalan 00)")
        if isi[0] == 0xFF and (isi[1] & 0x80):
            raise GalatDER("INTEGER tak minimal (bantalan FF)")
    return int.from_bytes(isi, "big", signed=True)


def ke_oid(node):
    _cek_universal(node, 6)
    isi = node.isi
    if not isi:
        raise GalatDER("OID kosong")
    sub = []
    i = 0
    while i < len(isi):
        if isi[i] == 0x80:
            raise GalatDER("subpengenal OID tak minimal")
        v = 0
        while True:
            b = isi[i]
            i += 1
            v = (v << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
            if i >= len(isi):
                raise GalatDER("subpengenal OID terpotong")
        sub.append(v)
    s = sub[0]
    if s < 40:
        kepala = (0, s)
    elif s < 80:
        kepala = (1, s - 40)
    else:
        kepala = (2, s - 80)
    return kepala + tuple(sub[1:])


def ke_bitstring(node):
    _cek_universal(node, 3)
    if not node.isi:
        raise GalatDER("BIT STRING kosong")
    tak = node.isi[0]
    if tak > 7 or (tak and len(node.isi) == 1):
        raise GalatDER("jumlah bit tak terpakai tidak sah")
    return tak, node.isi[1:]


def ke_teks(node):
    """String universal umum -> str (BMP = UTF-16BE, Teletex
    didekati latin-1 seperti kebanyakan perangkat lunak)."""
    isi = node.isi
    if node.nomor == 30:
        return isi.decode("utf-16-be")
    if node.nomor in (12, 26):
        return isi.decode("utf-8")
    return isi.decode("latin-1")


def _urai_waktu(isi, lebar_tahun, tahun_penuh):
    s = isi.decode("ascii")
    if s.endswith("Z"):
        badan, zona = s[:-1], timezone.utc
    else:
        for tanda in ("+", "-"):
            if tanda in s:
                badan, geser = s.split(tanda, 1)
                jam = int(geser[:2]) + int(geser[2:]) / 60
                if tanda == "-":
                    jam = -jam
                zona = timezone(timedelta(hours=jam))
                break
        else:
            raise GalatDER("zona waktu hilang")
    if "." in badan:
        badan = badan.split(".")[0]
    tahun = tahun_penuh(int(badan[:lebar_tahun]))
    sisa = badan[lebar_tahun:]
    bulan, hari = int(sisa[:2]), int(sisa[2:4])
    jam, menit = int(sisa[4:6]), int(sisa[6:8])
    detik = int(sisa[8:10]) if len(sisa) >= 10 else 0
    return datetime(tahun, bulan, hari, jam, menit, detik,
                    tzinfo=zona).astimezone(timezone.utc)


def ke_waktu_utc(node):
    """UTCTime: jendela RFC 5280 — YY 00-49 = 20YY, 50-99 = 19YY."""
    _cek_universal(node, 23)
    return _urai_waktu(
        node.isi, 2, lambda yy: 2000 + yy if yy < 50 else 1900 + yy)


def ke_waktu_umum(node):
    _cek_universal(node, 24)
    return _urai_waktu(node.isi, 4, lambda y: y)
