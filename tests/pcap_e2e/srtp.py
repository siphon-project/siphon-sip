"""SDES-SRTP for the pcap e2e rig: AES_CM_128_HMAC_SHA1_80 (RFC 3711), standard library only.

The rig runs `python3 -I` with no third-party packages, and stdlib has no AES, so AES-128 is
written out here (FIPS-197). `selftest()` pins every layer to an outside reference: the FIPS-197
appendix C.1 block, the RFC 3711 B.2 AES-CM keystream and B.3 key-derivation vectors, and
`openssl enc -aes-128-ctr` over a multi-block keystream. A shared encode/decode bug cannot pass
those, which a protect/unprotect round trip alone would not catch.

Scope: what the rig needs. One master key per direction, key derivation rate 0, no MKI, 80-bit
tag; SRTP (RFC 3711 section 3) and SRTCP (section 3.4, E flag set).
"""
import base64
import hashlib
import hmac
import struct
import subprocess

SUITE = "AES_CM_128_HMAC_SHA1_80"
TAG_LEN = 10


# ------------------------------------------------------------------ AES-128 (FIPS-197)

def _xtime(value):
    value <<= 1
    return (value ^ 0x11B) & 0xFF if value & 0x100 else value


def _gf_multiply(a, b):
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = _xtime(a)
        b >>= 1
    return product


def _sbox():
    """FIPS-197 5.1.1: multiplicative inverse in GF(2^8) (a^254), then the affine map."""
    box = []
    for value in range(256):
        inverse, power, exponent = 1, value, 254
        while exponent:
            if exponent & 1:
                inverse = _gf_multiply(inverse, power)
            power = _gf_multiply(power, power)
            exponent >>= 1
        if value == 0:
            inverse = 0
        rotated = inverse
        for shift in (1, 2, 3, 4):
            rotated ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        box.append(rotated ^ 0x63)
    return box


SBOX = _sbox()
# encryption T-tables: one column of MixColumns(SubBytes(x)) per byte position
_T0 = [(_xtime(s) << 24) | (s << 16) | (s << 8) | (_xtime(s) ^ s) for s in SBOX]
_T1 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _T0]
_T2 = [((t >> 16) | (t << 16)) & 0xFFFFFFFF for t in _T0]
_T3 = [((t >> 24) | (t << 8)) & 0xFFFFFFFF for t in _T0]


class Aes128:
    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("AES-128 needs a 16-byte key")
        words = list(struct.unpack(">4I", key))
        rcon = 1
        for index in range(4, 44):
            temp = words[index - 1]
            if index % 4 == 0:
                temp = ((temp << 8) | (temp >> 24)) & 0xFFFFFFFF
                temp = (SBOX[temp >> 24] << 24) | (SBOX[(temp >> 16) & 0xFF] << 16) | \
                       (SBOX[(temp >> 8) & 0xFF] << 8) | SBOX[temp & 0xFF]
                temp ^= rcon << 24
                rcon = _xtime(rcon)
            words.append(words[index - 4] ^ temp)
        self.round_keys = words

    def encrypt_block(self, block):
        rk = self.round_keys
        s0, s1, s2, s3 = struct.unpack(">4I", block)
        s0 ^= rk[0]
        s1 ^= rk[1]
        s2 ^= rk[2]
        s3 ^= rk[3]
        for r in range(1, 10):
            k = 4 * r
            t0 = _T0[s0 >> 24] ^ _T1[(s1 >> 16) & 0xFF] ^ _T2[(s2 >> 8) & 0xFF] ^ _T3[s3 & 0xFF] ^ rk[k]
            t1 = _T0[s1 >> 24] ^ _T1[(s2 >> 16) & 0xFF] ^ _T2[(s3 >> 8) & 0xFF] ^ _T3[s0 & 0xFF] ^ rk[k + 1]
            t2 = _T0[s2 >> 24] ^ _T1[(s3 >> 16) & 0xFF] ^ _T2[(s0 >> 8) & 0xFF] ^ _T3[s1 & 0xFF] ^ rk[k + 2]
            t3 = _T0[s3 >> 24] ^ _T1[(s0 >> 16) & 0xFF] ^ _T2[(s1 >> 8) & 0xFF] ^ _T3[s2 & 0xFF] ^ rk[k + 3]
            s0, s1, s2, s3 = t0, t1, t2, t3
        out = []
        for a, b, c, d, k in ((s0, s1, s2, s3, rk[40]), (s1, s2, s3, s0, rk[41]),
                              (s2, s3, s0, s1, rk[42]), (s3, s0, s1, s2, rk[43])):
            word = (SBOX[a >> 24] << 24) | (SBOX[(b >> 16) & 0xFF] << 16) | (SBOX[(c >> 8) & 0xFF] << 8) | SBOX[d & 0xFF]
            out.append(word ^ k)
        return struct.pack(">4I", *out)


def aes_cm_keystream(cipher, iv, length):
    """AES counter mode (RFC 3711 section 4.1.1): block j encrypts IV + j (mod 2^128)."""
    start = int.from_bytes(iv, "big")
    blocks = (length + 15) // 16
    stream = b"".join(cipher.encrypt_block(((start + j) % (1 << 128)).to_bytes(16, "big")) for j in range(blocks))
    return stream[:length]


def _xor(data, stream):
    return bytes(a ^ b for a, b in zip(data, stream))


# ------------------------------------------------------------------ key derivation (RFC 3711 4.3)

def derive(master_key, master_salt, label, length):
    """kdr = 0: x = label (at octet 7 of the 14-octet salt) XOR master_salt, IV = x * 2^16."""
    key_id = bytes(7) + bytes([label]) + bytes(6)
    x = _xor(master_salt, key_id)
    return aes_cm_keystream(Aes128(master_key), x + b"\x00\x00", length)


class Context:
    """One direction's session keys: SRTP labels 0/1/2, SRTCP labels 3/4/5."""

    def __init__(self, master_key, master_salt):
        if len(master_key) != 16 or len(master_salt) != 14:
            raise ValueError("AES_CM_128_HMAC_SHA1_80 needs a 16-byte key and a 14-byte salt")
        self.master_key, self.master_salt = master_key, master_salt
        self.rtp_cipher = Aes128(derive(master_key, master_salt, 0, 16))
        self.rtp_auth = derive(master_key, master_salt, 1, 20)
        self.rtp_salt = derive(master_key, master_salt, 2, 14)
        self.rtcp_cipher = Aes128(derive(master_key, master_salt, 3, 16))
        self.rtcp_auth = derive(master_key, master_salt, 4, 20)
        self.rtcp_salt = derive(master_key, master_salt, 5, 14)
        self.roc = {}        # ssrc -> rollover counter (sender side)
        self.last_seq = {}   # ssrc -> last sequence number seen (sender side)
        self.rtcp_index = {}  # ssrc -> next SRTCP index

    @classmethod
    def from_inline(cls, inline):
        raw = base64.b64decode(inline)
        return cls(raw[:16], raw[16:30])

    def inline(self):
        return base64.b64encode(self.master_key + self.master_salt).decode()

    def crypto_attribute(self, tag=1):
        return f"a=crypto:{tag} {SUITE} inline:{self.inline()}"

    @staticmethod
    def _iv(session_salt, ssrc, index):
        value = (int.from_bytes(session_salt, "big") << 16) ^ (ssrc << 64) ^ (index << 16)
        return value.to_bytes(16, "big")

    # -------------------------------------------------------------- SRTP

    def _index_for_send(self, ssrc, seq):
        roc = self.roc.get(ssrc, 0)
        last = self.last_seq.get(ssrc)
        if last is not None and seq < last and last - seq > 0x8000:
            roc = (roc + 1) & 0xFFFFFFFF
        self.roc[ssrc], self.last_seq[ssrc] = roc, seq
        return roc

    def protect(self, packet):
        header_len = rtp_header_length(packet)
        seq = struct.unpack(">H", packet[2:4])[0]
        ssrc = struct.unpack(">I", packet[8:12])[0]
        roc = self._index_for_send(ssrc, seq)
        index = (roc << 16) | seq
        payload = packet[header_len:]
        encrypted = packet[:header_len] + _xor(payload, aes_cm_keystream(self.rtp_cipher, self._iv(self.rtp_salt, ssrc, index), len(payload)))
        tag = hmac.new(self.rtp_auth, encrypted + struct.pack(">I", roc), hashlib.sha1).digest()[:TAG_LEN]
        return encrypted + tag

    def unprotect(self, packet, roc=0):
        """Verify the tag, then decrypt. Raises ValueError on a bad tag."""
        body, tag = packet[:-TAG_LEN], packet[-TAG_LEN:]
        expected = hmac.new(self.rtp_auth, body + struct.pack(">I", roc), hashlib.sha1).digest()[:TAG_LEN]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("SRTP authentication tag mismatch")
        header_len = rtp_header_length(body)
        seq = struct.unpack(">H", body[2:4])[0]
        ssrc = struct.unpack(">I", body[8:12])[0]
        index = (roc << 16) | seq
        payload = body[header_len:]
        return body[:header_len] + _xor(payload, aes_cm_keystream(self.rtp_cipher, self._iv(self.rtp_salt, ssrc, index), len(payload)))

    # -------------------------------------------------------------- SRTCP (E = 1)

    def protect_rtcp(self, packet):
        ssrc = struct.unpack(">I", packet[4:8])[0]
        index = self.rtcp_index.get(ssrc, 0)
        self.rtcp_index[ssrc] = (index + 1) & 0x7FFFFFFF
        body = packet[8:]
        encrypted = packet[:8] + _xor(body, aes_cm_keystream(self.rtcp_cipher, self._iv(self.rtcp_salt, ssrc, index), len(body)))
        authenticated = encrypted + struct.pack(">I", 0x80000000 | index)
        return authenticated + hmac.new(self.rtcp_auth, authenticated, hashlib.sha1).digest()[:TAG_LEN]

    def unprotect_rtcp(self, packet):
        authenticated, tag = packet[:-TAG_LEN], packet[-TAG_LEN:]
        expected = hmac.new(self.rtcp_auth, authenticated, hashlib.sha1).digest()[:TAG_LEN]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("SRTCP authentication tag mismatch")
        word = struct.unpack(">I", authenticated[-4:])[0]
        encrypted, index = authenticated[:-4], word & 0x7FFFFFFF
        if not word & 0x80000000:
            return encrypted
        ssrc = struct.unpack(">I", encrypted[4:8])[0]
        body = encrypted[8:]
        return encrypted[:8] + _xor(body, aes_cm_keystream(self.rtcp_cipher, self._iv(self.rtcp_salt, ssrc, index), len(body)))


def rtp_header_length(packet):
    """Fixed header + CSRC list + header extension (RFC 3550 5.1 and 5.3.1): SRTP leaves all of it clear."""
    length = 12 + 4 * (packet[0] & 0x0F)
    if packet[0] & 0x10:
        words = struct.unpack(">H", packet[length + 2:length + 4])[0]
        length += 4 + 4 * words
    return length


def is_rtcp(packet):
    """RFC 5761 section 4: PT 192-223 in the second octet is RTCP."""
    return len(packet) >= 2 and 192 <= packet[1] <= 223


def parse_crypto(sdp):
    """The first AES_CM_128_HMAC_SHA1_80 a=crypto inline key in an SDP, or None."""
    for line in sdp.replace("\r\n", "\n").split("\n"):
        if line.startswith("a=crypto:") and SUITE in line and "inline:" in line:
            inline = line.split("inline:", 1)[1].split("|")[0].split()[0]
            return Context.from_inline(inline)
    return None


# ------------------------------------------------------------------ known answers

def selftest():
    """Every layer against an outside reference. Returns a list of failures (empty when all hold)."""
    failures = []

    def expect(name, got, want):
        if got != want:
            failures.append(f"{name}: got {got.hex()} want {want.hex()}")

    # FIPS-197 appendix C.1
    expect("FIPS-197 C.1 AES-128", Aes128(bytes(range(16))).encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff")),
           bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"))
    # RFC 3711 B.2 AES-CM keystream, first three blocks and the last three
    key = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
    offset = bytes.fromhex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000")
    cipher = Aes128(key)
    expect("RFC 3711 B.2 blocks 0-2", aes_cm_keystream(cipher, offset, 48), bytes.fromhex(
        "E03EAD0935C95E80E166B16DD92B4EB4" "D23513162B02D0F72A43A2FE4A5F97AB" "41E95B3BB0A2E8DD477901E4FCA894C0"))
    tail_iv = bytes.fromhex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF")
    expect("RFC 3711 B.2 blocks FEFF-FF01", aes_cm_keystream(cipher, tail_iv, 48), bytes.fromhex(
        "EC8CDF7398607CB0F2D21675EA9EA1E4" "362B7C3C6773516318A077D7FC5073AE" "6A2CC3787889374FBEB4C81B17BA6C44"))
    # RFC 3711 B.3 key derivation
    master_key = bytes.fromhex("E1F97A0D3E018BE0D64FA32C06DE4139")
    master_salt = bytes.fromhex("0EC675AD498AFEEBB6960B3AABE6")
    expect("RFC 3711 B.3 cipher key", derive(master_key, master_salt, 0, 16), bytes.fromhex("C61E7A93744F39EE10734AFE3FF7A087"))
    expect("RFC 3711 B.3 cipher salt", derive(master_key, master_salt, 2, 14), bytes.fromhex("30CBBC08863D8C85D49DB34A9AE1"))
    expect("RFC 3711 B.3 auth key", derive(master_key, master_salt, 1, 48), bytes.fromhex(
        "CEBE321F6FF7716B6FD4AB49AF256A15" "6D38BAA48F0A0ACF3C34E2359E6CDBCE" "E049646C43D9327AD175578EF7227098"))
    # an independent AES-CTR: OpenSSL, over a counter that carries across 64 bits
    iv = bytes.fromhex("0123456789abcdefffffffffffffffff")
    plain = bytes(range(256)) * 2
    try:
        result = subprocess.run(["openssl", "enc", "-aes-128-ctr", "-K", key.hex(), "-iv", iv.hex(), "-nosalt"],
                                input=plain, capture_output=True, check=True)
        expect("AES-CTR vs openssl enc -aes-128-ctr", _xor(plain, aes_cm_keystream(cipher, iv, len(plain))), result.stdout)
    except (OSError, subprocess.CalledProcessError) as error:
        failures.append(f"openssl cross-check could not run: {error!r}")
    # the HMAC-SHA1-80 tag is over the authenticated portion plus ROC (RFC 3711 4.2): recompute by hand
    context = Context(master_key, master_salt)
    packet = bytes.fromhex("80000001000000a0deadbeef") + b"payload!"
    protected = context.protect(packet)
    want_tag = hmac.new(derive(master_key, master_salt, 1, 20), protected[:-TAG_LEN] + bytes(4), hashlib.sha1).digest()[:TAG_LEN]
    expect("SRTP tag = HMAC-SHA1(k_a, packet || ROC)[:10]", protected[-TAG_LEN:], want_tag)
    expect("SRTP header left clear", protected[:12], packet[:12])
    expect("SRTP unprotect", Context(master_key, master_salt).unprotect(protected), packet)
    report = bytes.fromhex("80c80006deadbeef") + bytes(20)
    expect("SRTCP unprotect", Context(master_key, master_salt).unprotect_rtcp(context.protect_rtcp(report)), report)
    return failures


if __name__ == "__main__":
    problems = selftest()
    print("\n".join(problems) if problems else "srtp selftest: all known answers hold")
    raise SystemExit(1 if problems else 0)
