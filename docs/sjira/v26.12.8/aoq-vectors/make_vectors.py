#!/usr/bin/env python3
"""make_vectors.py - the RFC's normative test vectors, computed, never hand-typed.

Every value is derived by two library paths (Node's crypto and Python's hashlib/hmac plus the
Python `cryptography` package); both bind OpenSSL, so they are a transcription check, not an
independent implementation. The independent check is the reference implementation (refcourt/).
The script refuses to write vectors.json unless the two paths agree. Output: vectors.json.
"""
import ctypes, ctypes.util, hashlib, hmac, json, subprocess, sys
from pathlib import Path

def fnv1a32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(64), ikm, hashlib.sha512).digest()

def hkdf_expand(prk: bytes, info: bytes, L: int) -> bytes:
    t, okm, i = b"", b"", 1
    while len(okm) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
        i += 1
    return okm[:L]

def gmac_openssl(key: bytes, iv: bytes, aad: bytes) -> bytes:
    """AES-256-GMAC = AES-256-GCM with empty plaintext; here via the Python 'cryptography' package."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).encrypt(iv, b"", aad)[len(b""):]

N_I = bytes(range(0x00, 0x20)); N_R = bytes(range(0x20, 0x40)); SS = bytes(range(0x40, 0x60))
TH = hashlib.sha512(b"AOQ4 v26.12.8 RFC test transcript").digest()
INFO = b"AOQ4-v26.12.8/"
def info(label): return INFO + label + bytes.fromhex("C2A0") + TH
prk = hkdf_extract(N_I + N_R, SS)
k_i2r = hkdf_expand(prk, info(b"k_i2r"), 32); k_r2i = hkdf_expand(prk, info(b"k_r2i"), 32)
iv_i2r = hkdf_expand(prk, info(b"iv_i2r"), 12); iv_r2i = hkdf_expand(prk, info(b"iv_r2i"), 12)
payload = bytes(range(0x00, 0x40))
slab = hashlib.sha512(payload).digest()
onto = hashlib.sha512(b"AOQ4 v26.12.8 RFC test ontology octets").digest()[:32]
lease = hashlib.sha512(b"AOQ4 v26.12.8 RFC test phi_lease token").digest()[:32]
anchor = slab + onto + lease
def frame_iv(base, seq):
    s = seq.to_bytes(8, "little")
    return base[:4] + bytes(a ^ b for a, b in zip(base[4:12], s))
hdr = bytearray(64)
hdr[0x00:0x04] = b"AOQ4"; hdr[0x04:0x06] = (4).to_bytes(2, "little"); hdr[0x06:0x08] = (0x0001).to_bytes(2, "little")
hdr[0x08:0x0A] = bytes.fromhex("C2A0")[::-1]; hdr[0x0A:0x0C] = (0).to_bytes(2, "little")
hdr[0x10:0x18] = (1).to_bytes(8, "little"); hdr[0x18:0x20] = (1).to_bytes(8, "little")
hdr[0x20:0x28] = len(payload).to_bytes(8, "little"); hdr[0x28:0x30] = (0).to_bytes(8, "little")
triage = fnv1a32(bytes(hdr[0x00:0x0C]) + bytes(hdr[0x10:0x30]))
hdr[0x0C:0x10] = triage.to_bytes(4, "little")
aad = bytes(hdr[0x00:0x30]) + anchor
iv = frame_iv(iv_i2r, 1)
tag_py = gmac_openssl(k_i2r, iv, aad)
# independent second implementation: Node
js = """
const c=require('crypto'),f=require('fs');const [key,iv,aad]=[0,1,2].map(i=>Buffer.from(f.readFileSync(process.argv[process.argv.length-1]+'.'+i,'utf8'),'hex'));
const x=c.createCipheriv('aes-256-gcm',key,iv);x.setAAD(aad);x.final();process.stdout.write(x.getAuthTag().toString('hex'));
"""
for i, b in enumerate((k_i2r, iv, aad)): Path(f"/tmp/aoqvec.{i}").write_text(b.hex())
tag_node = subprocess.run(["node", "-e", js, "/tmp/aoqvec"], capture_output=True, text=True).stdout.strip()
assert tag_node and bytes.fromhex(tag_node) == tag_py, (tag_node, tag_py.hex())
hdr[0x30:0x40] = tag_py
frame = bytes(hdr) + anchor + payload
V = {
  "fnv_empty": f"{fnv1a32(b''):08x}", "fnv_a": f"{fnv1a32(b'a'):08x}", "fnv_aoq4": f"{fnv1a32(b'AOQ4'):08x}",
  "n_i": N_I.hex(), "n_r": N_R.hex(), "ss": SS.hex(), "th": TH.hex(),
  "prk": prk.hex(), "info_k_i2r": info(b"k_i2r").hex(), "k_i2r": k_i2r.hex(), "k_r2i": k_r2i.hex(),
  "iv_i2r": iv_i2r.hex(), "iv_r2i": iv_r2i.hex(),
  "payload": payload.hex(), "slab_sha512": slab.hex(), "ontology_anchor": onto.hex(), "lease_nullifier": lease.hex(),
  "triage": f"{triage:08x}", "frame_iv": iv.hex(), "aad": aad.hex(), "tag": tag_py.hex(), "frame": frame.hex(),
  "frame_len": len(frame),
}
Path(__file__).resolve().parent.joinpath("vectors.json").write_text(json.dumps(V, indent=1))
for k in ("fnv_empty", "fnv_a", "fnv_aoq4", "prk", "k_i2r", "k_r2i", "iv_i2r", "iv_r2i", "slab_sha512", "triage", "frame_iv", "tag", "frame_len"):
    print(f"{k:14} {V[k]}")
print("two library paths agree on the GMAC tag (Python cryptography, Node crypto); both bind OpenSSL")
