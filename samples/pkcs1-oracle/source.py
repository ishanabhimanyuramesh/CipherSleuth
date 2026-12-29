from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.number import long_to_bytes as l2b
from data import R

class Verifier:
    def __init__(self):
        self.key = RSA.import_key(open('privkey.pem', 'rb').read())
        self.cipher = PKCS1_v1_5.new(self.key)

    def verify(self, c):
        c = b'\x00' * (self.key.n.bit_length() // 8 - len(c)) + c
        sentinel = get_random_bytes(self.key.n.bit_length() // 8)
        return int(self.cipher.decrypt(c, sentinel) != sentinel)

    def encrypt(self, m):
        return self.cipher.encrypt(m)

ver = Verifier()
enc_flag = ver.encrypt(open('flag.txt', 'rb').read()).hex()
assert all(ver.verify(l2b(pow(r, ver.key.e, ver.key.n) * int(enc_flag, 16) % ver.key.n)) for r in R)
