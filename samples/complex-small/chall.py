import random
from Crypto.Util.number import bytes_to_long, getPrime, isPrime

FLAG = b"crypto{????????????????}"

def get_complex_prime():
    D = 427
    while True:
        s = random.randint(2 ** 179, 2 ** 180 - 1)
        tmp = D * s ** 2 + 1
        if tmp % 4 == 0 and isPrime((tmp // 4)):
            return tmp // 4

p = get_complex_prime()
q = getPrime(361)
n = p * q
e = 0x10001
c = pow(bytes_to_long(FLAG), e, n)
