"""Encrypts message.txt with the key stored in the vault."""


def vigenere_encrypt(plaintext, key):
    out, i = [], 0
    for c in plaintext:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            shift = ord(key[i % len(key)].lower()) - 97
            out.append(chr((ord(c) - base + shift) % 26 + base))
            i += 1
        else:
            out.append(c)
    return "".join(out)


if __name__ == "__main__":
    key = open("key.txt").read().split(":")[1].strip()
    print(vigenere_encrypt(open("message.txt").read(), key))
