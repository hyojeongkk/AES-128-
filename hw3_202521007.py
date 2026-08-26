import AES_module as aes

K = '2b7e151628aed2a6abf7158809cf4f3c'

R_CON = [
    0x00,
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1b, 0x36
]


def rot_word(word):
    return word[1:] + word[:1]


def sub_word(word):
    result = []
    for b in word:
        hx = format(b, '02x')
        result.append(int(aes.sub1byte(hx), 16))
    return result


def xor_word(a, b):
    return [x ^ y for x, y in zip(a, b)]


def key_expansion(key_hex):
    key_bytes = list(bytes.fromhex(key_hex))

    Nk = 4
    Nb = 4
    Nr = 10

    words = []
    for i in range(Nk):
        words.append(key_bytes[4 * i:4 * (i + 1)])

    for i in range(Nk, Nb * (Nr + 1)):
        temp = words[i - 1][:]

        if i % Nk == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= R_CON[i // Nk]

        words.append(xor_word(words[i - Nk], temp))

    round_keys = []
    for r in range(Nr + 1):
        round_key = []
        for c in range(Nb):
            round_key += words[4 * r + c]
        round_keys.append(bytes(round_key).hex())

    return round_keys


round_keys = key_expansion(K)
print(round_keys[10])
