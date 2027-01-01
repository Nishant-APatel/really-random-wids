import random
from math import gcd
from pathlib import Path

import matplotlib.pyplot as plt
folder = Path("/content/drive/MyDrive")
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
# Typical English letter frequencies (%), A to Z
ENGLISH_FREQ = [8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41,
                6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07]


# START OF HELPER FUNCTIONS (no need to edit)

def to_nums(text):
    # Converts a string to letter equivalents and ignores all characters that are not letters.
    return [ord(ch) - ord("A") for ch in text.upper() if ch.isalpha()]


def to_text(nums):
    # The reverse of the function above.
    return "".join(ALPHABET[n % 26] for n in nums)


def split_columns(text, d):
    # Splits text into d columns.
    return [text[j::d] for j in range(d)]

def read_ints(path):
    # One integer per line.
    return [int(tok) for tok in Path(path).read_text().split()]

# END OF HELPER FUNCTIONS


# 2.1 -- Vigenère encryption

def vigenere_encrypt(message, key):


    message_nums = to_nums(message)
    key_nums = to_nums(key)
    encrypted_nums = []
    for i in range(len(message_nums)):
        encrypted_nums.append((message_nums[i] + key_nums[i % len(key_nums)]) % 26)
    return to_text(encrypted_nums)

def vigenere_decrypt(ciphertext, key):


    ciphertext_nums = to_nums(ciphertext)
    key_nums = to_nums(key)
    decrypted_nums = []
    for i in range(len(ciphertext_nums)):
        decrypted_nums.append((ciphertext_nums[i] - key_nums[i % len(key_nums)]) % 26)
    return to_text(decrypted_nums)


# 2.2 -- Breaking Vigenère using index of coincidence

def index_of_coincidence(text):


    text_nums = to_nums(text)
    n = len(text_nums)
    IC=0
    freq = [0] * 26
    for i in range(n):
        freq[text_nums[i]] += 1
    for i in range(26):
        IC += (freq[i] * (freq[i] - 1))
    IC = IC / (n * (n - 1))
    return IC
def average_ic(ciphertext, d):


    columns = split_columns(ciphertext, d)
    ICs = []
    for column in columns:
        ICs.append(index_of_coincidence(column))
    return sum(ICs) / len(ICs)
def guess_key_length(ciphertext, max_d=20):

    scores = {d: average_ic(ciphertext, d) for d in range(1, max_d + 1)}
    best = max(scores.values())
    return min(d for d in scores if scores[d] >= 0.9 * best)

def break_shift_cipher(column):
    nums = to_nums(column)
    n = len(nums)

    def chi_squared(shift):
        freq = [0] * 26
        for x in nums:
            freq[(x - shift) % 26] += 1
        return sum((freq[i] - n * p / 100) ** 2 / (n * p / 100)
                   for i, p in enumerate(ENGLISH_FREQ))

    return min(range(26), key=chi_squared)
def break_vigenere(ciphertext):
        d = guess_key_length(ciphertext)
        key = to_text(break_shift_cipher(col) for col in split_columns(ciphertext, d))
        return key, vigenere_decrypt(ciphertext, key)
text = (folder / "vc" / "vcipher1.txt").read_text()
key, message = break_vigenere(text)
(folder / "vigenere_cipher_decrpt1.txt").write_text(message)
print("Key 1:", key)


text = (folder / "vc" / "vcipher2.txt").read_text()
key, message = break_vigenere(text)
(folder / "vigenere_cipher_decrpt2.txt").write_text(message)
print("Key 2:", key)
# 2.4 -- Encrypt using Python's random module

def keystream(seed, n):


    rng = random.Random(seed)
    return [rng.randrange(26) for _ in range(n)]


def prg_encrypt(message, seed):


    message_nums = to_nums(message)
    keystream_nums = keystream(seed, len(message_nums))
    encrypted_nums = []
    for i in range(len(message_nums)):
        encrypted_nums.append((message_nums[i] + keystream_nums[i]) % 26)
    return to_text(encrypted_nums)

def prg_decrypt(ciphertext, seed):


    ciphertext_nums = to_nums(ciphertext)
    keystream_nums = keystream(seed, len(ciphertext_nums))
    decrypted_nums = []
    for i in range(len(ciphertext_nums)):
        decrypted_nums.append((ciphertext_nums[i] - keystream_nums[i]) % 26)
    return to_text(decrypted_nums)
def compare_ic(message, seed, d):

    for ct in (prg_encrypt(message, seed), vigenere_encrypt(message, "LEMON")):
        print([index_of_coincidence(col) for col in split_columns(ct, d)])



# 2.5 -- LCGs

def lcg(a, c, m, seed, n):


    xs, x = [], seed
    for _ in range(n):
        xs.append(x)
        x = (a * x + c) % m
    return xs

def lcg_period(a, c, m, seed=0):

    seen, x, i = {}, seed % m, 0
    while x not in seen:
        seen[x] = i
        x = (a * x + c) % m
        i += 1
    return i - seen[x]

def full_period_params(m):


    return [(a, c) for a in range(m) for c in range(m) if lcg_period(a, c, m) == m]

def hull_dobell(a, c, m):
    primes, n, p = set(), m, 2
    while p * p <= n:
        while n % p == 0:
            primes.add(p)
            n //= p
        p += 1
    if n > 1:
        primes.add(n)
    return (gcd(c, m) == 1
            and all((a - 1) % p == 0 for p in primes)
            and (m % 4 != 0 or (a - 1) % 4 == 0))

def plot_pairs(a, c, m, seed=1, n=2000, ax=None):


    xs = lcg(a, c, m, seed, n + 1)
    if ax is None:
        _, ax = plt.subplots()
    ax.scatter(xs[:-1], xs[1:], s=4)
    ax.set_xlabel("X_i")
    ax.set_ylabel("X_(i+1)")
    ax.set_title(f"a={a}, c={c}, m={m}")
    return ax



# 2.6 -- Predicting LCGs

def recover_a_c(xs, m):
     # x2 - x1 = a (x1 - x0) mod m. Use the difference with the smallest gcd with m.
    t = [(y - x) % m for x, y in zip(xs, xs[1:])]
    i = min(range(len(t) - 1), key=lambda j: gcd(t[j], m))
    g = gcd(t[i], m)
    step = m // g
    a0 = (t[i + 1] // g) * pow(t[i] // g, -1, step) % step
    # If g > 1 there are g possible values of a, so test each on the data.
    for a in range(a0, m, step):
        c = (xs[1] - a * xs[0]) % m
        if lcg(a, c, m, xs[0], len(xs)) == xs:
            return a, c

def recover_modulus(xs):
    # t(n+2) t(n) - t(n+1)^2 is a multiple of m, so take the gcd of these values.
    t = [y - x for x, y in zip(xs, xs[1:])]
    g = 0
    for t0, t1, t2 in zip(t, t[1:], t[2:]):
        g = gcd(g, t2 * t0 - t1 * t1)
    # g may be k*m, so try g/k and keep the first modulus that fits the data.
    for k in range(1, 1000):
        if g % k == 0 and recover_a_c(xs, g // k):
            return g // k

def predict_next(xs, a, c, m, k=1):

    return lcg(a, c, m, xs[-1], k + 1)[1:]
x = read_ints(folder / "lcg_known.txt")
a, c = recover_a_c(x, 2**31)
print(predict_next(x, a, c, 2**31)[0])

x = read_ints(folder / "lcg_unknown.txt")
m = recover_modulus(x)
a, c = recover_a_c(x, m)
print(predict_next(x, a, c, m)[0])
# Use the following as a quick-start sanity check.

if __name__ == "__main__":
    random.seed(0)

    real = "itisatruthuniversallyacknowledgedthatasinglemaninpossessionofagoodfortune".upper()

    # 2.1
    ct = vigenere_encrypt("ATTACKATDAWN", "LEMON")
    print(ct)
    assert vigenere_decrypt(ct, "LEMON") == "ATTACKATDAWN", "decrypt should invert encrypt"

    # 2.2
    print(index_of_coincidence("AAAA"), index_of_coincidence("ABAB"))
    ct = vigenere_encrypt(real, "LEMON")
    print(break_vigenere(ct))

    # 2.4
    ct = prg_encrypt(real, 5)
    assert prg_decrypt(ct, 5) == real, "same seed should decrypt"
    assert prg_decrypt(ct, 6) != real, "different seed should not decrypt"
    compare_ic(real * 30, 5, 5)

    # 2.5
    print(lcg(5, 3, 16, 7, 18))
    print(lcg(1, 2, 4, 0, 6))
    print(lcg_period(1, 2, 4, 0), lcg_period(5, 3, 16, 7))
    m = 64
    brute = set(full_period_params(m))
    theory = {(a, c) for a in range(m) for c in range(m) if hull_dobell(a, c, m)}
    assert brute == theory, "brute force and Hull-Dobell should agree"

    # 2.6
    m, a, c = 2**31, 1103515245, 12345
    xs = lcg(a, c, m, 42, 10)
    assert recover_a_c(xs, m) == (a, c), "known-modulus recovery failed"
    assert predict_next(xs, a, c, m, 1) == [(a * xs[-1] + c) % m]
    m2 = 2**31 - 1
    print(recover_modulus(lcg(a, c, m2, 42, 12)), "should be", m2)
