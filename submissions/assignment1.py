import math
import random
import re
import time
from collections import Counter
from pathlib import Path
import matplotlib.pyplot as plt

ALPHABET = "abcdefghijklmnopqrstuvwxyz"
ENGLISH_ORDER = "etaoinsrhdlucmfywgpbvkxqjz"

# Change the paths below as needed when you do this on your local.

BOOKS_DIR = Path("/content/drive/MyDrive/books")
CIPHERS_DIR = Path("/content/drive/MyDrive/cipher")
# An English book that is NOT inside BOOKS_DIR, used to test the methods in 1.6
TEST_BOOK = Path("/content/drive/MyDrive/test_book.txt")

# START OF HELPER FUNCTIONS (no need to edit)


def clean_text(text):
    # Turns the text into lowercase, strips special characters and spaces
    text = text.lower()
    return re.sub(r"[^a-z]", "", text)

def random_key():
    # Returns a uniformly random permutation of the alphabet as a string
    letters = list(ALPHABET)
    random.shuffle(letters)
    return "".join(letters)

def encrypt(plaintext, key):
    # Encrypts plaintext using the key
    table = str.maketrans(ALPHABET, key)
    return plaintext.translate(table)

def swap_two(key):
    # Returns a copy of the key with two positions randomly swapped.
    i, j = random.sample(range(26), 2)
    k = list(key)
    k[i], k[j] = k[j], k[i]
    return "".join(k)

# END OF HELPER FUNCTIONS



# 1.1 -- building n-gram tables

def build_ngram_table(books_dir, n):
    table = Counter()
    paths = sorted(p for p in Path(books_dir).iterdir() if p.is_file())
    if not paths:
        raise FileNotFoundError(f"No books found in {books_dir}")
    for path in paths:  # one book at a time, so no n-gram crosses a boundary
        text = clean_text(path.read_text(encoding="utf-8", errors="ignore"))
        table.update(text[i:i + n] for i in range(len(text) - n + 1))
    return dict(table)
def show_top(table, k=20):
    # Prints the most common n-grams, you can use this to test build_ngram_table.
    total = sum(table.values())
    # Sorts (n-gram, count) pairs by count, biggest first.
    pairs = sorted(table.items(), key=lambda pair: pair[1], reverse=True)
    for gram, count in pairs[:k]:
        print(f"{gram!r:8} {count:>9}  {count / total:.4%}")



# 1.2 -- scoring

def make_logprobs(table, floor_factor=0.01):
    total = sum(table.values())
    logprobs = {gram: math.log(count / total) for gram, count in table.items()}
    return logprobs, math.log(floor_factor / total)
def score(M, logprobs, floor, n=4):
    get = logprobs.get
    return sum(get(M[i:i + n], floor) for i in range(len(M) - n + 1))


# 1.3 -- frequency analysis, decryption and hill climbing

def frequency_key(ciphertext):
    # key[i] is the ciphertext letter that ALPHABET[i] is mapped to
    counts = Counter(c for c in ciphertext if c in ALPHABET)
    by_freq = sorted(ALPHABET, key=lambda c: -counts[c])  # unseen letters go last
    mapping = dict(zip(ENGLISH_ORDER, by_freq))  # plain letter -> cipher letter
    return "".join(mapping[p] for p in ALPHABET)
def decrypt(ciphertext, key):
    return ciphertext.translate(str.maketrans(key, ALPHABET))
def hill_climb(ciphertext, logprobs, floor, start_key=None, max_fails=1000, print_every=40):
    key = start_key or frequency_key(ciphertext)
    best = score(decrypt(ciphertext, key), logprobs, floor)
    history = [best]
    fails = iteration = 0
    while fails < max_fails:
        iteration += 1
        candidate = swap_two(key)
        s = score(decrypt(ciphertext, candidate), logprobs, floor)
        if s > best:
            key, best, fails = candidate, s, 0
        else:
            fails += 1
        history.append(best)
        if print_every and iteration % print_every == 0:
            print(f"{iteration:6} {best:10.1f}  {decrypt(ciphertext, key)[:70]}")
    return key, best, history
def plot_history(history, title="Hill climbing"):
    # Plot history which is returned from hill_climb.
    plt.plot(history)
    plt.xlabel("Iteration")
    plt.ylabel("Score S(M)")
    plt.title(title)
    plt.show()



# 1.4 -- hill climbing with random restarts

def hill_climb_with_restarts(ciphertext, logprobs, floor, n_restarts=20, **kwargs):
    kwargs.setdefault("print_every", 0)
    best_key, best_score = None, -math.inf
    for i in range(n_restarts):
        # First run: frequency key. Then alternate between a shaken frequency key
        # (stays near a good guess) and a random key (explores elsewhere).
        start = frequency_key(ciphertext)
        if i % 2 == 0 and i > 0:
            start = random_key()
        elif i % 2 == 1:
            for _ in range(random.randint(2, 8)):
                start = swap_two(start)
        key, s, _ = hill_climb(ciphertext, logprobs, floor, start_key=start, **kwargs)
        if s > best_score:
            best_key, best_score = key, s
    return best_key


# 1.5 -- allowing downhill movement

def estimate_T0(ciphertext, logprobs, floor, n_samples=300):
    # Average size of the score drop over "bad" moves seen during plain hill climbing
    key = frequency_key(ciphertext)
    current = score(decrypt(ciphertext, key), logprobs, floor)
    drops = []
    for _ in range(n_samples):
        candidate = swap_two(key)
        s = score(decrypt(ciphertext, candidate), logprobs, floor)
        if s > current:
            key, current = candidate, s  # uphill moves only
        elif s < current:
            drops.append(current - s)
    return sum(drops) / len(drops) if drops else 1.0
def anneal(ciphertext, logprobs, floor, T0, start_key=None, alpha=0.995, steps_per_T=20, T_min_frac=0.01):
    key = start_key or frequency_key(ciphertext)
    current = score(decrypt(ciphertext, key), logprobs, floor)
    best_key, best = key, current
    T = T0
    step = 0
    while T >= T_min_frac * T0:
        candidate = swap_two(key)
        s = score(decrypt(ciphertext, candidate), logprobs, floor)
        if s >= current or random.random() < math.exp((s - current) / T):
            key, current = candidate, s
            if current > best:
                best_key, best = key, current
        step += 1
        if step % steps_per_T == 0:
            T *= alpha
    return best_key
def anneal_with_restarts(ciphertext, logprobs, floor, T0, n_restarts=3, **kwargs):
    start = kwargs.pop("start_key", None) or frequency_key(ciphertext)
    best_key, best_score = None, -math.inf
    for i in range(n_restarts):
        key = anneal(ciphertext, logprobs, floor, T0,
                     start_key=start if i == 0 else random_key(), **kwargs)
        s = score(decrypt(ciphertext, key), logprobs, floor)
        if s > best_score:
            best_key, best_score = key, s
    return best_key


# 1.6 -- comparison

def compare_methods(plaintext, logprobs, floor, lengths=(50, 100, 200, 500), n_trials=20):
    plaintext = clean_text(plaintext)
    if len(plaintext) < max(lengths):
        raise ValueError("plaintext is shorter than the longest test length")
    names = ("hill climb", "restarts", "annealing", "anneal+restarts")
    results = {}
    for length in lengths:
        wins = dict.fromkeys(names, 0)
        seconds = dict.fromkeys(names, 0.0)
        for _ in range(n_trials):
            start = random.randrange(len(plaintext) - length + 1)
            plain = plaintext[start:start + length]
            cipher = encrypt(plain, random_key())
            methods = (
                lambda: hill_climb(cipher, logprobs, floor, print_every=0)[0],
                lambda: hill_climb_with_restarts(cipher, logprobs, floor),
                lambda: anneal(cipher, logprobs, floor, estimate_T0(cipher, logprobs, floor)),
                lambda: anneal_with_restarts(cipher, logprobs, floor, estimate_T0(cipher, logprobs, floor)),
            )
            for name, method in zip(names, methods):
                t = time.perf_counter()
                key = method()
                seconds[name] += time.perf_counter() - t
                wins[name] += decrypt(cipher, key) == plain
        print(f"\nlength {length}")
        for name in names:
            rate, avg = wins[name] / n_trials, seconds[name] / n_trials
            results[length, name] = (rate, avg)
            print(f"  {name:16} exact: {rate:5.0%}   avg time: {avg:.2f}s")
    return results


# 1.7 -- challenge

def crack_all(ciphers_dir, logprobs, floor):
    for path in sorted(p for p in Path(ciphers_dir).iterdir() if p.is_file()):
        raw = path.read_text(encoding="utf-8", errors="ignore").lower()
        letters = clean_text(raw)
        T0 = estimate_T0(letters, logprobs, floor)
        key = anneal_with_restarts(letters, logprobs, floor, T0, n_restarts=8)
        # polish: finish with plain hill climbing from the best annealed key
        key, s, _ = hill_climb(letters, logprobs, floor, start_key=key,
                               max_fails=2000, print_every=0)
        print(f"\n=== {path.name} (score {s:.1f}) ===")
        print(f"key: {key}")
        print(decrypt(raw, key))  # keeps any spaces/punctuation from the file


# Use the following as a quick-start sanity check.

if __name__ == "__main__":
    random.seed(0)

    # 1.1
    for n in (2, 3):
        print(f"\nTop {n}-grams")
        show_top(build_ngram_table(BOOKS_DIR, n))
    print("\nTop 4-grams")
    quad = build_ngram_table(BOOKS_DIR, 4)
    show_top(quad, 20)

    # 1.2
    logprobs, floor = make_logprobs(quad)
    real = "itisatruthuniversallyacknowledgedthatasinglemaninpossessionofagoodfortune" # short text, so result may not be exact!
    shuffled = "".join(random.sample(real, len(real)))
    print("real:", score(real, logprobs, floor))
    print("shuffled:", score(shuffled, logprobs, floor))

    # 1.3 (hill_climb starts from frequency_key by default)
    key = random_key()
    cipher = encrypt(real, key)
    assert decrypt(cipher, key) == real, "decrypt should invert encrypt"
    best_key, best_score, history = hill_climb(cipher, logprobs, floor)
    print(decrypt(cipher, best_key))
    plot_history(history)

    # 1.4 and 1.6
    if TEST_BOOK.exists():
        test_text = TEST_BOOK.read_text(encoding="utf-8", errors="ignore")
        compare_methods(test_text, logprobs, floor)
    else:
        print(f"Skipping comparison: add a test book at {TEST_BOOK}")

    # 1.7
    crack_all(CIPHERS_DIR, logprobs, floor)
