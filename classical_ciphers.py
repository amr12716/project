import math
import numpy as np

def clean_text(text):
    return "".join(c.upper() for c in text if c.isalpha())

# 1. Affine Cipher
def affine_encrypt(text, a, b):
    if math.gcd(a, 26) != 1:
        raise ValueError("قيمة 'a' يجب أن تكون أولية نسبياً مع 26 (gcd(a, 26) == 1).")
    text = clean_text(text)
    return "".join(chr(((a * (ord(c) - 65) + b) % 26) + 65) for c in text)

def affine_decrypt(cipher, a, b):
    if math.gcd(a, 26) != 1:
        raise ValueError("قيمة 'a' يجب أن تكون أولية نسبياً مع 26.")
    a_inv = pow(a, -1, 26)
    cipher = clean_text(cipher)
    return "".join(chr(((a_inv * ((ord(c) - 65) - b)) % 26) + 65) for c in cipher)

# 2. Vigenere Cipher
def vigenere_encrypt(text, key):
    text, key = clean_text(text), clean_text(key)
    res = []
    for i, c in enumerate(text):
        shift = ord(key[i % len(key)]) - 65
        res.append(chr(((ord(c) - 65 + shift) % 26) + 65))
    return "".join(res)

def vigenere_decrypt(cipher, key):
    cipher, key = clean_text(cipher), clean_text(key)
    res = []
    for i, c in enumerate(cipher):
        shift = ord(key[i % len(key)]) - 65
        res.append(chr(((ord(c) - 65 - shift) % 26) + 65))
    return "".join(res)

# 3. Vernam Cipher (XOR)
def vernam_cipher(text, key):
    if len(key) < len(text):
        raise ValueError("المفتاح في Vernam يجب أن يكون بطول النص على الأقل.")
    res = [chr(ord(text[i]) ^ ord(key[i])) for i in range(len(text))]
    return "".join(res)

# 4. Monoalphabetic Cipher
def monoalphabetic_encrypt(text, key_alphabet):
    key_alphabet = clean_text(key_alphabet)
    if len(key_alphabet) != 26 or len(set(key_alphabet)) != 26:
        raise ValueError("المفتاح يجب أن يتكون من 26 حرفاً إنجليزياً مختلفاً.")
    text = clean_text(text)
    mapping = {chr(65 + i): key_alphabet[i] for i in range(26)}
    return "".join(mapping[c] for c in text)

def monoalphabetic_decrypt(cipher, key_alphabet):
    key_alphabet = clean_text(key_alphabet)
    if len(key_alphabet) != 26 or len(set(key_alphabet)) != 26:
        raise ValueError("المفتاح يجب أن يتكون من 26 حرفاً إنجليزياً مختلفاً.")
    cipher = clean_text(cipher)
    mapping = {key_alphabet[i]: chr(65 + i) for i in range(26)}
    return "".join(mapping[c] for c in cipher)

# 5. Playfair Cipher
def generate_playfair_matrix(key):
    key = clean_text(key).replace("J", "I")
    seen = []
    for c in key + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if c not in seen:
            seen.append(c)
    return [seen[i:i+5] for i in range(0, 25, 5)]

def find_pos(matrix, char):
    for r in range(5):
        for c in range(5):
            if matrix[r][c] == char:
                return r, c

def playfair_encrypt(text, key):
    matrix = generate_playfair_matrix(key)
    text = clean_text(text).replace("J", "I")
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else 'X'
        if a == b:
            pairs.append((a, 'X'))
            i += 1
        else:
            pairs.append((a, b))
            i += 2
    res = []
    for a, b in pairs:
        r1, c1 = find_pos(matrix, a)
        r2, c2 = find_pos(matrix, b)
        if r1 == r2:
            res.append(matrix[r1][(c1 + 1) % 5] + matrix[r2][(c2 + 1) % 5])
        elif c1 == c2:
            res.append(matrix[(r1 + 1) % 5][c1] + matrix[(r2 + 1) % 5][c2])
        else:
            res.append(matrix[r1][c2] + matrix[r2][c1])
    return "".join(res)

def playfair_decrypt(cipher, key):
    matrix = generate_playfair_matrix(key)
    cipher = clean_text(cipher).replace("J", "I")
    res = []
    for i in range(0, len(cipher), 2):
        a, b = cipher[i], cipher[i+1]
        r1, c1 = find_pos(matrix, a)
        r2, c2 = find_pos(matrix, b)
        if r1 == r2:
            res.append(matrix[r1][(c1 - 1) % 5] + matrix[r2][(c2 - 1) % 5])
        elif c1 == c2:
            res.append(matrix[(r1 - 1) % 5][c1] + matrix[(r2 - 1) % 5][c2])
        else:
            res.append(matrix[r1][c2] + matrix[r2][c1])
    return "".join(res)

# 6. Rail Fence Cipher
def rail_fence_encrypt(text, rails):
    if rails <= 1:
        return text
    fence = [[] for _ in range(rails)]
    rail, step = 0, 1
    for char in text:
        fence[rail].append(char)
        if rail == 0:
            step = 1
        elif rail == rails - 1:
            step = -1
        rail += step
    return "".join("".join(row) for row in fence)

def rail_fence_decrypt(cipher, rails):
    if rails <= 1:
        return cipher
    pattern = []
    rail, step = 0, 1
    for _ in range(len(cipher)):
        pattern.append(rail)
        if rail == 0:
            step = 1
        elif rail == rails - 1:
            step = -1
        rail += step
    indices = sorted(range(len(cipher)), key=lambda i: pattern[i])
    res = [''] * len(cipher)
    for idx, char in zip(indices, cipher):
        res[idx] = char
    return "".join(res)

# 7. Row Transposition Cipher
def row_transposition_encrypt(text, key):
    key_order = sorted(range(len(key)), key=lambda k: key[k])
    cols = len(key)
    rows = math.ceil(len(text) / cols)
    padded = text.ljust(rows * cols, 'X')
    matrix = [padded[i:i+cols] for i in range(0, len(padded), cols)]
    return "".join(matrix[r][c] for c in key_order for r in range(rows))

def row_transposition_decrypt(cipher, key):
    key_order = sorted(range(len(key)), key=lambda k: key[k])
    cols = len(key)
    rows = math.ceil(len(cipher) / cols)
    matrix = [[''] * cols for _ in range(rows)]
    idx = 0
    for c in key_order:
        for r in range(rows):
            if idx < len(cipher):
                matrix[r][c] = cipher[idx]
                idx += 1
    return "".join("".join(row) for row in matrix)

# 8. Hill Cipher (2x2 Matrix)
def hill_encrypt(text, key_matrix):
    text = clean_text(text)
    if len(text) % 2 != 0:
        text += 'X'
    K = np.array(key_matrix).reshape(2, 2)
    det = int(round(np.linalg.det(K))) % 26
    if math.gcd(det, 26) != 1:
        raise ValueError("محدد المصفوفة (Determinant) ليس له معكوس ضربي mod 26.")
    res = []
    for i in range(0, len(text), 2):
        vec = np.array([[ord(text[i]) - 65], [ord(text[i+1]) - 65]])
        enc = np.dot(K, vec) % 26
        res.append(chr(int(enc[0][0]) + 65) + chr(int(enc[1][0]) + 65))
    return "".join(res)

def hill_decrypt(cipher, key_matrix):
    cipher = clean_text(cipher)
    K = np.array(key_matrix).reshape(2, 2)
    det = int(round(np.linalg.det(K))) % 26
    if math.gcd(det, 26) != 1:
        raise ValueError("محدد المصفوفة ليس له معكوس ضربي mod 26.")
    det_inv = pow(det, -1, 26)
    adj = np.array([[K[1][1], -K[0][1]], [-K[1][0], K[0][0]]])
    K_inv = (det_inv * adj) % 26
    res = []
    for i in range(0, len(cipher), 2):
        vec = np.array([[ord(cipher[i]) - 65], [ord(cipher[i+1]) - 65]])
        dec = np.dot(K_inv, vec) % 26
        res.append(chr(int(dec[0][0]) + 65) + chr(int(dec[1][0]) + 65))
    return "".join(res)