import hashlib
import os
import json

USERS_FILE = "users.json"

def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=4)

def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt.hex(), pwd_hash.hex()

def register_user(username: str, password: str):
    users = load_users()
    if username in users:
        return False, "اسم المستخدم موجود بالفعل!"
    salt_hex, hash_hex = hash_password(password)
    users[username] = {"salt": salt_hex, "hash": hash_hex}
    save_users(users)
    return True, "تم إنشاء الحساب بنجاح!"

def verify_user(username: str, password: str):
    users = load_users()
    if username not in users:
        return False, "اسم المستخدم غير موجود!"
    salt = bytes.fromhex(users[username]["salt"])
    stored_hash = users[username]["hash"]
    _, new_hash = hash_password(password, salt)
    if new_hash == stored_hash:
        return True, "تم تسجيل الدخول بنجاح!"
    return False, "كلمة المرور غير صحيحة!"