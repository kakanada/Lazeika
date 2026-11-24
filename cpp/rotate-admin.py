#!/usr/bin/env python3
import hashlib, os, secrets, sqlite3

db = os.path.expanduser("~/myproxy/data/node.db")
password = secrets.token_urlsafe(18)
salt = os.urandom(16)
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200000)
con = sqlite3.connect(db)
def put(k, v):
    con.execute(
        "INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        (k, v),
    )
put("admin_kdf", "pbkdf2-sha256")
put("admin_salt", salt.hex())
put("admin_hash", digest.hex())
con.commit()
for root, dirs, files in os.walk(os.path.expanduser("~")):
    for name in files:
        if name == "admin.password":
            path = os.path.join(root, name)
            os.remove(path)
            print("removed", path)
print("ADMIN_PASSWORD", password)
