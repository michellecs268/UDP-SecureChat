# cd Alice/setup.py

import hashlib
from Crypto.Util import number

# Hardcoded shared password  (have to match what Bob will input pw)
password = "uow123"

# Hash the password using SHA-1
hashed_pw = hashlib.sha1(password.encode()).hexdigest()

# Generate DH parameters
p = number.getPrime(512)
g = 2

# Save to config.txt
with open("config.txt", "w") as f:
    f.write(f"{p}\n{g}\n{hashed_pw}")

print("Setup complete. Configuration saved to config.txt.")
