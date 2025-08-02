# cd Alice/host.py
import socket, hashlib, random, threading, os
from Crypto.Cipher import ARC4
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout

def rc4_encrypt(key, data):
    return ARC4.new(key).encrypt(data)

def rc4_decrypt(key, data):
    return ARC4.new(key).decrypt(data)

def sha1(data):
    return hashlib.sha1(data).digest()

# Load the config txt
with open("config.txt") as f:
    p = int(f.readline().strip())
    g = int(f.readline().strip())
    hashed_pw = f.readline().strip()

hashed_pw_bytes = bytes.fromhex(hashed_pw)

print(f"Prime p = {p}\n")
print(f"Generator g = {g}\n")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 9999))
print("Host ready on port 9999")

while True:
    print("\nWaiting for Bob...")

    # Step 1: Receive "Bob" from client
    data, addr = sock.recvfrom(1024)
    if data.decode() != "Bob":
        print("Unknown sender")
        continue
    print("Step 1: Received identity = Bob\n")

    # Step 2: Send E(H(PW), p, g, ga mod p) to Bob
    a = random.randint(2, p - 2)
    print(f"Step 2: Alice's private key a = {a}\n")
    ga = pow(g, a, p)
    print(f"Step 2: Alice computes ga = g^a mod p = {ga}\n")
    encrypted = rc4_encrypt(hashed_pw_bytes, f"{p},{g},{ga}".encode())
    sock.sendto(encrypted, addr)

    # Step 3: Receive E(H(PW), gb mod p) from Bob + error catching
    try:
        data, _ = sock.recvfrom(1024)
        gb = int(rc4_decrypt(hashed_pw_bytes, data).decode())
        print(f"Step 3: Received gb = {gb}\n")
    except:
        print("Wrong password or invalid gb received. Restarting handshake.")
        continue

    # Shared key derivation
    gab = pow(gb, a, p)
    print(f"Shared secret gab = (gb^a mod p) = {gab}\n")
    shared_key = sha1(str(gab).encode())

    # Step 4: Send E(K, NA) to Bob
    NA = random.randint(100000, 999999)
    print(f"Step 4: Nonce NA = {NA}\n")
    sock.sendto(rc4_encrypt(shared_key, str(NA).encode()), addr)

    # Step 5: Receive E(K, NA+1, NB) from Bob + error catching
    try:
        data, _ = sock.recvfrom(1024)
        na1, NB = map(int, rc4_decrypt(shared_key, data).decode().split(","))
        print(f"Step 5: Received NA+1 and NB = {na1}, {NB}\n")
    except:
        print("Failed to parse NA+1 and NB.")
        continue

    if na1 != NA + 1:
        sock.sendto(b"Login Failed", addr)
        print("NA+1 mismatch. Sent Login Failed.")
        continue

    # Step 6: Send E(K, NB+1) to Bob
    print(f"Step 6: Sending NB+1 = {NB + 1}\n")
    sock.sendto(rc4_encrypt(shared_key, str(NB + 1).encode()), addr)
    print("Secure channel established with Bob.")
    print(">>> Alice is ready for input")

    def receive_messages():
        while True:
            try:
                data, _ = sock.recvfrom(2048)
                msg = rc4_decrypt(shared_key, data)
                content, recv_h = msg[:-20], msg[-20:]
                if sha1(shared_key + content + shared_key) == recv_h:
                    text = content.decode()
                    if text.strip().lower() == "exit":
                        os._exit(0)
                    print("\nBob:", text)
                else:
                    print("\n[!] Tampered message!")
            except:
                break


    threading.Thread(target=receive_messages, daemon=True).start()

    session = PromptSession()
    with patch_stdout():
        while True:
            msg = session.prompt("Alice (You): ")
            if not msg.strip():
                continue
            if msg.strip().lower() == "exit":
                payload = msg.encode()
                h = sha1(shared_key + payload + shared_key)
                C = rc4_encrypt(shared_key, payload + h)
                sock.sendto(C, addr)  # ← send to Bob
                break
            payload = msg.encode()
            h = sha1(shared_key + payload + shared_key)
            C = rc4_encrypt(shared_key, payload + h)
            sock.sendto(C, addr)
    break


