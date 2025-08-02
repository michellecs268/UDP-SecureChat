# cd Bob/client.py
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

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
host_addr = ("127.0.0.1", 9999)

# Step 1: Send "Bob" to Alice
sock.sendto(b"Bob", host_addr)
print("Step 1: Sent identity = Bob\n")

while True:
    PW = input("Enter 6-character alphanumeric password: ")
    if len(PW) != 6 or not PW.isalnum():
        print("Invalid password format. Please try again.")
        continue

    hashed_pw = hashlib.sha1(PW.encode()).digest()

    try:
        # Step 2: Receive E(H(PW), p, g, ga mod p) from Alice
        data, _ = sock.recvfrom(1024)
        p, g, ga = map(int, rc4_decrypt(hashed_pw, data).decode().split(","))
        print(f"Step 2: Prime p = {p}\n")
        print(f"Step 2: Generator g = {g}\n")
        print(f"Step 2: Received ga = {ga}\n")
    except:
        print("Decryption failed. Likely incorrect password. Please try again.\n")
        continue

    # Step 3: Send E(H(PW), gb mod p) to Alice
    b = random.randint(2, p - 2)
    print(f"Step 3: Bob's private key b = {b}")
    gb = pow(g, b, p)
    print(f"Step 3: Bob computes gb = g^b mod p = {gb}\n")
    sock.sendto(rc4_encrypt(hashed_pw, str(gb).encode()), host_addr)

    # Shared key derivation
    gab = pow(ga, b, p)
    print(f"Shared secret gab = (ga^b mod p) = {gab}\n")
    shared_key = sha1(str(gab).encode())

     # Step 4: Receive E(K, NA) from Alice
    try:
        data, _ = sock.recvfrom(1024)
        NA = int(rc4_decrypt(shared_key, data).decode())
        print(f"Step 4: Received NA = {NA}\n")
    except:
        print("Handshake failed at NA stage. Try again.")
        continue

    # Step 5: Send E(K, NA+1, NB) to Alice
    NB = random.randint(100000, 999999)
    print(f"Step 5: Bob generates NB = {NB}\n")
    sock.sendto(rc4_encrypt(shared_key, f"{NA + 1},{NB}".encode()), host_addr)

    # Step 6: Receive E(K, NB+1) or "Login Failed" from Alice
    try:
        data, _ = sock.recvfrom(1024)
        resp = rc4_decrypt(shared_key, data).decode()
        print(f"Step 6: Received NB+1 = {resp}\n")
        if resp == "Login Failed" or int(resp) != NB + 1:
            print("Login failed. Please try again.\n")
            continue
    except:
        print("Login failed or bad response. Please try again.")
        continue

    print("Secure channel established with Alice.")
    print(">>> Bob is ready for input")
    break
   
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
                print("\nAlice:", text)
            else:
                print("\n[!] Tampered message!")
        except:
            break


threading.Thread(target=receive_messages, daemon=True).start()

session = PromptSession()
with patch_stdout():
    while True:
        msg = session.prompt("Bob (You): ")
        if not msg.strip():
            continue
        if msg.strip().lower() == "exit":
            payload = msg.encode()
            h = sha1(shared_key + payload + shared_key)
            C = rc4_encrypt(shared_key, payload + h)
            sock.sendto(C, host_addr)  # ← send to Alice
            break
        payload = msg.encode()
        h = sha1(shared_key + payload + shared_key)
        C = rc4_encrypt(shared_key, payload + h)
        sock.sendto(C, host_addr)

