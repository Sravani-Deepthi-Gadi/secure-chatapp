import socket
import threading
import json
import os
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from encryption_util import get_fernet, decrypt_message, encrypt_message

# Load server's RSA private key once
with open("private_key.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(f.read(), password=None)

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(('127.0.0.1', 65432))
server.listen()
print("[+] Server is running on 127.0.0.1:65432")

clients = []  # List of tuples (conn, addr, fernet, username)

def log_encrypted_message(username, message, fernet):
    os.makedirs("logs", exist_ok=True)
    with open(f"logs/{username}_chat.log", "ab") as f:
        encrypted_log = encrypt_message(fernet, message)
        f.write(encrypted_log + b"\n")

def handle_client(conn, addr):
    print(f"[+] Connected by {addr}")

    # Receive login data JSON string
    login_data = conn.recv(1024).decode()
    login_json = json.loads(login_data)

    with open("auth/users.json") as f:
        data = json.load(f)
    users = data["users"]

    username = login_json.get("username")
    password_hash = login_json.get("password_hash")

    authenticated = any(u["username"] == username and u["password_hash"] == password_hash for u in users)

    if not authenticated:
        conn.send("LOGIN_FAILED".encode())
        conn.close()
        print(f"[!] Authentication failed for {addr}")
        return
    else:
        conn.send("LOGIN_SUCCESS".encode())
        print(f"[+] User '{username}' authenticated from {addr}")

    # Receive encrypted AES key
    encrypted_key = conn.recv(256)
    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    fernet = get_fernet(aes_key)

    # Add client info to list
    clients.append((conn, addr, fernet, username))

    # Start thread to listen for client messages
    threading.Thread(target=receive_from_client, args=(conn, addr, fernet, username), daemon=True).start()

    # Start thread to send messages to client
    threading.Thread(target=send_to_client, args=(conn, addr, fernet, username), daemon=True).start()

def receive_from_client(conn, addr, fernet, username):
    while True:
        try:
            encrypted_msg = conn.recv(1024)
            if not encrypted_msg:
                break
            message = decrypt_message(fernet, encrypted_msg)
            print(f"[{username}@{addr}]: {message}")
            log_encrypted_message(username, f"[{username}@{addr}]: {message}", fernet)
        except:
            break
    print(f"[!] Disconnected from {addr}")
    conn.close()
    # Remove from clients list
    global clients
    clients = [c for c in clients if c[0] != conn]

def send_to_client(conn, addr, fernet, username):
    while True:
        try:
            msg = input(f"Message to {username}@{addr}: ")
            if msg.lower() == "exit":
                print(f"Closing connection to {username}@{addr}")
                conn.close()
                break
            encrypted_msg = encrypt_message(fernet, msg)
            conn.send(encrypted_msg)
        except:
            break

while True:
    conn, addr = server.accept()
    threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
