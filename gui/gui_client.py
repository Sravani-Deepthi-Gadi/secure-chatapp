import tkinter as tk
from tkinter import scrolledtext
import socket, threading, os
import json
from auth.hash_util import hash_password
from encryption_util import generate_aes_key, get_fernet, encrypt_message, decrypt_message
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

class ChatClient:
    def __init__(self, root):
        os.makedirs("logs", exist_ok=True)
        self.client = None
        self.fernet = None
        self.username = None

        self.root = root
        self.root.title("Secure Chat Client")
        self.create_login_screen()

    def create_login_screen(self):
        self.login_frame = tk.Frame(self.root)
        self.login_frame.pack(padx=10, pady=10)

        tk.Label(self.login_frame, text="Username").grid(row=0, column=0)
        tk.Label(self.login_frame, text="Password").grid(row=1, column=0)
        self.username_entry = tk.Entry(self.login_frame)
        self.password_entry = tk.Entry(self.login_frame, show="*")
        self.username_entry.grid(row=0, column=1)
        self.password_entry.grid(row=1, column=1)
        tk.Button(self.login_frame, text="Connect", command=self.login).grid(row=2, columnspan=2, pady=5)

    def create_chat_screen(self):
        self.login_frame.destroy()
        self.chat_frame = tk.Frame(self.root)
        self.chat_frame.pack(padx=10, pady=10)

        self.text_area = scrolledtext.ScrolledText(self.chat_frame, state='disabled', width=50, height=20)
        self.text_area.pack()
        entry_frame = tk.Frame(self.chat_frame)
        entry_frame.pack(pady=5)
        self.msg_entry = tk.Entry(entry_frame, width=40)
        self.msg_entry.pack(side=tk.LEFT, padx=(0,5))
        tk.Button(entry_frame, text="Send", command=self.send_message).pack(side=tk.LEFT)

    def login(self):
        self.username = self.username_entry.get().strip()
        password_hash = hash_password(self.password_entry.get().strip())
        try:
            self.client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client.connect(('127.0.0.1', 65432))
        except Exception as e:
            self.show_message(f"[!] Connection error: {e}")
            return

        login_data = json.dumps({"username": self.username, "password_hash": password_hash})
        self.client.send(login_data.encode())
        resp = self.client.recv(1024).decode()
        if resp != "LOGIN_SUCCESS":
            self.show_message("[!] Login failed.")
            self.client.close()
            return

        self.create_chat_screen()
        self.perform_key_exchange()
        threading.Thread(target=self.receive_messages, daemon=True).start()

    def perform_key_exchange(self):
        with open("public_key.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        aes_key = generate_aes_key()
        self.fernet = get_fernet(aes_key)
        enc_key = public_key.encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        self.client.send(enc_key)

    def receive_messages(self):
        while True:
            try:
                data = self.client.recv(1024)
                if not data:
                    break
                msg = decrypt_message(self.fernet, data)
                self.log_message("Server", msg)
                self.show_message(f"[Server]: {msg}")
            except:
                break

    def send_message(self):
        msg = self.msg_entry.get().strip()
        if not msg:
            return
        self.client.send(encrypt_message(self.fernet, msg))
        self.log_message("You", msg)
        self.show_message(f"[{self.username}]: {msg}")
        self.msg_entry.delete(0, tk.END)

    def log_message(self, role, msg):
        with open("logs/client_chat.log", "ab") as f:
            enc = encrypt_message(self.fernet, f"[{role}]: {msg}")
            f.write(enc + b"\n")

    def show_message(self, text):
        self.text_area.config(state='normal')
        self.text_area.insert(tk.END, text + "\n")
        self.text_area.config(state='disabled')
        self.text_area.see(tk.END)

if __name__ == "__main__":
    root = tk.Tk()
    ChatClient(root)
    root.mainloop()
