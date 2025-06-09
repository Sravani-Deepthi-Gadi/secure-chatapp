import tkinter as tk
from tkinter import scrolledtext
import socket, threading
from encryption_util import encrypt_message, decrypt_message, get_fernet, generate_aes_key
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
import json
from auth.hash_util import hash_password

class ChatClient:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Chat Client")
        self.create_login_screen()

    def create_login_screen(self):
        self.login_frame = tk.Frame(self.root)
        self.login_frame.pack()

        tk.Label(self.login_frame, text="Username").grid(row=0)
        tk.Label(self.login_frame, text="Password").grid(row=1)

        self.username_entry = tk.Entry(self.login_frame)
        self.password_entry = tk.Entry(self.login_frame, show="*")

        self.username_entry.grid(row=0, column=1)
        self.password_entry.grid(row=1, column=1)

        tk.Button(self.login_frame, text="Connect", command=self.login).grid(row=2, columnspan=2)

    def create_chat_screen(self):
        self.login_frame.destroy()

        self.chat_frame = tk.Frame(self.root)
        self.chat_frame.pack()

        self.text_area = scrolledtext.ScrolledText(self.chat_frame, state='disabled', width=50, height=20)
        self.text_area.pack()

        self.msg_entry = tk.Entry(self.chat_frame, width=40)
        self.msg_entry.pack(side=tk.LEFT)

        tk.Button(self.chat_frame, text="Send", command=self.send_message).pack(side=tk.LEFT)

    def login(self):
        self.username = self.username_entry.get()
        password = self.password_entry.get()
        password_hash = hash_password(password)

        self.client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.client.connect(('127.0.0.1', 65432))

        login_data = json.dumps({"username": self.username, "password_hash": password_hash})
        self.client.send(login_data.encode())

        response = self.client.recv(1024).decode()
        if response == "LOGIN_SUCCESS":
            self.create_chat_screen()
            self.key_exchange()
            threading.Thread(target=self.receive_messages, daemon=True).start()
        else:
            self.text_area.insert(tk.END, "Login failed!\n")

    def key_exchange(self):
        with open("public_key.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())

        self.aes_key = generate_aes_key()
        self.fernet = get_fernet(self.aes_key)

        encrypted_key = public_key.encrypt(
            self.aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        self.client.send(encrypted_key)

    def receive_messages(self):
        while True:
            try:
                encrypted_msg = self.client.recv(1024)
                if not encrypted_msg:
                    break
                msg = decrypt_message(self.fernet, encrypted_msg)
                self.text_area.config(state='normal')
                self.text_area.insert(tk.END, f"[Server]: {msg}\n")
                self.text_area.config(state='disabled')
            except:
                break

    def send_message(self):
        msg = self.msg_entry.get()
        self.client.send(encrypt_message(self.fernet, msg))
        self.text_area.config(state='normal')
        self.text_area.insert(tk.END, f"[{self.username}]: {msg}\n")
        self.text_area.config(state='disabled')
        self.msg_entry.delete(0, tk.END)

root = tk.Tk()
app = ChatClient(root)
root.mainloop()
