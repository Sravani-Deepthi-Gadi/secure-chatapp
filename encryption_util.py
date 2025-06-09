from cryptography.fernet import Fernet

def generate_aes_key():
    return Fernet.generate_key()

def get_fernet(key):
    return Fernet(key)

def encrypt_message(fernet, message):
    return fernet.encrypt(message.encode())

def decrypt_message(fernet, token):
    return fernet.decrypt(token).decode()
