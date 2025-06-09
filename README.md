# Secure Chat Application (GUI + Terminal)

A secure chat application built in Python using hybrid cryptography (RSA + AES), featuring user authentication, encrypted two-way chat, and secure logging. Users can interact via terminal or a GUI made with Tkinter.

## Features
- ✅ User login with hashed passwords
- 🔑 RSA key exchange + AES encryption
- 💬 Encrypted chat with logging
- 🖥️ GUI Client (Tkinter)
- 🤝 Compatible with terminal or GUI client

## Setup
1. Install dependencies:
pip install cryptography

markdown
Copy
Edit
2. Generate RSA keys:
python rsa_keygen.py

bash
Copy
Edit
3. Add users:
python add_user.py

markdown
Copy
Edit
4. Run the server:
python server.py

markdown
Copy
Edit
5. Use a client:
- Terminal: `python client.py`
- GUI: `python gui/gui_client.py`
## File Structure
secure_chat/
├── auth/
├── gui/
│ └── gui_client.py
├── logs/
├── client.py
├── server.py
├── rsa_keygen.py
├── add_user.py
├── encryption_util.py
├── README.md
└── requirements.txt

shell
Copy
Edit

## License
MIT © YourName