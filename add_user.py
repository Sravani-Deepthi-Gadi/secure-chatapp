import json
from auth.hash_util import hash_password

def add_user(username, password):
    try:
        with open("auth/users.json") as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {"users": []}

    password_hash = hash_password(password)

    data["users"].append({"username": username, "password_hash": password_hash})

    with open("auth/users.json", "w") as f:
        json.dump(data, f, indent=2)

if __name__ == "__main__":
    add_user("user1", "password123")
    add_user("user2", "mypassword")
    print("Users added.")
