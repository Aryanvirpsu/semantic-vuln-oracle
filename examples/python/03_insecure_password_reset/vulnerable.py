"""Password reset flow. VULNERABLE: the reset token is a deterministic
hash of public information (username) with no expiry, no storage, and
no single-use invalidation -- anyone who knows the username can derive
a valid reset token and take over the account."""
import hashlib
from flask import Flask, request, jsonify

app = Flask(__name__)

USERS = {"alice": {"password": "old-hash"}}
SECRET_SALT = "static-salt"


def make_reset_token(username):
    # Deterministic and guessable: same input always produces the same
    # token, it never expires, and it isn't tied to a one-time record.
    return hashlib.md5(f"{username}{SECRET_SALT}".encode()).hexdigest()


@app.route("/reset/request", methods=["POST"])
def request_reset():
    username = request.json["username"]
    token = make_reset_token(username)
    # In a real app this would email the token; here we just return it
    # to keep the example self-contained.
    return jsonify({"reset_token": token})


@app.route("/reset/confirm", methods=["POST"])
def confirm_reset():
    username = request.json["username"]
    token = request.json["token"]
    new_password = request.json["new_password"]

    if token == make_reset_token(username):
        USERS[username]["password"] = new_password
        return jsonify({"status": "password updated"})
    return jsonify({"error": "invalid token"}), 400
