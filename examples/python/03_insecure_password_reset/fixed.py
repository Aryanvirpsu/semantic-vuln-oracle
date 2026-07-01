"""Password reset flow. FIXED: the reset token is a high-entropy random
value, stored server-side bound to the user with an expiry, and
invalidated after a single use."""
import secrets
import time
from flask import Flask, request, jsonify

app = Flask(__name__)

USERS = {"alice": {"password": "old-hash"}}
RESET_TOKENS = {}  # token -> {"username": str, "expires_at": float}
TOKEN_TTL_SECONDS = 15 * 60


@app.route("/reset/request", methods=["POST"])
def request_reset():
    username = request.json["username"]
    if username not in USERS:
        # Don't reveal whether the account exists.
        return jsonify({"status": "if the account exists, an email was sent"})

    token = secrets.token_urlsafe(32)
    RESET_TOKENS[token] = {"username": username, "expires_at": time.time() + TOKEN_TTL_SECONDS}
    return jsonify({"status": "if the account exists, an email was sent"})


@app.route("/reset/confirm", methods=["POST"])
def confirm_reset():
    token = request.json["token"]
    new_password = request.json["new_password"]

    record = RESET_TOKENS.get(token)
    if not record or record["expires_at"] < time.time():
        return jsonify({"error": "invalid or expired token"}), 400

    USERS[record["username"]]["password"] = new_password
    del RESET_TOKENS[token]  # single use
    return jsonify({"status": "password updated"})
