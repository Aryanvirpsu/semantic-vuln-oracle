"""Tiny admin panel. FIXED: delete_user verifies the caller's session
role is admin before performing the privileged action."""
from flask import Flask, session, jsonify

app = Flask(__name__)

USERS = {
    1: {"username": "alice", "role": "admin"},
    2: {"username": "bob", "role": "user"},
}


def current_user():
    uid = session.get("user_id")
    return USERS.get(uid)


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
    caller = current_user()
    if not caller or caller["role"] != "admin":
        return jsonify({"error": "forbidden"}), 403

    if user_id in USERS:
        del USERS[user_id]
        return jsonify({"status": "deleted", "user_id": user_id})
    return jsonify({"error": "not found"}), 404


@app.route("/dashboard")
def dashboard():
    caller = current_user()
    if not caller or caller["role"] != "admin":
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"users": USERS})
