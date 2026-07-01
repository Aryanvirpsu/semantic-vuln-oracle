"""Tiny admin panel. VULNERABLE: delete_user performs a privileged action
with no authorization check at all."""
from flask import Flask, session, jsonify

app = Flask(__name__)

USERS = {
    1: {"username": "alice", "role": "admin"},
    2: {"username": "bob", "role": "user"},
}


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
    # Any authenticated (or unauthenticated) caller can hit this route
    # and delete an arbitrary account -- there is no check that the
    # current session belongs to an admin.
    if user_id in USERS:
        del USERS[user_id]
        return jsonify({"status": "deleted", "user_id": user_id})
    return jsonify({"error": "not found"}), 404


@app.route("/dashboard")
def dashboard():
    return jsonify({"users": USERS})
