"""Profile update endpoint. VULNERABLE: mass assignment lets a caller
set ANY field on their own user record, including "role" -- a regular
user can PATCH their own profile with {"role": "admin"} to self-escalate."""
from flask import Flask, request, session, jsonify

app = Flask(__name__)

USERS = {
    1: {"username": "alice", "role": "user", "bio": ""},
}


@app.route("/profile", methods=["PATCH"])
def update_profile():
    user_id = session.get("user_id", 1)
    user = USERS[user_id]
    # Blindly applies every field the client sent, with no field
    # whitelist -- role, permissions, etc. are all writable.
    user.update(request.json)
    return jsonify(user)
