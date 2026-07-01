"""Profile update endpoint. FIXED: only an explicit whitelist of
self-editable fields can be updated; role changes require a separate
admin-only endpoint."""
from flask import Flask, request, session, jsonify

app = Flask(__name__)

USERS = {
    1: {"username": "alice", "role": "user", "bio": ""},
}

SELF_EDITABLE_FIELDS = {"bio"}


@app.route("/profile", methods=["PATCH"])
def update_profile():
    user_id = session.get("user_id", 1)
    user = USERS[user_id]

    updates = {k: v for k, v in request.json.items() if k in SELF_EDITABLE_FIELDS}
    user.update(updates)
    return jsonify(user)


@app.route("/admin/users/<int:user_id>/role", methods=["PATCH"])
def change_role(user_id):
    caller = USERS.get(session.get("user_id"))
    if not caller or caller["role"] != "admin":
        return jsonify({"error": "forbidden"}), 403

    USERS[user_id]["role"] = request.json["role"]
    return jsonify(USERS[user_id])
