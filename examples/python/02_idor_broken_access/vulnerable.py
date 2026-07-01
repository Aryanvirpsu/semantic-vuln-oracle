"""Order lookup service. VULNERABLE: any logged-in user can view or
cancel ANY order by guessing/incrementing the order_id -- there is no
check that the order belongs to the caller (IDOR)."""
from flask import Flask, session, jsonify

app = Flask(__name__)

ORDERS = {
    101: {"user_id": 1, "total": 42.50, "status": "placed"},
    102: {"user_id": 2, "total": 15.00, "status": "placed"},
}


@app.route("/orders/<int:order_id>")
def get_order(order_id):
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "not found"}), 404
    # No check that order["user_id"] == session["user_id"].
    return jsonify(order)


@app.route("/orders/<int:order_id>/cancel", methods=["POST"])
def cancel_order(order_id):
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "not found"}), 404
    order["status"] = "cancelled"
    return jsonify(order)
