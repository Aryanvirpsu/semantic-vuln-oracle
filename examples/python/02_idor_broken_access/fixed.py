"""Order lookup service. FIXED: every access to an order verifies the
order belongs to the currently authenticated user before returning or
mutating it."""
from flask import Flask, session, jsonify

app = Flask(__name__)

ORDERS = {
    101: {"user_id": 1, "total": 42.50, "status": "placed"},
    102: {"user_id": 2, "total": 15.00, "status": "placed"},
}


def owns_order(order):
    return order is not None and order["user_id"] == session.get("user_id")


@app.route("/orders/<int:order_id>")
def get_order(order_id):
    order = ORDERS.get(order_id)
    if not owns_order(order):
        return jsonify({"error": "forbidden"}), 403
    return jsonify(order)


@app.route("/orders/<int:order_id>/cancel", methods=["POST"])
def cancel_order(order_id):
    order = ORDERS.get(order_id)
    if not owns_order(order):
        return jsonify({"error": "forbidden"}), 403
    order["status"] = "cancelled"
    return jsonify(order)
