from flask import Flask, render_template, redirect, url_for, request, flash, send_file, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_jwt_extended import JWTManager, create_access_token, create_refresh_token, jwt_required, get_jwt_identity
from datetime import datetime
import stripe
import paypalrestsdk
import os

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "supersecretkey")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///invoicing.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY", "jwtsecret")

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
jwt = JWTManager(app)

stripe.api_key = os.environ.get("STRIPE_SECRET_KEY")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET")

paypalrestsdk.configure({
    "mode": os.environ.get("PAYPAL_MODE", "sandbox"),
    "client_id": os.environ.get("PAYPAL_CLIENT_ID"),
    "client_secret": os.environ.get("PAYPAL_CLIENT_SECRET")
})

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), nullable=False, unique=True)
    password = db.Column(db.String(150), nullable=False)
    invoices = db.relationship("Invoice", backref="owner", lazy=True)

class Invoice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    amount = db.Column(db.Float, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    paid = db.Column(db.Boolean, default=False, nullable=False)
    paid_at = db.Column(db.DateTime, nullable=True)
    payment_provider = db.Column(db.String(50), nullable=True)
    payment_id = db.Column(db.String(200), nullable=True)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route("/")
def home():
    return redirect(url_for("dashboard")) if current_user.is_authenticated else redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username, password = request.form["username"], request.form["password"]
        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
            return redirect(url_for("register"))
        hashed_pw = bcrypt.generate_password_hash(password).decode("utf-8")
        db.session.add(User(username=username, password=hashed_pw))
        db.session.commit()
        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = User.query.filter_by(username=request.form["username"]).first()
        if user and bcrypt.check_password_hash(user.password, request.form["password"]):
            login_user(user)
            return redirect(url_for("dashboard"))
        flash("Invalid credentials.", "danger")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", invoices=current_user.invoices)

@app.route("/invoice/new", methods=["GET", "POST"])
@login_required
def new_invoice():
    if request.method == "POST":
        invoice = Invoice(client=request.form["client"], description=request.form["description"], amount=float(request.form["amount"]), user_id=current_user.id)
        db.session.add(invoice)
        db.session.commit()
        return redirect(url_for("dashboard"))
    return render_template("new_invoice.html")

@app.route("/invoice/<int:invoice_id>")
@login_required
def view_invoice(invoice_id):
    return render_template("invoice_view.html", invoice=Invoice.query.get_or_404(invoice_id))

@app.route("/invoice/<int:invoice_id>/download")
@login_required
def download_invoice(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)
    rendered = render_template("invoice_template.html", invoice=invoice)
    pdf_path = f"invoice_{invoice.id}.pdf"
    with open(pdf_path, "w") as f:
        f.write(rendered)
    return send_file(pdf_path, as_attachment=True)

@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json()
    user = User.query.filter_by(username=data.get("username")).first()
    if user and bcrypt.check_password_hash(user.password, data.get("password")):
        return {"access_token": create_access_token(identity=user.id), "refresh_token": create_refresh_token(identity=user.id)}, 200
    return {"error": "Invalid credentials"}, 401

@app.route("/pay/stripe/create-session/<int:invoice_id>", methods=["POST"])
@login_required
def create_stripe_session(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)
    if invoice.user_id != current_user.id or invoice.paid:
        return {"error": "Unauthorized or already paid"}, 403
    session = stripe.checkout.Session.create(
        payment_method_types=["card"],
        mode="payment",
        line_items=[{"price_data": {"currency": "usd", "product_data": {"name": f"Invoice {invoice.id}"}, "unit_amount": int(invoice.amount*100)}, "quantity": 1}],
        metadata={"invoice_id": str(invoice.id)},
        success_url="http://localhost:5000/dashboard",
        cancel_url="http://localhost:5000/dashboard",
    )
    return {"url": session.url}

@app.route("/webhook/stripe", methods=["POST"])
def stripe_webhook():
    payload, sig = request.data, request.headers.get("Stripe-Signature")
    try:
        event = stripe.Webhook.construct_event(payload, sig, STRIPE_WEBHOOK_SECRET)
    except Exception:
        return "", 400
    if event["type"] == "checkout.session.completed":
        invoice = Invoice.query.get(int(event["data"]["object"]["metadata"]["invoice_id"]))
        if invoice:
            invoice.paid, invoice.paid_at, invoice.payment_provider = True, datetime.utcnow(), "stripe"
            db.session.commit()
    return "", 200

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
