import os
import uuid
import base64
import requests
import json
from io import BytesIO
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, send_from_directory, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from weasyprint import HTML
from werkzeug.middleware.proxy_fix import ProxyFix
import pytz

# --- Messaging SDKs (Resend + Twilio) ---
import resend
from twilio.rest import Client as TwilioClient
from twilio.base.exceptions import TwilioRestException

# --- Firebase Admin SDK (Unified One Login) ---
import firebase_admin
from firebase_admin import credentials, auth

# --- App Configuration ---
load_dotenv()
app = Flask(__name__)

# Essential for handling HTTPS behind Nginx
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# Database Setup (Local PostgreSQL on EC2)
DATABASE_URL = os.environ.get('DATABASE_URL', 'postgresql+psycopg://inwittix_user:password@localhost:5432/inwittix')
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

app.config['SQLALCHEMY_DATABASE_URI'] = DATABASE_URL
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'default-dev-secret-key-123')
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', '/var/data/uploads')
app.config['MAX_CONTENT_LENGTH'] = 4 * 1024 * 1024
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg'}

# Domain & SSL Configuration
app.config['PREFERRED_URL_SCHEME'] = 'https'
if os.environ.get('SERVER_NAME'):
    app.config['SERVER_NAME'] = os.environ.get('SERVER_NAME')

# One Login Shared Cookie Name (used when Inwit Streaming & Inwit Tix share a root domain)
INWIT_SESSION_COOKIE_NAME = os.environ.get('INWIT_SESSION_COOKIE_NAME', 'inwit_session')

# Airtel Money Credentials
AIRTEL_CLIENT_ID = os.environ.get('AIRTEL_CLIENT_ID', 'deb7ec0c-a55e-4e89-85aa-2ffac3bdfbcb')
AIRTEL_CLIENT_SECRET = os.environ.get('AIRTEL_CLIENT_SECRET', '246f724c-c42e-4ef7-90a3-a03c20868e26')
AIRTEL_BASE_URL = os.environ.get('AIRTEL_BASE_URL', 'https://openapiuat.airtel.co.zm')
AIRTEL_COUNTRY = "ZM"
AIRTEL_CURRENCY = "ZMW"

# Resend Email Configuration (Existing Resend Account)
resend.api_key = os.environ.get('RESEND_API_KEY')
RESEND_FROM_EMAIL = os.environ.get('RESEND_FROM_EMAIL', 'Inwit Tix <hello@tix.inwitsystems.com>')

# Twilio WhatsApp Configuration
TWILIO_ACCOUNT_SID = os.environ.get('TWILIO_ACCOUNT_SID')
TWILIO_AUTH_TOKEN = os.environ.get('TWILIO_AUTH_TOKEN')
TWILIO_WHATSAPP_FROM = os.environ.get('TWILIO_WHATSAPP_FROM', 'whatsapp:+14155238886')

# --- FIREBASE INITIALIZATION ---
try:
    firebase_cred_json = os.environ.get('FIREBASE_CRED_JSON')
    firebase_cred_path = os.environ.get('FIREBASE_CREDENTIALS', 'serviceAccountKey.json')

    if firebase_cred_json:
        cred_dict = json.loads(firebase_cred_json)
        cred = credentials.Certificate(cred_dict)
        firebase_admin.initialize_app(cred)
        print("Firebase initialized from FIREBASE_CRED_JSON.")
    elif os.path.exists(firebase_cred_path):
        cred = credentials.Certificate(firebase_cred_path)
        firebase_admin.initialize_app(cred)
        print(f"Firebase initialized from {firebase_cred_path}.")
    else:
        print(f"WARNING: Firebase credentials not found ({firebase_cred_path} or FIREBASE_CRED_JSON).")
except ValueError:
    # Already initialized
    pass

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'


# --- Database Models ---

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    firebase_uid = db.Column(db.String(128), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=True)
    phone_number = db.Column(db.String(20), unique=True, nullable=True)
    username = db.Column(db.String(80), nullable=True)

    role = db.Column(db.String(20), default='user')  # user, organizer, admin
    approval_status = db.Column(db.String(20), default='approved')
    is_suspended = db.Column(db.Boolean, default=False, nullable=False)

    events = db.relationship('Event', backref='creator', lazy=True)
    tickets = db.relationship('Ticket', backref='owner', lazy=True)


class Event(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    venue = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(50), default='Other')
    event_datetime = db.Column(db.DateTime, nullable=False)
    artwork = db.Column(db.String(100), nullable=False, default='default.jpg')
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    price_ordinary = db.Column(db.Float, default=0.0)
    price_vip = db.Column(db.Float, default=0.0)
    price_vvip = db.Column(db.Float, default=0.0)
    is_featured = db.Column(db.Boolean, default=False)


class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ticket_uid = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    is_scanned = db.Column(db.Boolean, default=False)
    ticket_type = db.Column(db.String(50), nullable=False)
    price_paid = db.Column(db.Float, nullable=False)
    payment_status = db.Column(db.String(20), default='pending')
    buyer_phone = db.Column(db.String(20), nullable=True)
    airtel_id = db.Column(db.String(100), nullable=True)
    partner_id = db.Column(db.String(100), unique=True, nullable=False)
    event_id = db.Column(db.Integer, db.ForeignKey('event.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    event = db.relationship('Event', backref='tickets')


# --- AUTO-INITIALIZE LOCAL POSTGRESQL DATABASE ---
with app.app_context():
    try:
        db.create_all()
        admin_email = "admin@inwittix.com"
        if not User.query.filter_by(email=admin_email).first():
            new_admin = User(
                username="System Admin",
                email=admin_email,
                firebase_uid="admin_setup_uid_12345",
                role="admin",
                approval_status="approved",
                is_suspended=False
            )
            db.session.add(new_admin)
            db.session.commit()
            print(f"Created default admin user: {admin_email}")
    except Exception as e:
        print(f"Database auto-init skipped or failed: {e}")


# --- Template Filters & Context ---

@app.template_filter('to_local_time')
def to_local_time_filter(dt, fmt='%d %b %Y, %I:%M %p'):
    if not dt:
        return ""
    tz = pytz.timezone('Africa/Lusaka')
    if dt.tzinfo is None:
        dt = pytz.utc.localize(dt)
    return dt.astimezone(tz).strftime(fmt)


@app.context_processor
def inject_now():
    return {
        'current_year': datetime.now().year,
        'current_user': current_user
    }


# --- CLI Commands ---

@app.cli.command("init-db")
def init_db():
    with app.app_context():
        db.create_all()
    print("Database initialized on local PostgreSQL.")


# --- Helper Functions ---

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def format_zm_e164(phone):
    """Normalizes Zambian numbers (e.g. 0977123456) to E.164 (+260977123456)."""
    if not phone:
        return None
    cleaned = ''.join(ch for ch in str(phone) if ch.isdigit() or ch == '+')
    if cleaned.startswith('+'):
        return cleaned
    if cleaned.startswith('260'):
        return f"+{cleaned}"
    if cleaned.startswith('0') and len(cleaned) == 10:
        return f"+260{cleaned[1:]}"
    if len(cleaned) == 9:
        return f"+260{cleaned}"
    return f"+{cleaned}"


def sync_firebase_user(decoded_token, requested_role='user'):
    """Finds or creates a local Inwit Tix user from a verified Firebase token."""
    uid = decoded_token.get('uid')
    email = decoded_token.get('email')
    phone_number = decoded_token.get('phone_number')
    display_name = decoded_token.get('name')

    user = User.query.filter_by(firebase_uid=uid).first()
    if not user:
        base_username = display_name or (email.split('@')[0] if email else f"User_{uid[:6]}")
        approval_status = 'pending' if requested_role == 'organizer' else 'approved'
        user = User(
            firebase_uid=uid,
            email=email,
            phone_number=phone_number,
            username=base_username,
            role=requested_role,
            approval_status=approval_status
        )
        db.session.add(user)
        db.session.commit()
    else:
        changed = False
        if email and not user.email:
            user.email = email
            changed = True
        if phone_number and not user.phone_number:
            user.phone_number = phone_number
            changed = True
        if changed:
            db.session.commit()

    return user


def generate_qr_code(ticket_uid):
    import qrcode
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(ticket_uid)
    qr.make(fit=True)
    img = qr.make_image(fill='black', back_color='white')
    buffered = BytesIO()
    img.save(buffered, format="PNG")
    return base64.b64encode(buffered.getvalue()).decode("utf-8")


# --- Resend Email Helpers ---

def send_resend_email(to_email, subject, html_body, attachments=None):
    """Sends transactional emails using your existing Resend account."""
    if not resend.api_key:
        print("RESEND_API_KEY is not set. Skipping email.")
        return False
    if not to_email:
        return False

    try:
        params = {
            "from": RESEND_FROM_EMAIL,
            "to": [to_email],
            "subject": subject,
            "html": html_body,
        }
        if attachments:
            params["attachments"] = attachments

        response = resend.Emails.send(params)
        print(f"Resend email sent to {to_email}: {response}")
        return True
    except Exception as e:
        print(f"Resend email error: {e}")
        return False


def create_and_email_ticket(ticket):
    """Generates the PDF ticket and emails it via Resend."""
    if not ticket.owner.email:
        print("User has no email registered via Firebase. Skipping ticket email.")
        return False

    try:
        qr_code_img = generate_qr_code(ticket.ticket_uid)
        logo_url = url_for('static', filename='logo.png', _external=True)
        html_for_pdf = render_template('ticket_pdf.html', ticket=ticket, qr_code_img=qr_code_img, logo_path=logo_url)
        pdf_bytes = HTML(string=html_for_pdf, base_url=request.url_root).write_pdf()
        email_html = render_template('email_ticket.html', ticket=ticket, logo_url=logo_url)

        attachments = [{
            "filename": f"inwit-ticket-{ticket.id}.pdf",
            "content": list(pdf_bytes)
        }]
        return send_resend_email(
            to_email=ticket.owner.email,
            subject=f"Your Ticket for {ticket.event.name}",
            html_body=email_html,
            attachments=attachments
        )
    except Exception as e:
        print(f"Ticket PDF / Resend error: {e}")
        return False


def send_organizer_approval_email(user):
    """Notifies an organizer via Resend when their account is approved."""
    if not user.email:
        return False
    html_body = f"""
    <div style="font-family: sans-serif; color: #1f2937; max-width: 600px; margin: auto;">
        <h2 style="color: #002366;">Organizer Account Approved!</h2>
        <p>Hello {user.username or 'Organizer'},</p>
        <p>Your Inwit Tix organizer account has been approved. You can now create and manage events on Inwit Tix.</p>
        <p><a href="{url_for('create_event', _external=True)}" style="display:inline-block;padding:10px 20px;background:#002366;color:#fff;text-decoration:none;border-radius:6px;">Create Your First Event</a></p>
    </div>
    """
    return send_resend_email(user.email, "Your Inwit Tix Organizer Account is Approved", html_body)


# --- Twilio WhatsApp Receipt Helper ---

def send_whatsapp_receipt(ticket):
    """
    Sends a WhatsApp receipt via Twilio after a successful ticket purchase.
    Gracefully handles Twilio Error 63024 (recipient not registered on WhatsApp).
    """
    if not (TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN and TWILIO_WHATSAPP_FROM):
        print("Twilio WhatsApp credentials not configured. Skipping WhatsApp receipt.")
        return False

    raw_phone = ticket.buyer_phone or ticket.owner.phone_number
    e164_phone = format_zm_e164(raw_phone)
    if not e164_phone:
        print("No phone number available for WhatsApp receipt.")
        return False

    try:
        client = TwilioClient(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
        ticket_url = url_for('view_ticket', ticket_id=ticket.id, _external=True)
        event_time = to_local_time_filter(ticket.event.event_datetime, '%a, %d %b %Y at %I:%M %p')

        body = (
            f"*Inwit Tix Payment Receipt*\n\n"
            f"Hi {ticket.owner.username or 'there'}, your ticket is confirmed!\n\n"
            f"*Event:* {ticket.event.name}\n"
            f"*Date:* {event_time}\n"
            f"*Venue:* {ticket.event.venue}\n"
            f"*Ticket Type:* {ticket.ticket_type}\n"
            f"*Amount Paid:* K{ticket.price_paid:.2f}\n"
            f"*Ticket UID:* {ticket.ticket_uid}\n\n"
            f"View your QR code ticket here:\n{ticket_url}"
        )

        message = client.messages.create(
            from_=TWILIO_WHATSAPP_FROM,
            to=f"whatsapp:{e164_phone}",
            body=body
        )
        print(f"Twilio WhatsApp receipt sent to {e164_phone} (SID: {message.sid})")
        return True

    except TwilioRestException as e:
        if e.code == 63024:
            print(f"Twilio 63024: Recipient {e164_phone} does not have an active WhatsApp account. Skipping silently.")
        else:
            print(f"Twilio WhatsApp error ({e.code}): {e.msg}")
        return False
    except Exception as e:
        print(f"Unexpected WhatsApp receipt error: {e}")
        return False


# --- Airtel API Helpers ---

def get_airtel_token():
    url = f"{AIRTEL_BASE_URL}/auth/oauth2/token"
    payload = {
        "client_id": AIRTEL_CLIENT_ID,
        "client_secret": AIRTEL_CLIENT_SECRET,
        "grant_type": "client_credentials"
    }
    try:
        response = requests.post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=10)
        if response.status_code == 200:
            return response.json().get('access_token'), response.json()
        return None, response.json()
    except Exception as e:
        print(f"Airtel Auth Error: {e}")
        return None, {"error": str(e)}


def initiate_ussd_push(msisdn, amount, partner_id):
    token, auth_res = get_airtel_token()
    if not token:
        return {"error": "Auth Failed", "details": auth_res}, {"auth_status": "failed"}

    url = f"{AIRTEL_BASE_URL}/merchant/v1/payments/"
    headers = {
        "Content-Type": "application/json",
        "Accept": "*/*",
        "X-Country": AIRTEL_COUNTRY,
        "X-Currency": AIRTEL_CURRENCY,
        "Authorization": f"Bearer {token}"
    }

    clean_phone = msisdn.replace("+", "").replace(" ", "")
    if clean_phone.startswith('260'):
        clean_phone = clean_phone[3:]
    elif clean_phone.startswith('0'):
        clean_phone = clean_phone[1:]

    payload = {
        "reference": "Inwit Ticket Purchase",
        "subscriber": {
            "country": AIRTEL_COUNTRY,
            "currency": AIRTEL_CURRENCY,
            "msisdn": clean_phone
        },
        "transaction": {
            "amount": amount,
            "id": partner_id
        }
    }

    try:
        response = requests.post(url, json=payload, headers=headers, timeout=15)
        res_json = response.json()
        return res_json, payload
    except Exception as e:
        return {"error": str(e)}, payload


# --- ONE LOGIN: SEAMLESS SSO FROM INWIT STREAMING ---

@app.before_request
def auto_login_from_shared_cookie():
    """
    If Inwit Streaming and Inwit Tix share a root domain (e.g., .inwit.tv or .inwitsystems.com),
    silently authenticate the user from the shared Firebase session cookie.
    """
    if current_user.is_authenticated:
        return
    session_cookie = request.cookies.get(INWIT_SESSION_COOKIE_NAME)
    if not session_cookie:
        return
    try:
        decoded_claims = auth.verify_session_cookie(session_cookie, check_revoked=False)
        user = sync_firebase_user(decoded_claims)
        if not user.is_suspended:
            login_user(user, remember=True)
    except Exception:
        # Invalid or expired shared cookie; fall back to normal browsing/login
        pass


@app.route('/sso-callback', methods=['GET', 'POST'])
def sso_callback():
    """
    Seamless One Login handoff from Inwit Streaming across domains.
    Inwit Streaming redirects here with: /sso-callback?token=<FIREBASE_ID_TOKEN>&next=/
    """
    id_token = request.args.get('token') or (request.json.get('token') if request.is_json else request.form.get('token'))
    next_url = request.args.get('next') or url_for('index')

    # Prevent open redirects
    if not next_url.startswith('/'):
        next_url = url_for('index')

    if not id_token:
        return redirect(url_for('login'))

    try:
        decoded_token = auth.verify_id_token(id_token)
        user = sync_firebase_user(decoded_token)
        if user.is_suspended:
            flash('Your account has been suspended.', 'danger')
            return redirect(url_for('login'))

        login_user(user, remember=True)
        return redirect(next_url)
    except Exception as e:
        print(f"SSO Callback Error: {e}")
        flash('Session expired. Please sign in again.', 'warning')
        return redirect(url_for('login'))


# --- CORE ROUTES ---

@app.route('/')
def index():
    query = request.args.get('q', '')
    category = request.args.get('category', '')
    events_query = Event.query
    if query:
        events_query = events_query.filter(Event.name.ilike(f'%{query}%') | Event.venue.ilike(f'%{query}%'))
    if category:
        events_query = events_query.filter_by(category=category)
    events = events_query.order_by(Event.event_datetime.asc()).all()
    return render_template('index.html', events=events, query=query, category=category)


@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# --- FIREBASE UNIFIED AUTHENTICATION ---

@app.route('/login')
def login():
    if current_user.is_authenticated:
        return redirect(url_for('profile'))

    requested_role = request.args.get('role', 'user')
    return render_template('login.html', requested_role=requested_role)


@app.route('/api/firebase-login', methods=['POST'])
def firebase_login():
    """Receives the secure ID Token from the browser after Firebase Auth succeeds."""
    data = request.json or {}
    id_token = data.get('idToken')
    requested_role = data.get('role', 'user')

    if not id_token:
        return jsonify({"error": "No token provided"}), 400

    try:
        decoded_token = auth.verify_id_token(id_token)
        user = sync_firebase_user(decoded_token, requested_role=requested_role)

        if user.is_suspended:
            return jsonify({"error": "Account suspended", "redirect": url_for('login')}), 403

        login_user(user, remember=True)
        return jsonify({"status": "success", "redirect": url_for('profile')}), 200

    except Exception as e:
        print(f"Firebase Verify Error: {e}")
        return jsonify({"error": "Invalid authentication token"}), 401


@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('index'))


@app.route('/profile')
@login_required
def profile():
    return render_template('profile.html', tickets=current_user.tickets, events=current_user.events)


# --- ADMIN LOGIC ---

@app.route('/admin')
@login_required
def admin_dashboard():
    if current_user.role != 'admin':
        flash('Unauthorized access.', 'danger')
        return redirect(url_for('index'))

    users = User.query.all()
    events = Event.query.all()
    tickets = Ticket.query.all()

    total_revenue = sum(ticket.price_paid for ticket in tickets if ticket.payment_status == 'success')
    return render_template('admin_dashboard.html', users=users, events=events, tickets=tickets, total_revenue=total_revenue)


@app.route('/admin/approvals')
@login_required
def admin_approvals():
    if current_user.role != 'admin':
        flash('Unauthorized access.', 'danger')
        return redirect(url_for('index'))
    users = User.query.filter_by(role='organizer').order_by(User.id.desc()).all()
    return render_template('admin_approvals.html', users=users)


@app.route('/admin/users')
@login_required
def admin_users():
    if current_user.role != 'admin':
        flash('Unauthorized access.', 'danger')
        return redirect(url_for('index'))
    users = User.query.all()
    return render_template('admin_users.html', users=users)


@app.route('/admin/events')
@login_required
def admin_events():
    if current_user.role != 'admin':
        flash('Unauthorized access.', 'danger')
        return redirect(url_for('index'))
    events = Event.query.all()
    return render_template('admin_events.html', events=events)


# --- ADMIN ACTION ROUTES ---

@app.route('/admin/users/<int:user_id>/suspend', methods=['POST'])
@login_required
def suspend_user(user_id):
    if current_user.role != 'admin':
        return redirect(url_for('index'))
    user = User.query.get_or_404(user_id)
    if user.id != current_user.id:
        user.is_suspended = True
        db.session.commit()
    return redirect(url_for('admin_users'))


@app.route('/admin/users/<int:user_id>/unsuspend', methods=['POST'])
@login_required
def unsuspend_user(user_id):
    if current_user.role != 'admin':
        return redirect(url_for('index'))
    user = User.query.get_or_404(user_id)
    user.is_suspended = False
    db.session.commit()
    return redirect(url_for('admin_users'))


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@login_required
def delete_user(user_id):
    if current_user.role != 'admin':
        return redirect(url_for('index'))
    user = User.query.get_or_404(user_id)
    if user.id != current_user.id:
        try:
            db.session.delete(user)
            db.session.commit()
        except Exception:
            db.session.rollback()
    return redirect(url_for('admin_users'))


@app.route('/admin/users/<int:user_id>/approve', methods=['POST'])
@login_required
def approve_organizer(user_id):
    if current_user.role != 'admin':
        return redirect(url_for('index'))
    user = User.query.get_or_404(user_id)
    user.approval_status = 'approved'
    db.session.commit()
    send_organizer_approval_email(user)
    return redirect(url_for('admin_approvals'))


@app.route('/admin/events/<int:event_id>/toggle_feature', methods=['POST'])
@login_required
def toggle_feature_event(event_id):
    if current_user.role != 'admin':
        return redirect(url_for('index'))
    event = Event.query.get_or_404(event_id)
    event.is_featured = not event.is_featured
    db.session.commit()
    return redirect(url_for('admin_events'))


@app.route('/admin/events/<int:event_id>/delete', methods=['POST'])
@login_required
def delete_event(event_id):
    if current_user.role != 'admin':
        return redirect(url_for('index'))
    event = Event.query.get_or_404(event_id)
    try:
        db.session.delete(event)
        db.session.commit()
    except Exception:
        db.session.rollback()
    return redirect(url_for('admin_events'))


# --- API & TESTING LOGIC ---

@app.route('/airtel-tester', methods=['GET', 'POST'])
def airtel_tester():
    test_result = None
    raw_req = None
    if request.method == 'POST':
        msisdn = request.form.get('phone')
        amount = float(request.form.get('amount', 1))
        partner_id = f"TEST-{uuid.uuid4().hex[:8]}"
        test_result, raw_req = initiate_ussd_push(msisdn, amount, partner_id)
    return render_template('airtel_tester.html', result=test_result, request_body=raw_req)


# --- EVENT & TICKETING LOGIC ---

@app.route('/create_event', methods=['GET', 'POST'])
@login_required
def create_event():
    if current_user.role == 'organizer' and current_user.approval_status != 'approved':
        flash('Your organizer account is pending approval. You cannot create events yet.', 'warning')
        return redirect(url_for('profile'))

    if request.method == 'POST':
        file = request.files['artwork']
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            unique_name = f"{uuid.uuid4().hex[:10]}_{filename}"
            if not os.path.exists(app.config['UPLOAD_FOLDER']):
                os.makedirs(app.config['UPLOAD_FOLDER'])
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_name))
            new_event = Event(
                name=request.form.get('name'),
                description=request.form.get('description'),
                venue=request.form.get('venue'),
                category=request.form.get('category'),
                event_datetime=datetime.strptime(request.form.get('event_datetime'), '%Y-%m-%dT%H:%M'),
                artwork=unique_name,
                creator=current_user,
                price_ordinary=float(request.form.get('price_ordinary') or 0),
                price_vip=float(request.form.get('price_vip') or 0),
                price_vvip=float(request.form.get('price_vvip') or 0)
            )
            db.session.add(new_event)
            db.session.commit()
            flash('Event created!', 'success')
            return redirect(url_for('index'))
    return render_template('create_event.html')


@app.route('/event/<int:event_id>')
def event_detail(event_id):
    event = Event.query.get_or_404(event_id)
    return render_template('event_detail.html', event=event)


@app.route('/purchase/<int:event_id>', methods=['POST'])
@login_required
def purchase_ticket(event_id):
    event = Event.query.get_or_404(event_id)
    ticket_type = request.form.get('ticket_type')

    phone = request.form.get('phone_number') or current_user.phone_number
    if not phone:
        flash("A phone number is required for Airtel Money.", "danger")
        return redirect(url_for('event_detail', event_id=event.id))

    price = 0
    if ticket_type == 'Ordinary':
        price = event.price_ordinary
    elif ticket_type == 'VIP':
        price = event.price_vip
    elif ticket_type == 'VVIP':
        price = event.price_vvip

    partner_id = str(uuid.uuid4())
    new_ticket = Ticket(
        owner=current_user,
        event=event,
        ticket_type=ticket_type,
        price_paid=price,
        buyer_phone=phone,
        partner_id=partner_id,
        payment_status='pending'
    )
    db.session.add(new_ticket)
    db.session.commit()

    res_data, payload = initiate_ussd_push(phone, price, partner_id)
    if isinstance(res_data, dict) and res_data.get('status', {}).get('success'):
        new_ticket.airtel_id = res_data.get('data', {}).get('transaction', {}).get('id')
        db.session.commit()
        flash(f'USSD Push sent! Enter PIN on your phone to pay K{price}.', 'info')
        return redirect(url_for('view_ticket', ticket_id=new_ticket.id))
    else:
        db.session.delete(new_ticket)
        db.session.commit()
        error_msg = res_data.get('status', {}).get('message', 'Airtel API Error') if isinstance(res_data, dict) else "Connection failed"
        flash(f'Payment Failed: {error_msg}', 'danger')
        return redirect(url_for('event_detail', event_id=event.id))


@app.route('/airtel/callback', methods=['POST'])
def airtel_callback():
    data = request.json or {}
    txn = data.get('transaction', {})
    partner_id = txn.get('id')
    status = txn.get('status')
    ticket = Ticket.query.filter_by(partner_id=partner_id).first()
    if ticket:
        if status == 'TS':
            ticket.payment_status = 'success'
            db.session.commit()
            # Deliver PDF ticket via Resend + WhatsApp receipt via Twilio (non-blocking on 63024)
            create_and_email_ticket(ticket)
            send_whatsapp_receipt(ticket)
        else:
            ticket.payment_status = 'failed'
            db.session.commit()
    return jsonify({"status": "ok"}), 200


@app.route('/ticket/<int:ticket_id>')
@login_required
def view_ticket(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    if ticket.owner != current_user:
        return "Unauthorized", 403
    qr_code_img = generate_qr_code(ticket.ticket_uid)
    return render_template('ticket.html', ticket=ticket, qr_code_img=qr_code_img)


@app.route('/ticket/download/<int:ticket_id>')
@login_required
def download_ticket(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    if ticket.owner != current_user:
        return "Unauthorized", 403
    qr_code_img = generate_qr_code(ticket.ticket_uid)
    logo_url = url_for('static', filename='logo.png', _external=True)
    html_out = render_template('ticket_pdf.html', ticket=ticket, qr_code_img=qr_code_img, logo_path=logo_url)
    pdf = HTML(string=html_out, base_url=request.url_root).write_pdf()
    return send_file(BytesIO(pdf), mimetype='application/pdf', as_attachment=True, download_name=f'ticket-{ticket.id}.pdf')


@app.route('/ticket/email/<int:ticket_id>')
@login_required
def resend_email_ticket(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    if ticket.owner != current_user:
        return "Unauthorized", 403

    if not current_user.email:
        flash('You must add an email to your profile to receive digital tickets.', 'warning')
        return redirect(url_for('view_ticket', ticket_id=ticket.id))

    if ticket.payment_status != 'success':
        flash('Ticket must be paid before emailing.', 'warning')
    else:
        if create_and_email_ticket(ticket):
            flash('Ticket emailed successfully via Resend!', 'success')
        else:
            flash('Error sending email.', 'danger')
    return redirect(url_for('view_ticket', ticket_id=ticket.id))


@app.route('/ticket/whatsapp/<int:ticket_id>')
@login_required
def resend_whatsapp_receipt(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    if ticket.owner != current_user:
        return "Unauthorized", 403

    if ticket.payment_status != 'success':
        flash('Ticket must be paid before sending a WhatsApp receipt.', 'warning')
    else:
        if send_whatsapp_receipt(ticket):
            flash('WhatsApp receipt sent!', 'success')
        else:
            flash('Could not send WhatsApp receipt (number may not be on WhatsApp).', 'warning')
    return redirect(url_for('view_ticket', ticket_id=ticket.id))


@app.route('/scan')
@login_required
def scanner():
    if current_user.role not in ['organizer', 'admin']:
        flash('Unauthorized access.', 'danger')
        return redirect(url_for('index'))
    return render_template('scan.html')


@app.route('/verify_ticket', methods=['POST'])
@login_required
def verify_ticket():
    ticket_uid = request.form.get('ticket_uid')
    ticket = Ticket.query.filter_by(ticket_uid=ticket_uid).first()
    if not ticket:
        flash("Invalid Ticket UID.", 'danger')
    elif ticket.is_scanned:
        flash(f"Already Scanned! Used by {ticket.owner.username}.", 'warning')
    elif ticket.payment_status != 'success':
        flash("Unpaid Ticket.", 'danger')
    else:
        ticket.is_scanned = True
        db.session.commit()
        flash(f"Valid! Welcome {ticket.owner.username}.", 'success')
    return redirect(url_for('scanner'))


@app.route('/help')
def help_page():
    return render_template('help.html')


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
