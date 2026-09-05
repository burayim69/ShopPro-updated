from datetime import datetime, date, timedelta
import os 
import os
from dotenv import load_dotenv
load_dotenv()
import csv
import re
import shutil
import uuid
import json
import subprocess
import secrets
import tempfile
from decimal import Decimal, ROUND_HALF_UP
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest
from io import StringIO
from flask import Flask, flash, redirect, render_template, request, session, url_for, make_response, send_file
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text, inspect
from sqlalchemy.orm import synonym
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from openpyxl import load_workbook

app = Flask(__name__) 

# Configs loaded from environment variables
# --- Configs loaded from environment variables ---
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-key-fallback')

# --- Database configuration: PostgreSQL only, no SQLite fallback ---
# --- Database configuration: PostgreSQL only, no SQLite fallback ---
database_url = os.getenv("DATABASE_URL") or os.getenv("POSTGRESQL_URL")
if not database_url:
    raise RuntimeError("DATABASE_URL is not set in environment variables.")

# Fix URL scheme for SQLAlchemy compatibility
if database_url.startswith('postgres://'):
    database_url = database_url.replace('postgres://', 'postgresql+psycopg2://', 1)
elif database_url.startswith('postgresql://'):
    database_url = database_url.replace('postgresql://', 'postgresql+psycopg2://', 1)

if not database_url.startswith('postgresql'):
    raise RuntimeError("DATABASE_URL must be a PostgreSQL connection string. SQLite is not supported.")

app.config['SQLALCHEMY_DATABASE_URI'] = database_url
if not database_url.startswith('postgresql'):
    raise RuntimeError(
        "DATABASE_URL must be a PostgreSQL connection string "
        "(postgresql:// or postgresql+psycopg2://). SQLite is not supported."
    )

app.config['SQLALCHEMY_DATABASE_URI'] = database_url

# --- ProxyFix for reverse proxies (Render, Railway, Heroku, NGINX) ---
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'pool_pre_ping': True,   # avoids errors from connections the DB host silently closed
    'pool_recycle': 280,     # recycle before typical managed-Postgres idle timeouts (~300s)
}
app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'static', 'uploads')
app.config['ALLOWED_EXTENSIONS'] = {'png', 'jpg', 'jpeg', 'pdf', 'xlsx', 'xls'}
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024  # 8 MB upload limit

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.instance_path, exist_ok=True)

def get_or_create_secret_key():
    """Prefer a SECRET_KEY from the environment for real deployments. If none is
    set, persist a generated one to disk so sessions survive process restarts
    instead of silently invalidating on every reboot."""
    env_key = os.environ.get('SECRET_KEY')
    if env_key:
        return env_key
    key_path = os.path.join(app.instance_path, 'secret_key')
    if os.path.exists(key_path):
        with open(key_path, 'r') as key_file:
            return key_file.read().strip()
    generated_key = secrets.token_urlsafe(48)
    with open(key_path, 'w') as key_file:
        key_file.write(generated_key)
    return generated_key


app.config['SECRET_KEY'] = get_or_create_secret_key()

# --- Session & Remember Me Cookie Hardening ---
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# Secure cookies check explicitly configured via environment variable or default to true in production deployments.
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('SESSION_COOKIE_SECURE', 'true').lower() == 'true'

# --- Remember Me Cookie Configuration (30 Days) ---
app.config['REMEMBER_COOKIE_DURATION'] = timedelta(days=30)
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_SECURE'] = app.config['SESSION_COOKIE_SECURE']

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# --- CSRF protection: every POST form must carry a valid csrf_token ---
csrf = CSRFProtect(app)

# --- Login throttling to slow down brute-force credential guessing ---
limiter = Limiter(get_remote_address, app=app, default_limits=[])


# --- HTTP Security Headers ---
@app.after_request
def add_security_headers(response):
    """Add standard security headers to protect against framing and MIME sniffing."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    if request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']


def secure_upload_name(filename):
    """Return a collision-resistant safe filename for uploaded receipts."""
    safe_name = secure_filename(filename or '')
    if not safe_name:
        return None
    return f"{uuid.uuid4().hex}_{safe_name}"


def valid_password(password):
    """Require a reasonably strong password for new/changed credentials."""
    if not password or len(password) < 8:
        return False
    return bool(re.search(r'[A-Za-z]', password) and re.search(r'\d', password))


def upload_backup_to_google_drive(backup_path):
    """Upload a backup using a Google OAuth refresh token stored outside the app."""
    required = ('GOOGLE_DRIVE_CLIENT_ID', 'GOOGLE_DRIVE_CLIENT_SECRET', 'GOOGLE_DRIVE_REFRESH_TOKEN')
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise RuntimeError('Google Drive backup is not configured. Missing: ' + ', '.join(missing))
    token_request = urlrequest.Request(
        'https://oauth2.googleapis.com/token',
        data=urlparse.urlencode({'client_id': os.environ['GOOGLE_DRIVE_CLIENT_ID'], 'client_secret': os.environ['GOOGLE_DRIVE_CLIENT_SECRET'], 'refresh_token': os.environ['GOOGLE_DRIVE_REFRESH_TOKEN'], 'grant_type': 'refresh_token'}).encode(),
        headers={'Content-Type': 'application/x-www-form-urlencoded'},
    )
    try:
        with urlrequest.urlopen(token_request, timeout=20) as response:
            access_token = json.load(response)['access_token']
        metadata = {'name': os.path.basename(backup_path), 'mimeType': 'application/octet-stream'}
        folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
        if folder_id:
            metadata['parents'] = [folder_id]
        boundary = 'shoppro-' + uuid.uuid4().hex
        with open(backup_path, 'rb') as backup_file:
            body = (f'--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'.encode() + json.dumps(metadata).encode() + f'\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + backup_file.read() + f'\r\n--{boundary}--\r\n'.encode())
        upload_request = urlrequest.Request(
            'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name', data=body,
            headers={'Authorization': f'Bearer {access_token}', 'Content-Type': f'multipart/related; boundary={boundary}'},
        )
        with urlrequest.urlopen(upload_request, timeout=60) as response:
            return json.load(response)
    except (urlerror.URLError, urlerror.HTTPError, KeyError) as exc:
        raise RuntimeError(f'Google Drive upload failed: {exc}') from exc


def create_database_backup():
    """Create a pg_dump backup of the configured PostgreSQL database."""
    engine = db.engine
    if engine.url.get_backend_name() != 'postgresql':
        raise RuntimeError(f"Database backups are not implemented for {engine.url.get_backend_name()}.")

    pg_dump = shutil.which('pg_dump')
    if not pg_dump:
        raise RuntimeError(
            'pg_dump is not installed on this server. On Render/Railway it ships '
            'with the standard Python image; if it is missing, add the postgresql-client '
            'package to your build step.'
        )

    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    backup_path = os.path.join(app.instance_path, f'shoppro_backup_{stamp}.dump')
    command = [pg_dump, '--format=custom', '--file', backup_path]
    if engine.url.host:
        command += ['--host', engine.url.host]
    if engine.url.port:
        command += ['--port', str(engine.url.port)]
    if engine.url.username:
        command += ['--username', engine.url.username]
    command.append(engine.url.database)

    env = os.environ.copy()
    if engine.url.password:
        env['PGPASSWORD'] = engine.url.password
    try:
        subprocess.run(command, env=env, check=True, capture_output=True, text=True, timeout=120)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or '').strip()
        raise RuntimeError(f'PostgreSQL backup failed: {detail or exc}') from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError('PostgreSQL backup timed out.') from exc
    return backup_path


def money(value):
    """Calculate currency in decimal dollars, rounded to cents."""
    return Decimal(str(value)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)


def parse_nonnegative_number(value, field_name):
    """Return a non-negative number from a form field, or None when invalid."""
    try:
        number = float((value or '').strip())
    except (TypeError, ValueError):
        flash(f'{field_name} must be a number, for example 10 or 10.5.', 'danger')
        return None

    if number < 0:
        flash(f'{field_name} cannot be negative.', 'danger')
        return None

    return number


def parse_quantity_with_unit(value, field_name, default_unit='units'):
    """Parse entries such as '10', '10 dozen', or '2.5 kg'."""
    match = re.fullmatch(r'\s*(\d+(?:\.\d+)?)\s*([A-Za-z]+)?\s*', value or '')
    if not match:
        flash(f'{field_name} must look like 10, 10 dozen, or 2.5 kg.', 'danger')
        return None, None

    quantity = float(match.group(1))
    if quantity < 0:
        flash(f'{field_name} cannot be negative.', 'danger')
        return None, None

    return quantity, (match.group(2) or default_unit).lower()


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    must_change_password = db.Column(db.Boolean, nullable=False, default=False, server_default='0')


class Category(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50), nullable=False)
    stock = db.Column(db.Float, nullable=False, default=0.0)
    original_stock = db.Column(db.Float, nullable=False, default=0.0)
    unit = db.Column(db.String(20), nullable=False, default='units', server_default='units')
    stock_unit = synonym('unit')
    price = db.Column(db.Float, nullable=False, default=0.0)
    cost_price = db.Column(db.Float, nullable=False, default=0.0, server_default='0')
    sku = db.Column(db.String(60), nullable=True)
    supplier = db.Column(db.String(100), nullable=True)
    shelf_location = db.Column(db.String(60), nullable=True)
    min_stock = db.Column(db.Float, nullable=False, default=0.0, server_default='0')
    expiration_date = db.Column(db.Date, nullable=True)


class Sale(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    product_name = db.Column(db.String(100), nullable=False)
    # Keep the section at the time of sale, even if the product is moved later.
    category = db.Column(db.String(50), nullable=True)
    quantity = db.Column(db.Float, nullable=False)
    unit_price = db.Column(db.Float, nullable=False)
    unit_cost = db.Column(db.Float, nullable=False, default=0.0, server_default='0')
    discount = db.Column(db.Float, nullable=False, default=0.0)
    total_price = db.Column(db.Float, nullable=False)
    payment_method = db.Column(db.String(20), nullable=False)
    receipt_image = db.Column(db.String(200), nullable=True)
    sold_by = db.Column(db.String(80), nullable=False)
    returned_quantity = db.Column(db.Float, nullable=False, default=0.0, server_default='0')
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class ReturnRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sale_id = db.Column(db.Integer, db.ForeignKey('sale.id'), nullable=True)
    product_name = db.Column(db.String(100), nullable=False)
    quantity = db.Column(db.Float, nullable=False)
    refund_amount = db.Column(db.Float, nullable=False)
    reason = db.Column(db.String(50), nullable=False)
    processed_by = db.Column(db.String(50), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class StockAdjustment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, nullable=False)
    product_name = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50), nullable=False)
    previous_stock = db.Column(db.Float, nullable=False)
    new_stock = db.Column(db.Float, nullable=False)
    reason = db.Column(db.String(50), nullable=False)
    note = db.Column(db.String(255), nullable=True)
    adjusted_by = db.Column(db.String(80), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class RestockRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, nullable=False, index=True)
    product_name = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50), nullable=False)
    quantity = db.Column(db.Float, nullable=False)
    unit = db.Column(db.String(20), nullable=False, default='units', server_default='units')
    previous_stock = db.Column(db.Float, nullable=False)
    new_stock = db.Column(db.Float, nullable=False)
    unit_cost = db.Column(db.Float, nullable=False, default=0.0, server_default='0')
    total_cost = db.Column(db.Float, nullable=False, default=0.0, server_default='0')
    supplier = db.Column(db.String(100), nullable=True)
    note = db.Column(db.String(255), nullable=True)
    restocked_by = db.Column(db.String(80), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class Expense(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    category = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='Paid')
    due_date = db.Column(db.Date, nullable=True)
    recorded_by = db.Column(db.String(80), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(255), nullable=False)
    username = db.Column(db.String(80), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


@app.before_request
def enforce_password_change():
    """Block navigation anywhere except the password-change flow itself
    while a default/generated password is still in use."""
    if not current_user.is_authenticated:
        return None
    allowed_endpoints = {'change_password', 'logout', 'static'}
    if getattr(current_user, 'must_change_password', False) and request.endpoint not in allowed_endpoints:
        flash('Please set a new password before continuing.', 'warning')
        return redirect(url_for('change_password'))
    return None


@app.route('/')
def index():
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    is_returning = session.get('visited_before', False)
    session['visited_before'] = True

    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''
        selected_role = (request.form.get('role') or '').strip().lower()
        remember = bool(request.form.get('remember'))

        if selected_role not in {'staff', 'employee'}:
            flash('Invalid portal type selected.', 'danger')
            return render_template('login.html', is_returning=is_returning)

        user = User.query.filter_by(username=username, role=selected_role).first()

        if user and check_password_hash(user.password, password):
            login_user(user, remember=remember)
            if user.must_change_password:
                flash('This is a default account password. Please set a new password to continue.', 'warning')
                return redirect(url_for('change_password'))
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid credentials or wrong portal type selected!', 'danger')

    return render_template('login.html', is_returning=is_returning)


@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        if not valid_password(new_password):
            flash('New password must be at least 8 characters and contain at least one letter and one number.', 'danger')
            return redirect(url_for('change_password'))
        if new_password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('change_password'))
        current_user.password = generate_password_hash(new_password)
        current_user.must_change_password = False
        db.session.add(ActivityLog(action=f"User {current_user.username} changed their password", username=current_user.username))
        db.session.commit()
        flash('Password updated successfully.', 'success')
        return redirect(url_for('dashboard'))
    return render_template('change_password.html', username=current_user.username, role=current_user.role)


@app.route('/dashboard')
@login_required
def dashboard():
    # Redirect employees to their personal dashboard
    if current_user.role == 'employee':
        return redirect(url_for('employee_dashboard'))
    
    # Staff dashboard (full view)
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    total_products = Product.query.count()
    all_products = Product.query.all()
    total_stock_count = sum(p.stock for p in all_products)

    total_revenue = db.session.query(db.func.sum(Sale.total_price)).scalar() or 0.0
    total_cost_of_goods = db.session.query(db.func.sum(Sale.unit_cost * (Sale.quantity - Sale.returned_quantity))).scalar() or 0.0
    total_expenses = db.session.query(db.func.sum(Expense.amount)).filter(Expense.status == 'Paid').scalar() or 0.0
    gross_profit = total_revenue - total_cost_of_goods
    net_profit = gross_profit - total_expenses
    
    categories = [c.name for c in Category.query.all()]
    category_stocks = {}
    for cat in categories:
        cat_products = Product.query.filter_by(category=cat).all()
        category_stocks[cat] = sum(cp.stock for cp in cat_products)
    
    low_stock_items = Product.query.filter(Product.stock <= Product.min_stock).order_by(Product.stock.asc()).all()
    recent_sales = Sale.query.order_by(Sale.timestamp.desc()).limit(5).all()
    
    today = date.today()
    thirty_days_from_now = today + timedelta(days=30)
    
    expired_items = Product.query.filter(Product.expiration_date.isnot(None), Product.expiration_date < today).all()
    expiring_soon_items = Product.query.filter(Product.expiration_date.isnot(None), Product.expiration_date >= today, Product.expiration_date <= thirty_days_from_now).all()
    
    unpaid_expenses = Expense.query.filter_by(status='Unpaid').all()
    today_start = datetime.combine(today, datetime.min.time())
    tomorrow_start = today_start + timedelta(days=1)
    today_revenue = db.session.query(db.func.sum(Sale.total_price)).filter(Sale.timestamp >= today_start, Sale.timestamp < tomorrow_start).scalar() or 0.0
    
    week_start = today - timedelta(days=today.weekday())
    all_sales = Sale.query.filter(Sale.timestamp >= datetime.combine(week_start, datetime.min.time())).all()
    weekly_revenue = [0.0] * 7
    for sale in all_sales:
        day_index = sale.timestamp.weekday()
        weekly_revenue[day_index] += sale.total_price
        
    return render_template('dashboard.html', 
                           username=current_user.username, 
                           role=current_user.role,
                           total_products=total_products,
                           total_stock=total_stock_count,
                           total_revenue=total_revenue,
                           total_cost_of_goods=total_cost_of_goods,
                           gross_profit=gross_profit,
                           total_expenses=total_expenses,
                           net_profit=net_profit,
                           category_stocks=category_stocks,
                           low_stock_items=low_stock_items,
                           recent_sales=recent_sales,
                           weekly_revenue_data=weekly_revenue,
                           expired_items=expired_items,
                           expiring_soon_items=expiring_soon_items,
                           unpaid_expenses=unpaid_expenses,
                           today_revenue=today_revenue,
                           low_stock_count=len(low_stock_items),
                           rent_status=get_rent_status(),
                           today=today)


@app.route('/products')
@login_required
def products():
    selected_category = request.args.get('category')
    search_query = request.args.get('search', '').strip()

    categories = [c.name for c in Category.query.all()]

    query = Product.query
    if selected_category:
        query = query.filter_by(category=selected_category)

    if search_query:
        query = query.filter(Product.name.ilike(f'%{search_query}%'))

    products_list = query.all()

    sale_token = str(uuid.uuid4())
    session['sale_token'] = sale_token
    return render_template(
        'products.html',
        products=products_list,
        categories=categories,
        selected_category=selected_category,
        search_query=search_query,
        username=current_user.username,
        role=current_user.role,
        sale_token=sale_token,
    )


@app.route('/bulk_update_category', methods=['POST'])
@login_required
def bulk_update_category():
    if current_user.role != 'staff':
        flash('Only staff can update product sections.', 'danger')
        return redirect(url_for('products'))

    product_ids = request.form.getlist('product_ids')
    category = (request.form.get('category') or '').strip()
    if not product_ids or not category:
        flash('Select at least one product and a destination section.', 'warning')
        return redirect(url_for('products'))

    if not Category.query.filter_by(name=category).first():
        flash('That section does not exist.', 'danger')
        return redirect(url_for('products'))

    products_to_update = Product.query.filter(Product.id.in_(product_ids)).all()
    for product in products_to_update:
        product.category = category
        db.session.add(ActivityLog(
            action=f'Moved product {product.name} to {category}',
            username=current_user.username,
        ))
    db.session.commit()
    flash(f'{len(products_to_update)} product(s) moved to {category}.', 'success')
    return redirect(url_for('products'))


@app.route('/add_category', methods=['POST'])
@login_required
def add_category():
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    
    category_name = request.form.get('category_name', '').strip()
    if category_name:
        exists = Category.query.filter_by(name=category_name).first()
        if not exists:
            new_cat = Category(name=category_name)
            db.session.add(new_cat)
            flash(f'Section "{category_name}" added successfully!', 'success')
            db.session.add(ActivityLog(action=f"Added new section/category: {category_name}", username=current_user.username))
            db.session.commit()
        else:
            flash('Category already exists.', 'warning')
    return redirect(url_for('products'))


@app.route('/sales')
@login_required
def sales_history():
    if current_user.role != 'staff':
        flash('Sales history is only available to staff.', 'danger')
        return redirect(url_for('products'))
    sales = Sale.query.order_by(Sale.timestamp.desc()).all()
    returns = ReturnRecord.query.order_by(ReturnRecord.timestamp.desc()).all()
    sale_sections = {sale.id: (sale.category or 'Uncategorized') for sale in sales}
    return_sections = {return_record.id: sale_sections.get(return_record.sale_id, 'Uncategorized') for return_record in returns}

    return render_template(
        'sales.html',
        sales=sales,
        returns=returns,
        return_sections=return_sections,
        username=current_user.username,
        role=current_user.role,
    )


@app.route('/reports')
@login_required
def reports():
    if current_user.role != 'staff':
        flash('Reports are only available to staff.', 'danger')
        return redirect(url_for('products'))
    period_days = request.args.get('period', '30')
    if period_days not in {'7', '30', '90', '365'}:
        period_days = '30'
    start = datetime.combine(date.today() - timedelta(days=int(period_days) - 1), datetime.min.time())
    sales = Sale.query.filter(Sale.timestamp >= start).order_by(Sale.timestamp.asc()).all()
    expenses_list = Expense.query.filter(Expense.timestamp >= start, Expense.status == 'Paid').all()
    revenue = sum(s.total_price for s in sales)
    cogs = sum(s.unit_cost * (s.quantity - s.returned_quantity) for s in sales)
    expenses_total = sum(expense.amount for expense in expenses_list)
    units_sold = sum(s.quantity - s.returned_quantity for s in sales)
    refunds = sum(s.unit_price * s.returned_quantity for s in sales)
    product_totals, payment_totals, daily_totals, category_totals = {}, {}, {}, {}
    for sale in sales:
        product_totals[sale.product_name] = product_totals.get(sale.product_name, 0) + sale.total_price
        payment_totals[sale.payment_method] = payment_totals.get(sale.payment_method, 0) + sale.total_price
        key = sale.timestamp.date().isoformat()
        daily_totals[key] = daily_totals.get(key, 0) + sale.total_price
        
        # Add category sales (Sale model already stores category)
        category = sale.category or 'Uncategorized'
        category_totals[category] = category_totals.get(category, 0) + sale.total_price
    
    top_products = sorted(product_totals.items(), key=lambda item: item[1], reverse=True)[:5]
    category_labels = list(category_totals.keys())
    category_values = list(category_totals.values())
    
    return render_template('reports.html', username=current_user.username, role=current_user.role,
        period_days=period_days, start_date=start.date(), end_date=date.today(), revenue=revenue, cogs=cogs,
        expenses_total=expenses_total, net_profit=revenue - cogs - expenses_total, units_sold=units_sold,
        refunds=refunds, transaction_count=len(sales), top_products=top_products, payment_totals=payment_totals,
        chart_labels=list(daily_totals.keys()), chart_values=list(daily_totals.values()),
        category_labels=category_labels, category_values=category_values, category_totals=category_totals)


@app.route('/expenses', methods=['GET', 'POST'])
@login_required
def expenses():
    if current_user.role != 'staff':
        flash('Expenses are only available to staff.', 'danger')
        return redirect(url_for('products'))
    if request.method == 'POST':
        title = request.form.get('title') or request.form.get('description')
        amount = parse_nonnegative_number(request.form.get('amount'), 'Amount')
        category = (request.form.get('category', 'General') or 'General').strip()
        status = request.form.get('status', 'Paid')
        if amount is None or status not in {'Paid', 'Unpaid'}:
            return redirect(url_for('expenses'))

        due_date_raw = request.form.get('due_date')
        try:
            due_date = datetime.strptime(due_date_raw, '%Y-%m-%d').date() if due_date_raw else None
        except ValueError:
            flash('Invalid due date.', 'danger')
            return redirect(url_for('expenses'))

        new_expense = Expense(
            title=title,
            amount=amount,
            category=category,
            status=status,
            due_date=due_date,
            recorded_by=current_user.username
        )
        db.session.add(new_expense)
        db.session.add(ActivityLog(action=f"Added expense: {title} (${amount}) [{status}]", username=current_user.username))
        db.session.commit()
        
        flash('Expense recorded successfully!', 'success')
        return redirect(url_for('expenses'))

    expenses_list = Expense.query.order_by(Expense.timestamp.desc()).all()
    total_expenses = sum(exp.amount for exp in expenses_list if exp.status == 'Paid')

    return render_template(
        'expenses.html',
        expenses=expenses_list,
        total_expenses=total_expenses,
        username=current_user.username,
        role=current_user.role,
        today=date.today()
    )


@app.route('/add_expense', methods=['POST'])
@login_required
def add_expense():
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    title = request.form.get('description') or request.form.get('title')
    amount = parse_nonnegative_number(request.form.get('amount'), 'Amount')
    category = (request.form.get('category', 'General') or 'General').strip()
    status = request.form.get('status', 'Paid')
    if amount is None or status not in {'Paid', 'Unpaid'}:
        return redirect(url_for('expenses'))

    due_date_raw = request.form.get('due_date')
    try:
        due_date = datetime.strptime(due_date_raw, '%Y-%m-%d').date() if due_date_raw else None
    except ValueError:
        flash('Invalid due date.', 'danger')
        return redirect(url_for('expenses'))
    
    new_exp = Expense(
        title=title,
        amount=amount,
        category=category,
        status=status,
        due_date=due_date,
        recorded_by=current_user.username
    )
    db.session.add(new_exp)
    db.session.add(ActivityLog(action=f"Added expense: {title} (${amount}) [{status}]", username=current_user.username))
    db.session.commit()
    
    flash('Expense added successfully!', 'success')
    return redirect(url_for('expenses'))


@app.route('/log_rent', methods=['POST'])
@login_required
def log_rent():
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    payment_date_raw = request.form.get('payment_date')
    try:
        months_paid = int(request.form.get('months_paid', 1))
    except (TypeError, ValueError):
        months_paid = 0
    amount = parse_nonnegative_number(request.form.get('amount'), 'Rent amount')
    if months_paid <= 0 or amount is None:
        flash('Enter a valid number of months and rent amount.', 'danger')
        return redirect(url_for('expenses'))

    try:
        payment_date = datetime.strptime(payment_date_raw, '%Y-%m-%d').date() if payment_date_raw else date.today()
    except ValueError:
        flash('Invalid payment date.', 'danger')
        return redirect(url_for('expenses'))
    due_date = payment_date + timedelta(days=30 * months_paid)

    title = f"Shop Rent ({months_paid} Month{'s' if months_paid > 1 else ''})"

    new_expense = Expense(
        title=title,
        amount=amount,
        category='Rent',
        status='Paid',
        due_date=due_date,
        recorded_by=current_user.username
    )
    db.session.add(new_expense)
    db.session.add(ActivityLog(action=f"Logged rent payment: {title} (${amount})", username=current_user.username))
    db.session.commit()

    flash(f'Rent successfully logged! Next payment due on {due_date.strftime("%Y-%m-%d")}.', 'success')
    return redirect(url_for('expenses'))


@app.route('/toggle_expense_status/<int:expense_id>', methods=['POST'])
@login_required
def toggle_expense_status(expense_id):
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    expense = Expense.query.get_or_404(expense_id)
    expense.status = 'Paid' if expense.status == 'Unpaid' else 'Unpaid'
    db.session.add(ActivityLog(action=f"Toggled expense #{expense.id} ({expense.title}) status to {expense.status}", username=current_user.username))
    db.session.commit()
    
    flash(f'Expense status updated to {expense.status}!', 'success')
    return redirect(url_for('expenses'))


@app.route('/delete_expense/<int:expense_id>', methods=['POST'])
@login_required
def delete_expense(expense_id):
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    expense = Expense.query.get_or_404(expense_id)
    title = expense.title
    db.session.delete(expense)
    db.session.add(ActivityLog(action=f"Deleted expense: {title}", username=current_user.username))
    db.session.commit()
    
    flash('Expense deleted successfully!', 'success')
    return redirect(url_for('expenses'))


@app.route('/history')
@login_required
def history():
    if current_user.role != 'staff':
        flash('History is only available to staff.', 'danger')
        return redirect(url_for('products'))
    history_logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).all()
    
    sales_logs = [log for log in history_logs if any(kw in log.action.lower() for kw in ['sold', 'refund'])]
    inventory_logs = [log for log in history_logs if any(kw in log.action.lower() for kw in ['product', 'restocked', 'adjusted', 'section', 'deleted'])]
    expense_logs = [log for log in history_logs if any(kw in log.action.lower() for kw in ['expense', 'rent'])]
    action_logs = [log for log in history_logs if any(kw in log.action.lower() for kw in ['logged in', 'logged out'])]
    sales_by_category = {}
    for sale in Sale.query.order_by(Sale.timestamp.desc()).all():
        section = sale.category or 'Uncategorized'
        sales_by_category.setdefault(section, []).append(sale)

    return render_template(
        'history.html',
        history_logs=history_logs,
        sales_logs=sales_logs,
        inventory_logs=inventory_logs,
        expense_logs=expense_logs,
        action_logs=action_logs,
        sales_by_category=sales_by_category,
        username=current_user.username,
        role=current_user.role,
    )


@app.route('/export_history/<log_type>/<timeframe>')
@login_required
def export_history(log_type, timeframe):
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    now = datetime.utcnow()
    
    if timeframe == 'weekly':
        start_date = now - timedelta(days=7)
    elif timeframe == 'monthly':
        start_date = now - timedelta(days=30)
    elif timeframe == 'yearly':
        start_date = now - timedelta(days=365)
    else:
        start_date = datetime.min

    query = ActivityLog.query.filter(ActivityLog.timestamp >= start_date)
    all_logs = query.order_by(ActivityLog.timestamp.desc()).all()

    if log_type == 'sales':
        logs = [log for log in all_logs if any(kw in log.action.lower() for kw in ['sold', 'refund'])]
        filename = f"sales_history_{timeframe}.csv"
    elif log_type == 'inventory':
        logs = [log for log in all_logs if any(kw in log.action.lower() for kw in ['product', 'restocked', 'adjusted', 'section', 'deleted'])]
        filename = f"inventory_history_{timeframe}.csv"
    elif log_type == 'expenses':
        logs = [log for log in all_logs if any(kw in log.action.lower() for kw in ['expense', 'rent'])]
        filename = f"expenses_history_{timeframe}.csv"
    elif log_type == 'actions':
        logs = [log for log in all_logs if any(kw in log.action.lower() for kw in ['logged in', 'logged out'])]
        filename = f"system_actions_{timeframe}.csv"
    else:
        logs = all_logs
        filename = f"all_activity_{timeframe}.csv"

    si = StringIO()
    writer = csv.writer(si)
    writer.writerow(['ID', 'Action Description', 'User', 'Timestamp'])
    
    for log in logs:
        writer.writerow([log.id, log.action, log.username, log.timestamp.strftime('%Y-%m-%d %H:%M:%S')])

    output = make_response(si.getvalue())
    output.headers["Content-Disposition"] = f"attachment; filename={filename}"
    output.headers["Content-type"] = "text/csv"
    return output


@app.route('/add_product', methods=['POST'])
@login_required
def add_product():
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    
    name = (request.form.get('name') or '').strip()
    category = (request.form.get('category') or '').strip()
    if not name or not category:
        flash('Product name and category are required.', 'danger')
        return redirect(url_for('products'))
    unit = (request.form.get('unit') or 'units').strip()[:20]
    stock_to_add, stock_unit = parse_quantity_with_unit(request.form.get('stock'), 'Initial stock', unit)
    price = parse_nonnegative_number(request.form.get('price'), 'Price')
    cost_price = parse_nonnegative_number(request.form.get('cost_price'), 'Cost price')
    min_stock = parse_nonnegative_number(request.form.get('min_stock'), 'Low-stock level')

    if stock_to_add is None or price is None or cost_price is None or min_stock is None:
        return redirect(url_for('products'))
    
    if not Category.query.filter_by(name=category).first():
        db.session.add(Category(name=category))
    
    exp_date_raw = request.form.get('expiration_date')
    expiration_date = None
    if exp_date_raw:
        expiration_date = datetime.strptime(exp_date_raw, '%Y-%m-%d').date()
    
    existing_product = Product.query.filter_by(name=name, category=category).first()
    
    if existing_product:
        existing_product.stock = stock_to_add
        existing_product.original_stock = stock_to_add
        existing_product.unit = stock_unit
        existing_product.price = price 
        existing_product.cost_price = cost_price
        existing_product.sku = request.form.get('sku', '').strip() or None
        existing_product.supplier = request.form.get('supplier', '').strip() or None
        existing_product.shelf_location = request.form.get('shelf_location', '').strip() or None
        existing_product.min_stock = min_stock
        if expiration_date:
            existing_product.expiration_date = expiration_date
        flash(f'Restocked units for {name}. Stock is now {stock_to_add}.', 'success')
        action_msg = f"Restocked units of {name}"
    else:
        new_product = Product(
            name=name, 
            category=category, 
            stock=stock_to_add, 
            original_stock=stock_to_add,
            unit=stock_unit,
            price=price,
            cost_price=cost_price,
            sku=request.form.get('sku', '').strip() or None,
            supplier=request.form.get('supplier', '').strip() or None,
            shelf_location=request.form.get('shelf_location', '').strip() or None,
            min_stock=min_stock,
            expiration_date=expiration_date
        )
        db.session.add(new_product)
        flash(f'Successfully added {name} to {category}!', 'success')
        action_msg = f"Added new product {name} ({category})"
        
    db.session.add(ActivityLog(action=action_msg, username=current_user.username))
    db.session.commit()
    return redirect(url_for('products', category=category))


@app.route('/sell_product/<int:product_id>', methods=['POST'])
@login_required
def sell_product(product_id):
    product = Product.query.get_or_404(product_id)
    sale_token = request.form.get('sale_token')
    if not sale_token or sale_token != session.get('sale_token'):
        flash('This sale was already processed or the page expired. Please try again.', 'warning')
        return redirect(url_for('products', category=product.category))
    qty_input = request.form.get('quantity', '1')
    payment_method = request.form.get('payment_method', 'Cash')
    if payment_method not in {'Cash', 'Transfer'}:
        flash('Invalid payment method.', 'danger')
        return redirect(url_for('products', category=product.category))

    qty_to_sell, sale_unit = parse_quantity_with_unit(qty_input, 'Sale quantity', product.stock_unit or 'units')
    if qty_to_sell is None:
        return redirect(url_for('products', category=product.category))
    if sale_unit != (product.stock_unit or 'units').lower():
        flash(f'{product.name} is stocked in {product.stock_unit or "units"}. Use that same unit when selling it.', 'danger')
        return redirect(url_for('products', category=product.category))

    receipt_filename = None
    if payment_method == 'Transfer':
        if 'receipt_file' in request.files:
            file = request.files['receipt_file']
            if file and file.filename != '' and allowed_file(file.filename):
                receipt_filename = secure_upload_name(file.filename)
                if receipt_filename:
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], receipt_filename))

    if product.stock >= qty_to_sell:
        product.stock -= qty_to_sell
        subtotal = money(product.price) * Decimal(str(qty_to_sell))
        final_total = max(Decimal('0.00'), subtotal).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)

        new_sale = Sale(
            product_name=product.name,
            category=product.category,
            quantity=qty_to_sell,
            unit_price=product.price,
            unit_cost=product.cost_price,
            discount=0.0,
            total_price=float(final_total),
            payment_method=payment_method,
            receipt_image=receipt_filename,
            sold_by=current_user.username,
        )
        db.session.add(new_sale)
        session.pop('sale_token', None)
        
        db.session.add(ActivityLog(action=f"Sold {qty_to_sell}x {product.name} from {product.category} for ${final_total:.2f}", username=current_user.username))
        db.session.commit()
        return redirect(url_for('receipt', sale_id=new_sale.id))
    else:
        flash('Not enough stock available!', 'danger')

    return redirect(url_for('products', category=product.category))


@app.route('/restock_product/<int:product_id>', methods=['POST'])
@login_required
def restock_product(product_id):
    if current_user.role != 'staff':
        flash('Only staff can restock inventory.', 'danger')
        return redirect(url_for('products'))

    product = Product.query.get_or_404(product_id)
    quantity, unit = parse_quantity_with_unit(request.form.get('quantity'), 'Restock quantity', product.stock_unit or 'units')
    unit_cost = parse_nonnegative_number(request.form.get('unit_cost'), 'Restock unit cost')
    supplier = (request.form.get('supplier') or product.supplier or '').strip() or None
    note = (request.form.get('note') or '').strip() or None

    if quantity is None or unit_cost is None:
        return redirect(url_for('products', category=product.category))
    if unit != (product.stock_unit or 'units').lower():
        flash(f'{product.name} is stocked in {product.stock_unit or "units"}. Use that same unit when restocking it.', 'danger')
        return redirect(url_for('products', category=product.category))

    previous_stock = product.stock
    product.stock += quantity
    total_cost = money(unit_cost) * Decimal(str(quantity))

    db.session.add(RestockRecord(
        product_id=product.id,
        product_name=product.name,
        category=product.category,
        quantity=quantity,
        unit=product.stock_unit or 'units',
        previous_stock=previous_stock,
        new_stock=product.stock,
        unit_cost=unit_cost,
        total_cost=float(total_cost),
        supplier=supplier,
        note=note,
        restocked_by=current_user.username,
    ))
    db.session.add(StockAdjustment(
        product_id=product.id, product_name=product.name, category=product.category,
        previous_stock=previous_stock, new_stock=product.stock, reason='Restock', note=note,
        adjusted_by=current_user.username
    ))
    db.session.add(ActivityLog(
        action=f'Restocked {quantity:g} {product.stock_unit or "units"} of {product.name} (cost ${total_cost:.2f})',
        username=current_user.username
    ))
    db.session.commit()

    flash(f'Successfully restocked {product.name}. Stock is now {product.stock:g}.', 'success')
    return redirect(url_for('products', category=product.category))


@app.route('/restock_history')
@login_required
def restock_history():
    if current_user.role != 'staff':
        flash('Restock history is only available to staff.', 'danger')
        return redirect(url_for('products'))

    query = RestockRecord.query
    search = (request.args.get('search') or '').strip()
    supplier = (request.args.get('supplier') or '').strip()
    date_from = (request.args.get('date_from') or '').strip()
    date_to = (request.args.get('date_to') or '').strip()

    if search:
        query = query.filter(RestockRecord.product_name.ilike(f'%{search}%'))
    if supplier:
        query = query.filter(RestockRecord.supplier.ilike(f'%{supplier}%'))
    if date_from:
        query = query.filter(RestockRecord.timestamp >= datetime.strptime(date_from, '%Y-%m-%d'))
    if date_to:
        query = query.filter(RestockRecord.timestamp < datetime.strptime(date_to, '%Y-%m-%d') + timedelta(days=1))

    restocks = query.order_by(RestockRecord.timestamp.desc()).all()
    total_quantity = sum(r.quantity for r in restocks)
    total_cost = sum(r.total_cost for r in restocks)

    return render_template(
        'restock_history.html',
        restocks=restocks,
        total_quantity=total_quantity,
        total_cost=total_cost,
        username=current_user.username, role=current_user.role,
    )


@app.route('/export_restocks/<timeframe>')
@login_required
def export_restocks(timeframe):
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    now = datetime.utcnow()
    starts = {'weekly': now - timedelta(days=7), 'monthly': now - timedelta(days=30), 'yearly': now - timedelta(days=365)}
    start_date = starts.get(timeframe, datetime.min)
    restocks = RestockRecord.query.filter(RestockRecord.timestamp >= start_date).order_by(RestockRecord.timestamp.desc()).all()
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Product', 'Category', 'Quantity', 'Unit', 'Previous stock', 'New stock', 'Unit cost', 'Total cost', 'Supplier', 'Note', 'Restocked by', 'Timestamp'])
    for record in restocks:
        writer.writerow([record.id, record.product_name, record.category, record.quantity, record.unit, record.previous_stock, record.new_stock, record.unit_cost, record.total_cost, record.supplier or '', record.note or '', record.restocked_by, record.timestamp.strftime('%Y-%m-%d %H:%M:%S')])
    response = make_response(output.getvalue())
    response.headers['Content-Disposition'] = f'attachment; filename=restock_history_{timeframe}.csv'
    response.headers['Content-Type'] = 'text/csv; charset=utf-8'
    return response


@app.route('/adjust_stock/<int:product_id>', methods=['POST'])
@login_required
def adjust_stock(product_id):
    if current_user.role != 'staff':
        flash('Only staff can adjust stock.', 'danger')
        return redirect(url_for('products'))
    product = Product.query.get_or_404(product_id)
    adjustment_type = request.form.get('adjustment_type', 'add')
    quantity = parse_nonnegative_number(request.form.get('quantity'), 'Adjustment quantity')
    reason = request.form.get('reason', '').strip()
    note = request.form.get('note', '').strip() or None
    allowed_reasons = {'Restock', 'Damaged', 'Expired', 'Lost', 'Stock count correction', 'Other'}
    if quantity is None or not reason or reason not in allowed_reasons:
        flash('Choose a valid reason and quantity for the stock adjustment.', 'danger')
        return redirect(url_for('products', category=product.category))
    previous_stock = product.stock
    if adjustment_type == 'add':
        product.stock += quantity
    elif adjustment_type == 'remove':
        if quantity > product.stock:
            flash('You cannot remove more stock than is available.', 'danger')
            return redirect(url_for('products', category=product.category))
        product.stock -= quantity
    elif adjustment_type == 'set':
        product.stock = quantity
    else:
        flash('Invalid stock adjustment type.', 'danger')
        return redirect(url_for('products', category=product.category))
    if adjustment_type == 'add' and reason == 'Restock':
        unit_cost = parse_nonnegative_number(request.form.get('unit_cost'), 'Restock unit cost')
        if unit_cost is None:
            return redirect(url_for('products', category=product.category))
        supplier = (request.form.get('supplier') or product.supplier or '').strip() or None
        total_cost = money(unit_cost) * Decimal(str(quantity))
        db.session.add(RestockRecord(
            product_id=product.id,
            product_name=product.name,
            category=product.category,
            quantity=quantity,
            unit=product.stock_unit or 'units',
            previous_stock=previous_stock,
            new_stock=product.stock,
            unit_cost=unit_cost,
            total_cost=float(total_cost),
            supplier=supplier,
            note=note,
            restocked_by=current_user.username,
        ))

    db.session.add(StockAdjustment(product_id=product.id, product_name=product.name, category=product.category,
        previous_stock=previous_stock, new_stock=product.stock, reason=reason, note=note, adjusted_by=current_user.username))
    db.session.add(ActivityLog(action=f"Adjusted {product.name} stock from {previous_stock:g} to {product.stock:g} ({reason})", username=current_user.username))
    db.session.commit()
    flash(f'Stock adjusted for {product.name}.', 'success')
    return redirect(url_for('products', category=product.category))


@app.route('/receipt/<int:sale_id>')
@login_required
def receipt(sale_id):
    sale = Sale.query.get_or_404(sale_id)
    if current_user.role != 'staff' and sale.sold_by != current_user.username:
        flash('You cannot view this receipt.', 'danger')
        return redirect(url_for('products'))
    return render_template('receipt.html', sale=sale, username=current_user.username, role=current_user.role)


@app.route('/delete_product/<int:product_id>', methods=['POST'])
@login_required
def delete_product(product_id):
    if current_user.role != 'staff':
        flash('Unauthorized action.', 'danger')
        return redirect(url_for('products'))
        
    product = Product.query.get_or_404(product_id)
    p_name = product.name
    db.session.delete(product)
    
    db.session.add(ActivityLog(action=f"Deleted product {p_name}", username=current_user.username))
    db.session.commit()
    
    flash(f'Item "{p_name}" has been deleted successfully!', 'success')
    return redirect(url_for('products')) 


@app.route('/edit_product/<int:product_id>', methods=['POST'])
@login_required
def edit_product(product_id):
    if current_user.role != 'staff':
        return redirect(url_for('products'))
        
    product = Product.query.get_or_404(product_id)
    
    product.name = request.form.get('name')
    product.category = request.form.get('category')
    product.unit = (request.form.get('unit') or product.unit or 'units').strip()[:20]
    price = parse_nonnegative_number(request.form.get('price'), 'Price')
    cost_price = parse_nonnegative_number(request.form.get('cost_price'), 'Cost price')
    min_stock = parse_nonnegative_number(request.form.get('min_stock'), 'Low-stock level')
    if price is None or cost_price is None or min_stock is None:
        return redirect(url_for('products'))
    product.price = price
    product.cost_price = cost_price
    product.min_stock = min_stock
    product.sku = request.form.get('sku', '').strip() or None
    product.supplier = request.form.get('supplier', '').strip() or None
    product.shelf_location = request.form.get('shelf_location', '').strip() or None
    
    exp_date_raw = request.form.get('expiration_date')
    if exp_date_raw:
        product.expiration_date = datetime.strptime(exp_date_raw, '%Y-%m-%d').date()
    else:
        product.expiration_date = None
        
    db.session.add(ActivityLog(action=f"Updated product details for {product.name}", username=current_user.username))
    db.session.commit()
    
    flash(f'Successfully updated {product.name}!', 'success')
    return redirect(url_for('products'))


@app.route('/refund_sale/<int:sale_id>', methods=['POST'])
@login_required
def refund_sale(sale_id):
    if current_user.role != 'staff':
        return redirect(url_for('sales_history'))
        
    sale = Sale.query.get_or_404(sale_id)
    return_qty = parse_nonnegative_number(request.form.get('return_qty'), 'Return quantity')
    reason = request.form.get('reason')
    
    available_to_return = sale.quantity - sale.returned_quantity
    if return_qty is None or return_qty <= 0 or return_qty > available_to_return:
        flash(f'You can return between 0 and {available_to_return:g} of this sale.', 'danger')
        return redirect(url_for('sales_history'))
        
    refund_amount = money(sale.unit_price) * Decimal(str(return_qty))
    
    if reason != 'Defective':
        product = Product.query.filter_by(name=sale.product_name).first()
        if product:
            product.stock += return_qty
            
    new_return = ReturnRecord(
        sale_id=sale.id,
        product_name=sale.product_name,
        quantity=return_qty,
        refund_amount=float(refund_amount),
        reason=reason,
        processed_by=current_user.username
    )
    db.session.add(new_return)
    
    sale.returned_quantity += return_qty
    sale.total_price = float(money(sale.total_price) - refund_amount)
        
    db.session.add(ActivityLog(action=f"Processed refund of ${refund_amount:.2f} for {sale.product_name}", username=current_user.username))
    db.session.commit()
    
    flash(f'Successfully processed refund of ${refund_amount:.2f} for #{sale_id}.', 'success')
    return redirect(url_for('sales_history'))


def get_rent_status():
    latest_rent = Expense.query.filter_by(category='Rent', status='Paid').filter(Expense.due_date.isnot(None)).order_by(Expense.due_date.desc()).first()
    if not latest_rent:
        return None
    days_left = (latest_rent.due_date - date.today()).days
    if days_left < 0:
        status_text, status_color = 'Overdue', 'danger'
    elif days_left <= 7:
        status_text, status_color = 'Due Soon', 'warning'
    else:
        status_text, status_color = 'Paid', 'success'
    return {'expiration_date': latest_rent.due_date, 'days_left': days_left, 'status_text': status_text, 'status_color': status_color}


# =============================================================================
# EXCEL IMPORT FUNCTIONS
# =============================================================================

def parse_excel_inventory(file_path):
    """
    Parse Excel file with flexible columns.
    Returns: (success: bool, data: list, errors: list, summary: dict)
    """
    errors = []
    data = []
    summary = {
        'total_rows': 0,
        'valid_rows': 0,
        'skipped_rows': 0,
        'columns_detected': {}
    }
    
    try:
        wb = load_workbook(file_path)
        ws = wb.active
        
        if not ws or ws.max_row < 2:
            return False, [], ['Excel file is empty or has no data rows.'], summary
        
        # Header detection (first row, case-insensitive)
        headers = {}
        for col_idx, cell in enumerate(ws[1], start=1):
            if cell.value:
                col_name = str(cell.value).strip().lower()
                headers[col_name] = col_idx
        
        # Map flexible column names to standard fields
        name_col = None
        qty_col = None
        price_col = None
        sku_col = None
        category_col = None
        supplier_col = None
        unit_col = None
        
        # Find name column (required)
        for variant in ['name', 'item', 'product', 'product_name', 'product name']:
            if variant in headers:
                name_col = headers[variant]
                break
        
        # Find quantity column (required)
        for variant in ['quantity', 'qty', 'stock', 'quantity_added', 'quantity added']:
            if variant in headers:
                qty_col = headers[variant]
                break
        
        # Find optional columns
        for variant in ['price', 'cost_price', 'cost price', 'unit_price', 'unit price', 'selling_price', 'selling price']:
            if variant in headers:
                price_col = headers[variant]
                break
        
        for variant in ['sku', 'product_code', 'product code']:
            if variant in headers:
                sku_col = headers[variant]
                break
        
        for variant in ['category', 'section', 'product_category', 'product category']:
            if variant in headers:
                category_col = headers[variant]
                break
        
        for variant in ['supplier', 'vendor']:
            if variant in headers:
                supplier_col = headers[variant]
                break
        
        for variant in ['unit', 'stock_unit', 'stock unit', 'measurement']:
            if variant in headers:
                unit_col = headers[variant]
                break
        
        # Validate required columns
        if not name_col:
            return False, [], ['No product name column found. Try: name, item, product, or product_name'], summary
        if not qty_col:
            return False, [], ['No quantity column found. Try: quantity, qty, or stock'], summary
        
        summary['columns_detected'] = {
            'name': 'Found' if name_col else 'MISSING',
            'quantity': 'Found' if qty_col else 'MISSING',
            'price': 'Found' if price_col else 'Optional',
            'sku': 'Found' if sku_col else 'Optional',
            'category': 'Found' if category_col else 'Optional',
            'supplier': 'Found' if supplier_col else 'Optional',
            'unit': 'Found' if unit_col else 'Optional',
        }
        
        # Parse data rows (skip header)
        for row_idx, row in enumerate(ws.iter_rows(min_row=2, values_only=False), start=2):
            summary['total_rows'] += 1
            row_errors = []
            
            name = None
            qty = None
            price = None
            sku = None
            category = None
            supplier = None
            unit = None
            
            try:
                # Required: name
                if name_col:
                    name = row[name_col - 1].value
                    if not name:
                        row_errors.append('Product name is empty')
                    else:
                        name = str(name).strip()
                
                # Required: quantity
                if qty_col:
                    qty_val = row[qty_col - 1].value
                    if qty_val is None:
                        row_errors.append('Quantity is empty')
                    else:
                        try:
                            qty = float(qty_val)
                            if qty < 0:
                                row_errors.append('Quantity cannot be negative')
                        except (ValueError, TypeError):
                            row_errors.append(f'Invalid quantity: {qty_val}')
                
                # Optional: price
                if price_col:
                    price_val = row[price_col - 1].value
                    if price_val is not None:
                        try:
                            price = float(price_val)
                            if price < 0:
                                row_errors.append('Price cannot be negative')
                        except (ValueError, TypeError):
                            row_errors.append(f'Invalid price: {price_val}')
                
                # Optional: sku
                if sku_col:
                    sku_val = row[sku_col - 1].value
                    if sku_val:
                        sku = str(sku_val).strip()
                
                # Optional: category
                if category_col:
                    cat_val = row[category_col - 1].value
                    if cat_val:
                        category = str(cat_val).strip()
                
                # Optional: supplier
                if supplier_col:
                    sup_val = row[supplier_col - 1].value
                    if sup_val:
                        supplier = str(sup_val).strip()
                
                # Optional: unit
                if unit_col:
                    unit_val = row[unit_col - 1].value
                    if unit_val:
                        unit = str(unit_val).strip()[:20]
                
                # If any errors, skip this row
                if row_errors:
                    summary['skipped_rows'] += 1
                    errors.append(f"Row {row_idx}: {'; '.join(row_errors)}")
                    continue
                
                # Valid row
                summary['valid_rows'] += 1
                data.append({
                    'name': name,
                    'quantity': qty,
                    'price': price,
                    'sku': sku,
                    'category': category,
                    'supplier': supplier,
                    'unit': unit,
                    'row': row_idx
                })
            
            except Exception as e:
                summary['skipped_rows'] += 1
                errors.append(f"Row {row_idx}: Unexpected error - {str(e)}")
        
        wb.close()
        return True, data, errors, summary
    
    except Exception as e:
        return False, [], [f"Failed to read Excel file: {str(e)}"], summary


def apply_inventory_import(data, db, Product, Category, ActivityLog, current_user):
    """
    Apply parsed Excel data to database.
    Returns: (imported_count, updated_count, errors)
    """
    imported = 0
    updated = 0
    errors = []
    
    for row_data in data:
        try:
            # Check if product exists by name
            existing = Product.query.filter_by(name=row_data['name']).first()
            
            if existing:
                # Update existing product
                if row_data['quantity'] > 0:
                    existing.stock += row_data['quantity']
                if row_data['price'] is not None:
                    existing.price = row_data['price']
                if row_data['sku']:
                    existing.sku = row_data['sku']
                if row_data['category']:
                    existing.category = row_data['category']
                if row_data['supplier']:
                    existing.supplier = row_data['supplier']
                if row_data['unit']:
                    existing.unit = row_data['unit']
                
                db.session.add(existing)
                updated += 1
                action = f"Updated product '{row_data['name']}': +{row_data['quantity']} {row_data['unit'] or existing.unit}"
            else:
                # Create new product
                new_product = Product(
                    name=row_data['name'],
                    sku=row_data['sku'],
                    category=row_data['category'] or 'Uncategorized',
                    stock=row_data['quantity'],
                    unit=row_data['unit'] or 'units',
                    original_stock=row_data['quantity'],
                    price=row_data['price'] or 0,
                    cost_price=0,
                    supplier=row_data['supplier'],
                    min_stock=0
                )
                db.session.add(new_product)
                imported += 1
                action = f"Created new product '{row_data['name']}': {row_data['quantity']} {row_data['unit'] or 'units'}"
                
                # Auto-create category if new
                if row_data['category'] and not Category.query.filter_by(name=row_data['category']).first():
                    db.session.add(Category(name=row_data['category']))
            
            # Log activity
            db.session.add(ActivityLog(
                action=action,
                username=current_user.username
            ))
        
        except Exception as e:
            errors.append(f"Row {row_data['row']}: {str(e)}")
    
    try:
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        errors.append(f"Database commit failed: {str(e)}")
        return imported, updated, errors
    
    return imported, updated, errors


def allowed_excel_file(filename):
    """Check if file is an allowed Excel format."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in {'xlsx', 'xls'}


# =============================================================================
# EXCEL IMPORT ROUTES
# =============================================================================

@app.route('/import_inventory', methods=['GET', 'POST'])
@login_required
def import_inventory():
    """
    Display import form or handle Excel file upload.
    Staff only.
    """
    if current_user.role != 'staff':
        flash('Only staff can import inventory.', 'danger')
        return redirect(url_for('products'))
    
    if request.method == 'GET':
        return render_template('import_inventory.html', username=current_user.username, role=current_user.role)
    
    # Handle POST (file upload)
    if 'file' not in request.files:
        flash('No file selected.', 'danger')
        return redirect(url_for('import_inventory'))
    
    file = request.files['file']
    
    if file.filename == '':
        flash('No file selected.', 'danger')
        return redirect(url_for('import_inventory'))
    
    if not allowed_excel_file(file.filename):
        flash('Only Excel files (.xlsx, .xls) are allowed.', 'danger')
        return redirect(url_for('import_inventory'))
    
    try:
        # Save to temp file
        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as tmp:
            file.save(tmp.name)
            tmp_path = tmp.name
        
        # Parse Excel
        success, data, parse_errors, summary = parse_excel_inventory(tmp_path)
        
        if not success:
            flash('Failed to read Excel file: ' + (parse_errors[0] if parse_errors else 'Unknown error'), 'danger')
            os.remove(tmp_path)
            return redirect(url_for('import_inventory'))
        
        # Remember which temp file this preview belongs to via the signed
        # session cookie rather than a client-editable hidden form field —
        # otherwise a user could submit an arbitrary server-side path here.
        session['import_temp_file'] = tmp_path

        # Show preview before importing
        return render_template(
            'import_preview.html',
            data=data,
            summary=summary,
            parse_errors=parse_errors,
            username=current_user.username,
            role=current_user.role,
        )
    
    except Exception as e:
        flash(f'Error processing file: {str(e)}', 'danger')
        return redirect(url_for('import_inventory'))


@app.route('/import_inventory/confirm', methods=['POST'])
@login_required
def confirm_import_inventory():
    """
    Confirm and apply the Excel import to database.
    Staff only.
    """
    if current_user.role != 'staff':
        flash('Only staff can import inventory.', 'danger')
        return redirect(url_for('products'))
    
    temp_file = session.get('import_temp_file')

    if not temp_file or not os.path.exists(temp_file):
        flash('Session expired. Please upload again.', 'danger')
        return redirect(url_for('import_inventory'))

    try:
        # Re-parse (for safety)
        success, data, parse_errors, summary = parse_excel_inventory(temp_file)
        
        if not success or not data:
            flash('No valid data to import.', 'danger')
            os.remove(temp_file)
            session.pop('import_temp_file', None)
            return redirect(url_for('import_inventory'))
        
        # Apply to database
        imported, updated, db_errors = apply_inventory_import(
            data, db, Product, Category, ActivityLog, current_user
        )
        
        # Log the bulk import
        db.session.add(ActivityLog(
            action=f"Bulk import: {imported} new products, {updated} updated",
            username=current_user.username
        ))
        db.session.commit()
        
        # Clean up
        os.remove(temp_file)
        session.pop('import_temp_file', None)
        
        # Feedback
        msg = f'Successfully imported {imported} new products and updated {updated} existing products.'
        if db_errors:
            msg += f' ({len(db_errors)} rows had errors)'
            flash(msg, 'success')
            for err in db_errors[:5]:  # Show first 5 errors
                flash(f'  • {err}', 'warning')
        else:
            flash(msg, 'success')
        
        return redirect(url_for('products'))
    
    except Exception as e:
        flash(f'Import failed: {str(e)}', 'danger')
        if os.path.exists(temp_file):
            os.remove(temp_file)
        session.pop('import_temp_file', None)
        return redirect(url_for('import_inventory'))


# =============================================================================
# END EXCEL IMPORT ROUTES
# =============================================================================


@app.route('/backup_database')
@login_required
def backup_database():
    if current_user.role != 'staff':
        flash('Only staff can download a backup.', 'danger')
        return redirect(url_for('dashboard'))
    try:
        backup_path = create_database_backup()
    except RuntimeError as exc:
        flash(str(exc), 'danger')
        return redirect(url_for('dashboard'))
    return send_file(backup_path, as_attachment=True, download_name=os.path.basename(backup_path))


@app.route('/backup_database/google-drive', methods=['POST'])
@login_required
def backup_database_google_drive():
    if current_user.role != 'staff':
        flash('Only staff can back up the database.', 'danger')
        return redirect(url_for('dashboard'))
    try:
        backup_path = create_database_backup()
        result = upload_backup_to_google_drive(backup_path)
        db.session.add(ActivityLog(action=f"Uploaded database backup to Google Drive ({result['name']})", username=current_user.username))
        db.session.commit()
        flash('Database backup uploaded to Google Drive.', 'success')
    except RuntimeError as exc:
        flash(str(exc), 'danger')
    return redirect(url_for('dashboard'))


@app.route('/export_data/<data_type>')
@login_required
def export_data(data_type):
    if current_user.role != 'staff':
        return redirect(url_for('products'))
    rows, headers = [], []
    if data_type == 'products':
        headers = ['Name', 'SKU', 'Category', 'Stock', 'Unit', 'Low-stock level', 'Cost price', 'Selling price', 'Supplier', 'Shelf location', 'Expiration date']
        rows = [[p.name, p.sku or '', p.category, p.stock, p.unit or 'units', p.min_stock, p.cost_price, p.price, p.supplier or '', p.shelf_location or '', p.expiration_date or ''] for p in Product.query.order_by(Product.name).all()]
    elif data_type == 'sales':
        headers = ['ID', 'Section', 'Product', 'Quantity', 'Returned', 'Unit price', 'Unit cost', 'Total', 'Payment method', 'Sold by', 'Date']
        rows = [[s.id, s.category or 'Uncategorized', s.product_name, s.quantity, s.returned_quantity, s.unit_price, s.unit_cost, s.total_price, s.payment_method, s.sold_by, s.timestamp] for s in Sale.query.order_by(Sale.timestamp.desc()).all()]
    elif data_type == 'expenses':
        headers = ['ID', 'Description', 'Amount', 'Category', 'Status', 'Due date', 'Recorded by', 'Date']
        rows = [[e.id, e.title, e.amount, e.category, e.status, e.due_date or '', e.recorded_by, e.timestamp] for e in Expense.query.order_by(Expense.timestamp.desc()).all()]
    elif data_type == 'restocks':
        headers = ['ID', 'Product', 'Category', 'Quantity', 'Unit', 'Previous stock', 'New stock', 'Unit cost', 'Total cost', 'Supplier', 'Note', 'Restocked by', 'Date']
        rows = [[r.id, r.product_name, r.category, r.quantity, r.unit, r.previous_stock, r.new_stock, r.unit_cost, r.total_cost, r.supplier or '', r.note or '', r.restocked_by, r.timestamp] for r in RestockRecord.query.order_by(RestockRecord.timestamp.desc()).all()]
    else:
        flash('Unknown export type.', 'danger')
        return redirect(url_for('dashboard'))
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(headers)
    writer.writerows(rows)
    response = make_response(output.getvalue())
    response.headers['Content-Disposition'] = f'attachment; filename=shoppro_{data_type}_{date.today():%Y%m%d}.csv'
    response.headers['Content-type'] = 'text/csv'
    return response


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


def initialize_database():
    """Create tables and perform small, dialect-safe migrations for older
    installations. PostgreSQL is the intended database backend."""
    with app.app_context():
        db.create_all()
        inspector = inspect(db.engine)

        migrations = {
            'product': {
                'unit': "ALTER TABLE product ADD COLUMN unit VARCHAR(20) NOT NULL DEFAULT 'units'",
                'cost_price': "ALTER TABLE product ADD COLUMN cost_price FLOAT NOT NULL DEFAULT 0",
                'sku': 'ALTER TABLE product ADD COLUMN sku VARCHAR(60)',
                'supplier': 'ALTER TABLE product ADD COLUMN supplier VARCHAR(100)',
                'shelf_location': 'ALTER TABLE product ADD COLUMN shelf_location VARCHAR(60)',
                'min_stock': "ALTER TABLE product ADD COLUMN min_stock FLOAT NOT NULL DEFAULT 0",
            },
            'sale': {
                'unit_cost': "ALTER TABLE sale ADD COLUMN unit_cost FLOAT NOT NULL DEFAULT 0",
                'returned_quantity': "ALTER TABLE sale ADD COLUMN returned_quantity FLOAT NOT NULL DEFAULT 0",
                'category': 'ALTER TABLE sale ADD COLUMN category VARCHAR(50)',
            },
            'user': {
                'must_change_password': "ALTER TABLE \"user\" ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE",
            },
        }

        legacy_stock_unit = False
        for table_name, column_statements in migrations.items():
            existing_columns = {column['name'] for column in inspector.get_columns(table_name)}
            if table_name == 'product':
                legacy_stock_unit = 'stock_unit' in existing_columns and 'unit' not in existing_columns
            for column_name, statement in column_statements.items():
                if column_name not in existing_columns:
                    db.session.execute(text(statement))

        if legacy_stock_unit:
            db.session.execute(text("UPDATE product SET unit = stock_unit WHERE stock_unit IS NOT NULL"))

        # Give older sales a best-effort section from the current product list.
        product_sections = {product.name: product.category for product in Product.query.all()}
        for sale in Sale.query.filter(Sale.category.is_(None)).all():
            sale.category = product_sections.get(sale.product_name, 'Uncategorized')

        def seed_default_user(role, default_username, env_username_key, env_password_key):
            if User.query.filter_by(role=role).first():
                return
            username = (os.environ.get(env_username_key, default_username) or default_username).strip()
            password = os.environ.get(env_password_key)
            force_change = False
            if not password:
                password = secrets.token_urlsafe(12)
                force_change = True
                print(f"[SETUP] No {env_password_key} set. Generated one-time {role} password for '{username}': {password}")
                print('[SETUP] This user must change their password on first login.')
            db.session.add(User(
                username=username,
                password=generate_password_hash(password),
                role=role,
                must_change_password=force_change,
            ))

        seed_default_user('staff', 'ElaOwner', 'OWNER_USERNAME', 'OWNER_PASSWORD')
        seed_default_user('employee', 'ElasWorkers', 'WORKER_USERNAME', 'WORKER_PASSWORD')

        existing_cats = db.session.query(Product.category.distinct()).all()
        for cat_tuple in existing_cats:
            cat_name = cat_tuple[0]
            if cat_name and not Category.query.filter_by(name=cat_name).first():
                db.session.add(Category(name=cat_name))

        try:
            db.session.commit()
        except Exception:
            # Guards against a rare race if more than one process/worker runs
            # this at the same moment on first boot (e.g. no --preload, or
            # two instances starting together) and both try to seed the same
            # default user/category at once.
            db.session.rollback()


# =============================================================================
# EMPLOYEE DASHBOARD & PERSONAL FEATURES
# =============================================================================

@app.route('/employee_dashboard')
@login_required
def employee_dashboard():
    """Personal dashboard for employees showing their sales and performance."""
    if current_user.role != 'employee':
        return redirect(url_for('dashboard'))
    
    today = date.today()
    today_start = datetime.combine(today, datetime.min.time())
    tomorrow_start = today_start + timedelta(days=1)
    
    # Get employee's sales today
    today_sales = Sale.query.filter(
        Sale.sold_by == current_user.username,
        Sale.timestamp >= today_start,
        Sale.timestamp < tomorrow_start
    ).all()
    
    today_revenue = sum(s.total_price for s in today_sales)
    today_sales_count = len(today_sales)
    today_units = sum(s.quantity for s in today_sales)
    
    # Get employee's total stats (all time)
    all_sales = Sale.query.filter_by(sold_by=current_user.username).all()
    total_revenue = sum(s.total_price for s in all_sales)
    total_sales_count = len(all_sales)
    total_units = sum(s.quantity for s in all_sales)
    
    # Low stock alerts (for employees to know what to restock)
    low_stock_items = Product.query.filter(Product.stock <= Product.min_stock).order_by(Product.stock.asc()).limit(10).all()
    
    # Recent activity (their actions only)
    recent_activity = ActivityLog.query.filter_by(username=current_user.username).order_by(ActivityLog.timestamp.desc()).limit(5).all()
    
    return render_template('employee_dashboard.html',
                           username=current_user.username,
                           role=current_user.role,
                           today_revenue=today_revenue,
                           today_sales_count=today_sales_count,
                           today_units=today_units,
                           total_revenue=total_revenue,
                           total_sales_count=total_sales_count,
                           total_units=total_units,
                           low_stock_items=low_stock_items,
                           recent_activity=recent_activity,
                           today=today)


@app.route('/my_sales')
@login_required
def employee_my_sales():
    """Show all sales made by the employee."""
    if current_user.role != 'employee':
        return redirect(url_for('products'))
    
    # Get all sales by this employee
    sales = Sale.query.filter_by(sold_by=current_user.username).order_by(Sale.timestamp.desc()).all()
    
    # Calculate stats
    total_revenue = sum(s.total_price for s in sales)
    total_quantity = sum(s.quantity for s in sales)
    total_refunded = sum(s.returned_quantity for s in sales)
    
    # Group by date for chart
    sales_by_date = {}
    for sale in sales:
        date_key = sale.timestamp.strftime('%Y-%m-%d')
        if date_key not in sales_by_date:
            sales_by_date[date_key] = 0
        sales_by_date[date_key] += sale.total_price
    
    chart_labels = sorted(sales_by_date.keys())
    chart_values = [sales_by_date[label] for label in chart_labels]
    
    return render_template('employee_sales.html',
                           username=current_user.username,
                           role=current_user.role,
                           sales=sales,
                           total_revenue=total_revenue,
                           total_quantity=total_quantity,
                           total_refunded=total_refunded,
                           sales_count=len(sales),
                           chart_labels=chart_labels,
                           chart_values=chart_values)


@app.route('/my_activity')
@login_required
def employee_my_activity():
    """Show all activity/actions logged for the employee."""
    if current_user.role != 'employee':
        return redirect(url_for('products'))
    
    # Get all activity by this employee
    activity = ActivityLog.query.filter_by(username=current_user.username).order_by(ActivityLog.timestamp.desc()).all()
    
    # Count by action type
    action_types = {}
    for log in activity:
        # Extract action type (first word or key phrase)
        if 'product' in log.action.lower():
            action_type = 'Product'
        elif 'sale' in log.action.lower() or 'sold' in log.action.lower():
            action_type = 'Sale'
        elif 'restock' in log.action.lower():
            action_type = 'Restock'
        elif 'return' in log.action.lower():
            action_type = 'Return'
        else:
            action_type = 'Other'
        
        action_types[action_type] = action_types.get(action_type, 0) + 1
    
    return render_template('employee_activity.html',
                           username=current_user.username,
                           role=current_user.role,
                           activity=activity,
                           activity_count=len(activity),
                           action_types=action_types)


# =============================================================================
# END EMPLOYEE FEATURES
# =============================================================================


# Run table creation / migrations / default-user seeding whenever this module
# is imported — not just when the script is run directly. This matters
# because gunicorn (used in production, see Procfile) imports the module and
# never hits the `__main__` block below, so without this line the database
# would never be initialized on Render/Railway and every request would 500.
initialize_database()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=False)