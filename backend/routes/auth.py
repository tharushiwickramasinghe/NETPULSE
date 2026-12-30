from functools import wraps
from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from backend.models.database import query_one, execute, log_action

auth_bp = Blueprint('auth', __name__)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('user_id'):
            flash('Please sign in to continue.', 'warning')
            return redirect(url_for('auth.login'))
        return fn(*args, **kwargs)
    return wrapper


def role_required(role):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if session.get('role') != role:
                flash('You do not have permission to view that page.', 'danger')
                return redirect(
                    url_for('admin.admin_dashboard' if session.get('role') == 'admin' else 'student.student_dashboard')
                )
            return fn(*args, **kwargs)
        return wrapper
    return decorator


@auth_bp.route('/')
def index():
    if session.get('user_id'):
        return redirect(
            url_for(
                'admin.admin_dashboard'
                if session.get('role') == 'admin'
                else 'student.student_dashboard'
            )
        )
    return render_template('landing.html')


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('full_name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        if not name or not email or len(password) < 8:
            flash('Enter your name and email, and use a password with at least 8 characters.', 'danger')
        else:
            try:
                uid = execute(
                    'INSERT INTO users(full_name,email,password_hash,role) VALUES (%s,%s,%s,%s)',
                    (name, email, generate_password_hash(password), 'student'),
                )
                session.update(user_id=uid, full_name=name, role='student')
                log_action('Student registered')
                return redirect(url_for('student.student_dashboard'))
            except Exception:
                flash('That email may already be registered. Try signing in.', 'danger')
    return render_template('register.html')


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        user = query_one('SELECT * FROM users WHERE email=%s', (email,))
        if user and check_password_hash(user['password_hash'], password):
            session.update(user_id=user['user_id'], full_name=user['full_name'], role=user['role'])
            log_action('Successful login')
            return redirect(url_for('admin.admin_dashboard' if user['role'] == 'admin' else 'student.student_dashboard'))
        flash('Incorrect email or password.', 'danger')
    return render_template('login.html')


@auth_bp.route('/logout')
@login_required
def logout():
    log_action('Logout')
    session.clear()
    flash('You have been signed out.', 'success')
    return redirect(url_for('auth.login'))
