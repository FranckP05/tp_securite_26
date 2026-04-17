import bcrypt
from flask import Flask, request, redirect, url_for, render_template, session, flash
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_limiter import Limiter
#from flask_wtf.csrf import CSRFProtect
from models import db, User
from datetime import datetime, timedelta

import os

app = Flask(__name__)

# ------------- CONFIGURATION DE SECURITE -----------------------

app.config['SECRET_KEY'] = os.urandom(32)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'

app.config['SESSION_COOKIE_SECURE']= False # True en production (HTTPS)
app.config['SESSION_COOKIE_HTTPONLY'] = True

# JS ne peut pas lire le cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax' # Protection CSRF
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30) # Timeout session

# ── INITIALISATION DES EXTENSIONS ───────────────────────────────
db.init_app(app)
#csrf= CSRFProtect(app)

# Protection CSRF sur tous les formulaires POST
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Limiteur de debit : max 5 tentatives de connexion par minute par IP
limiter = Limiter(
app=app,
key_func=get_remote_address,
default_limits=['200 per day', '50 per hour']
)
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def index():
    return redirect(url_for('login'))

# ── INSCRIPTION ─────────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        # Validation des entrees
        if len(username) < 3 or len(username) > 30:
            flash('Le nom doit contenir 3-30 caractères.', 'error')
            return render_template('register.html')
        if len(password) < 12:
            flash('Le mot de passe doit contenir au moins 12 caractères.','error')
            return render_template('register.html')
        # Verifier l'unicité du nom d'utilisateur
        if User.query.filter_by(username=username).first():
            flash('Nom d utilisateur deja existant.', 'error')
            return render_template('register.html')
        # Hacher le mot de passe avec bcrypt (facteur de cout 12)
        # bcrypt génère et intègre automatiquement un sel unique
        pwd_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))
        user = User(username=username, password_hash=pwd_hash.decode('utf-8'))
        db.session.add(user)
        db.session.commit()
        flash('Compte cree ! Veuillez vous connecter.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')


# ----------------- CONNEXION --------------------------------
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('5 per minute') # Limite de debit : blocage apres 5 tentatives/minute
def login():
    print(f"Login request from IP: {request.remote_addr}")
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        # Verifier le verrouillage du compte
        if user and user.locked_until and datetime.utcnow() < user.locked_until:
            remaining = int((user.locked_until - datetime.utcnow()).total_seconds() / 60)
            flash(f'Compte verrouille. Reessayer dans {remaining} minutes.','error')
            return render_template('login.html')
        # Verifier le mot de passe avec bcrypt
        if user and bcrypt.checkpw(password.encode('utf-8'), user.password_hash.encode('utf-8')):
            # SUCCÈS : réinitialiser le compteur d'échecs
            user.failed_logins = 0
            user.locked_until = None
            db.session.commit()
            # Régénérer la session pour éviter la fixation de session
            session.clear()
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            # ÉCHEC : incrementer le compteur, verrouiller si seuil atteint
            if user:
                user.failed_logins += 1
                if user.failed_logins >= 5:
                    user.locked_until = datetime.utcnow() + timedelta(minutes=15)
                    flash('Trop de tentatives. Compte verrouille 15 minutes.','error')
                else:
                    flash(f'Identifiants invalides. {5-user.failed_logins} tentatives restantes.', 'error')
                db.session.commit()
            else:
                # Message générique — ne pas reveler si l'utilisateur existe
                flash('Identifiants invalides.', 'error')
    return render_template('login.html')

# ------------------- ROUTE PROTEGE --------------------
@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    session.clear()
    # Invalider la session cote serveur
    return redirect(url_for('login'))

@app.route('/users')
@login_required
def users():
    all_users = User.query.order_by(User.created_at.desc()).all()
    return render_template('users.html', users=all_users)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=False, host='0.0.0.0', port=5000)