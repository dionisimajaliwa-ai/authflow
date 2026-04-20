from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_mail import Mail, Message
from itsdangerous import URLSafeTimedSerializer, SignatureExpired
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3, os

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'authflow-siri-kali-2026')

app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.environ.get('EMAIL_USER')
app.config['MAIL_PASSWORD'] = os.environ.get('EMAIL_PASS')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('EMAIL_USER')

mail = Mail(app)
s = URLSafeTimedSerializer(app.secret_key)

def get_db():
    conn = sqlite3.connect('auth.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY,
                 email TEXT UNIQUE NOT NULL,
                 password TEXT NOT NULL,
                 verified INTEGER DEFAULT 0)''')
    conn.commit()
    conn.close()
init_db()

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/register', methods=['POST'])
def register():
    email = request.form['email']
    password = request.form['password']
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE email =?', (email,)).fetchone()
    if user:
        flash('Email tayari imesajiliwa!')
        return redirect(url_for('home'))
    hashed_pw = generate_password_hash(password)
    conn.execute('INSERT INTO users (email, password) VALUES (?,?)', (email, hashed_pw))
    conn.commit()
    token = s.dumps(email, salt='email-confirm')
    link = url_for('confirm_email', token=token, _external=True)
    msg = Message('Thibitisha Email Yako - AuthFlow', recipients=[email])
    msg.body = f'Karibu! Bonyeza link hapa kuthibitisha email yako: {link}\n\nLink itakufa baada ya saa 1.'
    mail.send(msg)
    conn.close()
    flash('Umejisajili! Angalia email yako kuthibitisha account.')
    return redirect(url_for('home'))

@app.route('/confirm/<token>')
def confirm_email(token):
    try:
        email = s.loads(token, salt='email-confirm', max_age=3600)
    except SignatureExpired:
        return '<h1>Samahani, link imeisha muda!</h1><a href="/">Rudi Nyumbani</a>'
    conn = get_db()
    conn.execute('UPDATE users SET verified = 1 WHERE email =?', (email,))
    conn.commit()
    conn.close()
    return '<h1>Email imethibitishwa! ✅</h1><a href="/">Login Sasa</a>'

@app.route('/login', methods=['POST'])
def login():
    email = request.form['email']
    password = request.form['password']
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE email =?', (email,)).fetchone()
    conn.close()
    if user and check_password_hash(user['password'], password):
        if user['verified'] == 0:
            flash('Tafadhali thibitisha email yako kwanza! Angalia inbox.')
            return redirect(url_for('home'))
        session['user'] = user['email']
        return redirect(url_for('dashboard'))
    else:
        flash('Email au password si sahihi!')
        return redirect(url_for('home'))

@app.route('/forgot', methods=['POST'])
def forgot():
    email = request.form['email']
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE email =?', (email,)).fetchone()
    conn.close()
    if user:
        token = s.dumps(email, salt='password-reset')
        link = url_for('reset_password', token=token, _external=True)
        msg = Message('Badilisha Password - AuthFlow', recipients=[email])
        msg.body = f'Umeomba kubadilisha password. Bonyeza hapa: {link}\n\nLink itakufa baada ya dakika 15.'
        mail.send(msg)
    flash('Kama email ipo, tumetuma link ya kubadilisha password.')
    return redirect(url_for('home'))

@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset_password(token):
    try:
        email = s.loads(token, salt='password-reset', max_age=900)
    except SignatureExpired:
        return '<h1>Link imeisha muda!</h1><a href="/">Omba tena</a>'
    if request.method == 'POST':
        new_password = generate_password_hash(request.form['password'])
        conn = get_db()
        conn.execute('UPDATE users SET password =? WHERE email =?', (new_password, email))
        conn.commit()
        conn.close()
        flash('Password imebadilishwa! Login sasa.')
        return redirect(url_for('home'))
    return render_template('reset.html', token=token)

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('home'))
    return f'<h1>Karibu {session["user"]}</h1><p>Umefanikiwa kuingia!</p><a href="/logout">Logout</a>'

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(debug=False)
