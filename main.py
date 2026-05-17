import os
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
import sqlite3
from functools import wraps
# pip install flask werkzeug cryptography

app = Flask(__name__)
app.secret_key = os.urandom(24)

key = Fernet.generate_key()
cipher_suite = Fernet(key)

def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        encrypted_data TEXT,
        salt TEXT
    )
    ''')
    conn.commit()
    conn.close()

def encrypt_user_data(data):
    return cipher_suite.encrypt(data.encode()).decode()

def decrypt_user_data(encrypted_data):
    return cipher_suite.decrypt(encrypted_data.encode()).decode()

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Пожалуйста, войдите в систему для доступа к этой странице.')
            return redirect(url_for('login'))
        return f(*args, **kwargs)

    return decorated_function

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        conn.close()
# Аутентификация пользователя
        if user and check_password_hash(user[1], password):
            session['user_id'] = user[0]
            session['username'] = username
            flash('Вы успешно вошли в систему.')
            return redirect(url_for('dashboard'))
        else:
            flash('Неверное имя пользователя или пароль.')
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        full_name = request.form.get('full_name', '')
        email = request.form.get('email', '')

        if not username or not password:
            flash('Имя пользователя и пароль обязательны для заполнения')
            return redirect(url_for('register'))

        encrypted_data = encrypt_user_data(f"{full_name}||{email}")
# Регистрация нового пользователя
        try:
            conn = sqlite3.connect('users.db')
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, password_hash, encrypted_data) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), encrypted_data)
            )
            conn.commit()
            flash('Регистрация прошла успешно. Теперь вы можете войти.')
            return redirect(url_for('login'))
# Регистрация нового пользователя
        except sqlite3.IntegrityError:
            flash('Имя пользователя уже занято.')
            return redirect(url_for('register'))
        finally:
            conn.close()
    return render_template('register.html')

@app.route('/dashboard')
@login_required
def dashboard():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute("SELECT encrypted_data FROM users WHERE id = ?", (session['user_id'],))
    encrypted_data = cursor.fetchone()[0]
    conn.close()
    decrypted_data = decrypt_user_data(encrypted_data)
    full_name, email = decrypted_data.split('||')
    return render_template('dashboard.html', username=session['username'],
                           full_name=full_name, email=email)

if __name__ == '__main__':
    init_db()
    app.run(ssl_context='adhoc')
