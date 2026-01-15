import sqlite3
import calendar
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
DB_NAME = "deadline_manager.db"
app.secret_key = "secret_key_123"

# --- Google設定 (あなたのIDそのまま) ---
GOOGLE_CLIENT_ID = "74305838424-rai7olc31f74p75e0n9i1kcfqp3uads7.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET = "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"

oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=GOOGLE_CLIENT_ID,
    client_secret=GOOGLE_CLIENT_SECRET,
    access_token_url='https://oauth2.googleapis.com/token',
    access_token_params=None,
    authorize_url='https://accounts.google.com/o/oauth2/auth',
    authorize_params=None,
    api_base_url='https://www.googleapis.com/oauth2/v1/',
    client_kwargs={'scope': 'openid email profile'},
    jwks_uri='https://www.googleapis.com/oauth2/v3/certs'
)

def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    # ★変更点: user_id カラムを追加 (誰のタスクか識別するため)
    c.execute('''
        CREATE TABLE IF NOT EXISTS deadlines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, 
            category TEXT,
            title TEXT,
            deadline TEXT,
            memo TEXT,
            status TEXT DEFAULT 'active'
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT
        )
    ''')
    # Adminユーザー作成
    c.execute("SELECT * FROM users WHERE username = 'admin'")
    if not c.fetchone():
        hashed_pw = generate_password_hash("password123")
        c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", ("admin", hashed_pw))
    
    conn.commit()
    conn.close()

# --- Googleログイン ---
@app.route('/google/login')
def google_login():
    redirect_uri = url_for('google_authorize', _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route('/google/callback')
def google_authorize():
    try:
        token = google.authorize_access_token()
        resp = google.get('userinfo')
        user_info = resp.json()
        google_email = user_info['email']
        
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ?", (google_email,))
        user = c.fetchone()
        
        if not user:
            c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", 
                      (google_email, 'google_oauth_user'))
            conn.commit()
            c.execute("SELECT * FROM users WHERE username = ?", (google_email,))
            user = c.fetchone()
        
        conn.close()
        session['user_id'] = user[0]
        flash(f"おかえりなさい！ {google_email} さん 🚀")
        return redirect(url_for('index'))
    except Exception as e:
        print(f"Login Error: {e}")
        flash("Googleログインに失敗しました")
        return redirect(url_for('login'))

# --- 通常ログイン ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()
        conn.close()
        if user and check_password_hash(user[2], password):
            session['user_id'] = user[0]
            return redirect(url_for('index'))
        else:
            flash("ユーザー名またはパスワードが違います")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    return redirect(url_for('login'))

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        if c.fetchone():
            flash("そのユーザー名は既に使用されています")
            conn.close()
            return redirect(url_for('signup'))
        hashed_pw = generate_password_hash(password)
        c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, hashed_pw))
        conn.commit()
        conn.close()
        flash("登録完了！")
        return redirect(url_for('login'))
    return render_template('signup.html')

@app.route('/settings', methods=['GET', 'POST'])
def settings():
    if 'user_id' not in session: return redirect(url_for('login'))
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],))
    user = c.fetchone()

    if request.method == 'POST':
        new_username = request.form.get('username')
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')

        if user['password_hash'] == 'google_oauth_user':
            flash("Googleログインユーザーは変更できません")
            return redirect(url_for('settings'))

        if not user or not check_password_hash(user['password_hash'], current_password):
            flash("現在のパスワードが違います")
            return redirect(url_for('settings'))

        if new_username and new_username != user['username']:
            c.execute("SELECT * FROM users WHERE username = ?", (new_username,))
            if c.fetchone():
                flash("その名前は使用されています")
                return redirect(url_for('settings'))
            c.execute("UPDATE users SET username = ? WHERE id = ?", (new_username, session['user_id']))
            flash("ユーザー名を変更しました")

        if new_password and new_password.strip() != "":
            new_hashed_pw = generate_password_hash(new_password)
            c.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hashed_pw, session['user_id']))
            conn.commit()
            session.pop('user_id', None)
            return redirect(url_for('login'))

        conn.commit()
        return redirect(url_for('index'))

    conn.close()
    return render_template('settings.html', user=user)

# --- メイン画面 (ここが重要！) ---
@app.route('/')
def index():
    if 'user_id' not in session: return redirect(url_for('login'))
    
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    
    # ユーザー情報取得
    c.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],))
    current_user = c.fetchone()
    
    today = datetime.now()
    year = today.year
    month = today.month
    today_str = today.strftime('%Y-%m-%d')

    # ★変更: 自分のタスクだけ取得 (user_id = ?)
    user_id = session['user_id']
    
    # リスト用
    c.execute("SELECT * FROM deadlines WHERE status='active' AND user_id=? ORDER BY deadline ASC", (user_id,))
    items = c.fetchall()

    # カレンダー用
    start_date = f"{year}-{month:02d}-01"
    end_date = f"{year}-{month:02d}-31"
    c.execute("SELECT * FROM deadlines WHERE status='active' AND user_id=? AND deadline BETWEEN ? AND ?", 
              (user_id, start_date, end_date))
    month_items = c.fetchall()
    
    conn.close()

    cal = calendar.Calendar(firstweekday=6)
    month_days = cal.monthdayscalendar(year, month)

    items_by_date = {}
    for item in month_items:
        d = int(item['deadline'].split('-')[2])
        if d not in items_by_date: items_by_date[d] = []
        items_by_date[d].append(item)

    return render_template('index.html', current_user=current_user, items=items, month_days=month_days, items_by_date=items_by_date, year=year, month=month, today_str=today_str)

# --- タスク追加 ---
@app.route('/add', methods=['POST'])
def add():
    if 'user_id' not in session: return redirect(url_for('login'))
    
    category = request.form.get('category')
    title = request.form.get('title')
    deadline = request.form.get('deadline')
    memo = request.form.get('memo')
    user_id = session['user_id'] # ★自分のIDを取得

    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    # ★変更: user_id も一緒に保存する
    c.execute("INSERT INTO deadlines (user_id, category, title, deadline, memo) VALUES (?, ?, ?, ?, ?)", 
              (user_id, category, title, deadline, memo))
    conn.commit()
    conn.close()
    return redirect(url_for('index'))

# --- タスク完了 ---
@app.route('/complete/<int:id>')
def complete(id):
    if 'user_id' not in session: return redirect(url_for('login'))
    
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    # ★変更: 自分のタスク(user_id)しか完了できないように制限
    c.execute("UPDATE deadlines SET status='completed' WHERE id=? AND user_id=?", (id, session['user_id']))
    conn.commit()
    conn.close()
    return redirect(url_for('index'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True)