import os
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, g, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24).hex()
DATABASE = os.path.join(app.root_path, 'blog.db')

login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Пожалуйста, войдите в аккаунт для доступа к этой странице.'


# ---------------------------------------------------------------------------
# Вспомогательные функции для работы с базой данных
# ---------------------------------------------------------------------------

def get_db():
    """Получить соединение с БД (создаётся один раз за запрос)."""
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


@app.teardown_appcontext
def close_db(exc):
    """Закрыть соединение с БД в конце запроса."""
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    """Инициализация таблиц базы данных."""
    db = get_db()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            bio TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            visibility TEXT NOT NULL DEFAULT 'public',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL
        );

        CREATE TABLE IF NOT EXISTS post_tags (
            post_id INTEGER NOT NULL,
            tag_id INTEGER NOT NULL,
            PRIMARY KEY (post_id, tag_id),
            FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
            FOREIGN KEY (tag_id) REFERENCES tags(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS subscriptions (
            follower_id INTEGER NOT NULL,
            followed_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (follower_id, followed_id),
            FOREIGN KEY (follower_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (followed_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            body TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
            FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS access_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL,
            requester_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
            FOREIGN KEY (requester_id) REFERENCES users(id) ON DELETE CASCADE,
            UNIQUE(post_id, requester_id)
        );
    ''')
    db.commit()


# ---------------------------------------------------------------------------
# Модель пользователя для Flask-Login
# ---------------------------------------------------------------------------

class User(UserMixin):
    def __init__(self, id, username, email, password_hash, bio='', created_at=None):
        self.id = id
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.bio = bio
        self.created_at = created_at


@login_manager.user_loader
def load_user(user_id):
    """Загрузка пользователя по ID для Flask-Login."""
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if row:
        return User(**dict(row))
    return None


def get_user_by_username(username):
    """Поиск пользователя по имени."""
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    if row:
        return User(**dict(row))
    return None


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

def sync_tags(post_id, tag_string):
    """Разбор строки тегов через запятую и привязка к посту."""
    db = get_db()
    db.execute('DELETE FROM post_tags WHERE post_id = ?', (post_id,))
    if not tag_string or not tag_string.strip():
        return
    tag_names = [t.strip().lower() for t in tag_string.split(',') if t.strip()]
    for name in set(tag_names):
        row = db.execute('SELECT id FROM tags WHERE name = ?', (name,)).fetchone()
        if row:
            tag_id = row['id']
        else:
            cur = db.execute('INSERT INTO tags (name) VALUES (?)', (name,))
            tag_id = cur.lastrowid
        db.execute(
            'INSERT OR IGNORE INTO post_tags (post_id, tag_id) VALUES (?, ?)',
            (post_id, tag_id)
        )
    db.commit()


def get_post_tags(post_id):
    """Получить список тегов поста."""
    db = get_db()
    rows = db.execute('''
        SELECT t.name FROM tags t
        JOIN post_tags pt ON pt.tag_id = t.id
        WHERE pt.post_id = ?
        ORDER BY t.name
    ''', (post_id,)).fetchall()
    return [r['name'] for r in rows]


def can_view_post(post, user):
    """Проверка, может ли пользователь просматривать пост по его видимости."""
    if post['visibility'] == 'public':
        return True
    if user and user.is_authenticated:
        if post['author_id'] == user.id:
            return True
        if post['visibility'] == 'hidden':
            db = get_db()
            req = db.execute(
                'SELECT status FROM access_requests WHERE post_id = ? AND requester_id = ?',
                (post['id'], user.id)
            ).fetchone()
            return req and req['status'] == 'approved'
    return False


# ---------------------------------------------------------------------------
# Маршруты — Аутентификация
# ---------------------------------------------------------------------------

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('feed'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        password2 = request.form.get('password2', '')

        errors = []
        if not username or len(username) < 3:
            errors.append('Имя пользователя должно быть не менее 3 символов.')
        if not email or '@' not in email:
            errors.append('Введите корректный email.')
        if len(password) < 6:
            errors.append('Пароль должен быть не менее 6 символов.')
        if password != password2:
            errors.append('Пароли не совпадают.')

        db = get_db()
        if db.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone():
            errors.append('Это имя пользователя уже занято.')
        if db.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone():
            errors.append('Этот email уже зарегистрирован.')

        if errors:
            for e in errors:
                flash(e, 'danger')
            return render_template('register.html', username=username, email=email)

        pw_hash = generate_password_hash(password)
        db.execute(
            'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
            (username, email, pw_hash)
        )
        db.commit()
        flash('Регистрация прошла успешно! Войдите в аккаунт.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('feed'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = get_user_by_username(username)
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            next_page = request.args.get('next')
            return redirect(next_page or url_for('feed'))
        flash('Неверное имя пользователя или пароль.', 'danger')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Вы вышли из аккаунта.', 'info')
    return redirect(url_for('index'))


# ---------------------------------------------------------------------------
# Маршруты — Публичные страницы
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    db = get_db()
    tag_filter = request.args.get('tag', '').strip()
    sort = request.args.get('sort', 'newest')

    query = '''
        SELECT p.*, u.username AS author_name
        FROM posts p JOIN users u ON p.author_id = u.id
        WHERE p.visibility = 'public'
    '''
    params = []

    if tag_filter:
        query += '''
            AND p.id IN (
                SELECT pt.post_id FROM post_tags pt
                JOIN tags t ON t.id = pt.tag_id WHERE t.name = ?
            )
        '''
        params.append(tag_filter.lower())

    if sort == 'oldest':
        query += ' ORDER BY p.created_at ASC'
    else:
        query += ' ORDER BY p.created_at DESC'

    posts = db.execute(query, params).fetchall()

    all_tags = db.execute(
        'SELECT DISTINCT t.name FROM tags t '
        'JOIN post_tags pt ON pt.tag_id = t.id '
        'JOIN posts p ON p.id = pt.post_id '
        'WHERE p.visibility = \'public\' ORDER BY t.name'
    ).fetchall()

    post_list = []
    for p in posts:
        d = dict(p)
        d['tags'] = get_post_tags(p['id'])
        post_list.append(d)

    return render_template(
        'index.html', posts=post_list,
        all_tags=[t['name'] for t in all_tags],
        current_tag=tag_filter, current_sort=sort
    )


# ---------------------------------------------------------------------------
# Маршруты — Лента подписок
# ---------------------------------------------------------------------------

@app.route('/feed')
@login_required
def feed():
    db = get_db()
    tag_filter = request.args.get('tag', '').strip()
    sort = request.args.get('sort', 'newest')

    query = '''
        SELECT p.*, u.username AS author_name
        FROM posts p
        JOIN users u ON p.author_id = u.id
        JOIN subscriptions s ON s.followed_id = p.author_id
        WHERE s.follower_id = ? AND p.visibility = 'public'
    '''
    params = [current_user.id]

    if tag_filter:
        query += '''
            AND p.id IN (
                SELECT pt.post_id FROM post_tags pt
                JOIN tags t ON t.id = pt.tag_id WHERE t.name = ?
            )
        '''
        params.append(tag_filter.lower())

    if sort == 'oldest':
        query += ' ORDER BY p.created_at ASC'
    else:
        query += ' ORDER BY p.created_at DESC'

    posts = db.execute(query, params).fetchall()
    post_list = []
    for p in posts:
        d = dict(p)
        d['tags'] = get_post_tags(p['id'])
        post_list.append(d)

    return render_template('feed.html', posts=post_list, current_sort=sort, current_tag=tag_filter)


# ---------------------------------------------------------------------------
# Маршруты — CRUD постов
# ---------------------------------------------------------------------------

@app.route('/post/new', methods=['GET', 'POST'])
@login_required
def new_post():
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        body = request.form.get('body', '').strip()
        visibility = request.form.get('visibility', 'public')
        tags_str = request.form.get('tags', '')

        if not title:
            flash('Заголовок обязателен.', 'danger')
            return render_template('post_form.html', title=title, body=body,
                                   tags=tags_str, visibility=visibility)
        if not body:
            flash('Текст поста обязателен.', 'danger')
            return render_template('post_form.html', title=title, body=body,
                                   tags=tags_str, visibility=visibility)
        if visibility not in ('public', 'hidden'):
            visibility = 'public'

        db = get_db()
        cur = db.execute(
            'INSERT INTO posts (author_id, title, body, visibility) VALUES (?, ?, ?, ?)',
            (current_user.id, title, body, visibility)
        )
        db.commit()
        sync_tags(cur.lastrowid, tags_str)
        flash('Пост опубликован!', 'success')
        return redirect(url_for('view_post', post_id=cur.lastrowid))
    return render_template('post_form.html')


@app.route('/post/<int:post_id>')
def view_post(post_id):
    db = get_db()
    post = db.execute(
        'SELECT p.*, u.username AS author_name FROM posts p '
        'JOIN users u ON p.author_id = u.id WHERE p.id = ?',
        (post_id,)
    ).fetchone()
    if not post:
        abort(404)

    if not can_view_post(post, current_user):
        # Проверяем, может ли пользователь запросить доступ
        if current_user.is_authenticated and post['visibility'] == 'hidden':
            return render_template('request_access.html', post=post)
        abort(403)

    comments = db.execute(
        'SELECT c.*, u.username AS author_name FROM comments c '
        'JOIN users u ON c.author_id = u.id WHERE c.post_id = ? '
        'ORDER BY c.created_at ASC',
        (post_id,)
    ).fetchall()

    tags = get_post_tags(post_id)
    return render_template('post_detail.html', post=post, comments=comments, tags=tags)


@app.route('/post/<int:post_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_post(post_id):
    db = get_db()
    post = db.execute('SELECT * FROM posts WHERE id = ?', (post_id,)).fetchone()
    if not post:
        abort(404)
    if post['author_id'] != current_user.id:
        abort(403)

    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        body = request.form.get('body', '').strip()
        visibility = request.form.get('visibility', 'public')
        tags_str = request.form.get('tags', '')

        if not title or not body:
            flash('Заголовок и текст обязательны.', 'danger')
            return render_template('post_form.html', post=post, title=title,
                                   body=body, tags=tags_str, visibility=visibility, editing=True)

        if visibility not in ('public', 'hidden'):
            visibility = 'public'

        db.execute(
            'UPDATE posts SET title=?, body=?, visibility=?, updated_at=CURRENT_TIMESTAMP WHERE id=?',
            (title, body, visibility, post_id)
        )
        db.commit()
        sync_tags(post_id, tags_str)
        flash('Пост обновлён!', 'success')
        return redirect(url_for('view_post', post_id=post_id))

    tags = ', '.join(get_post_tags(post_id))
    return render_template('post_form.html', post=post, title=post['title'],
                           body=post['body'], tags=tags,
                           visibility=post['visibility'], editing=True)


@app.route('/post/<int:post_id>/delete', methods=['POST'])
@login_required
def delete_post(post_id):
    db = get_db()
    post = db.execute('SELECT * FROM posts WHERE id = ?', (post_id,)).fetchone()
    if not post:
        abort(404)
    if post['author_id'] != current_user.id:
        abort(403)
    db.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    db.commit()
    flash('Пост удалён.', 'info')
    return redirect(url_for('my_posts'))


@app.route('/my-posts')
@login_required
def my_posts():
    db = get_db()
    posts = db.execute(
        'SELECT * FROM posts WHERE author_id = ? ORDER BY created_at DESC',
        (current_user.id,)
    ).fetchall()
    post_list = []
    for p in posts:
        d = dict(p)
        d['tags'] = get_post_tags(p['id'])
        post_list.append(d)
    return render_template('my_posts.html', posts=post_list)


# ---------------------------------------------------------------------------
# Маршруты — Запросы доступа к скрытым постам
# ---------------------------------------------------------------------------

@app.route('/post/<int:post_id>/request-access', methods=['POST'])
@login_required
def request_access(post_id):
    db = get_db()
    post = db.execute('SELECT * FROM posts WHERE id = ?', (post_id,)).fetchone()
    if not post or post['visibility'] != 'hidden':
        abort(404)
    if post['author_id'] == current_user.id:
        return redirect(url_for('view_post', post_id=post_id))

    try:
        db.execute(
            'INSERT INTO access_requests (post_id, requester_id) VALUES (?, ?)',
            (post_id, current_user.id)
        )
        db.commit()
        flash('Запрос на доступ отправлен!', 'success')
    except sqlite3.IntegrityError:
        flash('Вы уже отправляли запрос на доступ к этому посту.', 'info')

    return redirect(url_for('index'))


@app.route('/access-requests')
@login_required
def access_requests():
    db = get_db()
    requests_list = db.execute('''
        SELECT ar.*, p.title AS post_title, u.username AS requester_name
        FROM access_requests ar
        JOIN posts p ON p.id = ar.post_id
        JOIN users u ON u.id = ar.requester_id
        WHERE p.author_id = ? AND ar.status = 'pending'
        ORDER BY ar.created_at DESC
    ''', (current_user.id,)).fetchall()
    return render_template('access_requests.html', requests=requests_list)


@app.route('/access-requests/<int:req_id>/<action>', methods=['POST'])
@login_required
def handle_access_request(req_id, action):
    if action not in ('approve', 'deny'):
        abort(400)
    db = get_db()
    req = db.execute('''
        SELECT ar.*, p.author_id FROM access_requests ar
        JOIN posts p ON p.id = ar.post_id WHERE ar.id = ?
    ''', (req_id,)).fetchone()
    if not req or req['author_id'] != current_user.id:
        abort(403)
    status = 'approved' if action == 'approve' else 'denied'
    status_text = 'одобрен' if action == 'approve' else 'отклонён'
    db.execute('UPDATE access_requests SET status = ? WHERE id = ?', (status, req_id))
    db.commit()
    flash(f'Запрос {status_text}.', 'success')
    return redirect(url_for('access_requests'))


# ---------------------------------------------------------------------------
# Маршруты — Комментарии
# ---------------------------------------------------------------------------

@app.route('/post/<int:post_id>/comment', methods=['POST'])
@login_required
def add_comment(post_id):
    db = get_db()
    post = db.execute('SELECT * FROM posts WHERE id = ?', (post_id,)).fetchone()
    if not post:
        abort(404)
    if not can_view_post(post, current_user):
        abort(403)

    body = request.form.get('body', '').strip()
    if not body:
        flash('Комментарий не может быть пустым.', 'danger')
        return redirect(url_for('view_post', post_id=post_id))

    db.execute(
        'INSERT INTO comments (post_id, author_id, body) VALUES (?, ?, ?)',
        (post_id, current_user.id, body)
    )
    db.commit()
    flash('Комментарий добавлен!', 'success')
    return redirect(url_for('view_post', post_id=post_id))


# ---------------------------------------------------------------------------
# Маршруты — Подписки
# ---------------------------------------------------------------------------

@app.route('/user/<username>')
def user_profile(username):
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    if not user:
        abort(404)

    posts = db.execute(
        'SELECT * FROM posts WHERE author_id = ? AND visibility = \'public\' ORDER BY created_at DESC',
        (user['id'],)
    ).fetchall()

    is_following = False
    if current_user.is_authenticated:
        row = db.execute(
            'SELECT 1 FROM subscriptions WHERE follower_id = ? AND followed_id = ?',
            (current_user.id, user['id'])
        ).fetchone()
        is_following = row is not None

    followers_count = db.execute(
        'SELECT COUNT(*) AS c FROM subscriptions WHERE followed_id = ?', (user['id'],)
    ).fetchone()['c']
    following_count = db.execute(
        'SELECT COUNT(*) AS c FROM subscriptions WHERE follower_id = ?', (user['id'],)
    ).fetchone()['c']

    post_list = []
    for p in posts:
        d = dict(p)
        d['tags'] = get_post_tags(p['id'])
        post_list.append(d)

    return render_template(
        'profile.html', profile_user=user, posts=post_list,
        is_following=is_following,
        followers_count=followers_count, following_count=following_count
    )


@app.route('/user/<username>/follow', methods=['POST'])
@login_required
def follow_user(username):
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    if not user:
        abort(404)
    if user['id'] == current_user.id:
        flash('Нельзя подписаться на самого себя.', 'warning')
        return redirect(url_for('user_profile', username=username))

    try:
        db.execute(
            'INSERT INTO subscriptions (follower_id, followed_id) VALUES (?, ?)',
            (current_user.id, user['id'])
        )
        db.commit()
        flash(f'Вы подписались на {username}!', 'success')
    except sqlite3.IntegrityError:
        flash(f'Вы уже подписаны на {username}.', 'info')
    return redirect(url_for('user_profile', username=username))


@app.route('/user/<username>/unfollow', methods=['POST'])
@login_required
def unfollow_user(username):
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    if not user:
        abort(404)
    db.execute(
        'DELETE FROM subscriptions WHERE follower_id = ? AND followed_id = ?',
        (current_user.id, user['id'])
    )
    db.commit()
    flash(f'Вы отписались от {username}.', 'info')
    return redirect(url_for('user_profile', username=username))


@app.route('/users')
def users_list():
    db = get_db()
    users = db.execute('SELECT id, username, bio, created_at FROM users ORDER BY username').fetchall()
    return render_template('users.html', users=users)


# ---------------------------------------------------------------------------
# Инициализация и запуск
# ---------------------------------------------------------------------------

with app.app_context():
    init_db()


if __name__ == '__main__':
    app.run(debug=True)
