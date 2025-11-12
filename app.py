from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
import hashlib
import os

app = Flask(__name__)
CORS(app)  # Enable CORS for frontend

DATABASE = 'users.db'

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS instructors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                expertise TEXT
            )
        ''')
        conn.commit()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    name = data.get('name')
    email = data.get('email')
    password = data.get('password')
    role = data.get('role')
    expertise = data.get('expertise', None)

    if not all([name, email, password, role]):
        return jsonify({'error': 'Missing required fields'}), 400

    if role not in ['student', 'instructor']:
        return jsonify({'error': 'Invalid role'}), 400

    password_hash = hash_password(password)

    try:
        with get_db() as conn:
            if role == 'student':
                conn.execute('INSERT INTO students (name, email, password_hash) VALUES (?, ?, ?)',
                             (name, email, password_hash))
            elif role == 'instructor':
                conn.execute('INSERT INTO instructors (name, email, password_hash, expertise) VALUES (?, ?, ?, ?)',
                             (name, email, password_hash, expertise))
            conn.commit()
        return jsonify({'message': 'User registered successfully'}), 201
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Email already exists'}), 409

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')

    if not all([email, password]):
        return jsonify({'error': 'Missing email or password'}), 400

    password_hash = hash_password(password)

    with get_db() as conn:
        # Check students table
        student = conn.execute('SELECT * FROM students WHERE email = ? AND password_hash = ?',
                               (email, password_hash)).fetchone()
        if student:
            return jsonify({'message': 'Login successful', 'role': 'student'}), 200

        # Check instructors table
        instructor = conn.execute('SELECT * FROM instructors WHERE email = ? AND password_hash = ?',
                                  (email, password_hash)).fetchone()
        if instructor:
            return jsonify({'message': 'Login successful', 'role': 'instructor'}), 200

    return jsonify({'error': 'Invalid credentials'}), 401

if __name__ == '__main__':
    init_db()
    app.run(debug=True) 
