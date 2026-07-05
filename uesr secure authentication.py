from flask import Flask, request, jsonify
import bcrypt
import jwt
import datetime
from functools import wraps

app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'  # Change this in production!

# In-memory user store (replace with a database in production)
users = {}

# Helper: Token-required decorator
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({'message': 'Token is missing!'}), 403
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = users.get(data['user'])
        except Exception as e:
            return jsonify({'message': 'Token is invalid!'}), 403
        return f(current_user, *args, **kwargs)
    return decorated

# Route: Register
@app.route('/register', methods=['POST'])
def register():
    data = request.json
    username = data['username']
    password = data['password'].encode('utf-8')

    if username in users:
        return jsonify({'message': 'User already exists!'}), 400

    hashed = bcrypt.hashpw(password, bcrypt.gensalt())
    users[username] = {'password': hashed}
    return jsonify({'message': 'User registered successfully!'})

# Route: Login
@app.route('/login', methods=['POST'])
def login():
    data = request.json
    username = data['username']
    password = data['password'].encode('utf-8')

    user = users.get(username)
    if not user or not bcrypt.checkpw(password, user['password']):
        return jsonify({'message': 'Invalid credentials!'}), 401

    token = jwt.encode(
        {'user': username, 'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=30)},
        app.config['SECRET_KEY'],
        algorithm="HS256"
    )
    return jsonify({'token': token})

# Route: Protected
@app.route('/protected', methods=['GET'])
@token_required
def protected(current_user):
    return jsonify({'message': f'Welcome {current_user}!'})

if __name__ == '__main__':
    app.run(debug=True)
