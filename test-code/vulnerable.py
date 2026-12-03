import os
import sqlite3
import subprocess
import pickle
import yaml

# SQL Injection vulnerabilities
def get_user_unsafe(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # VULNERABLE: String concatenation
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()

def get_user_format(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # VULNERABLE: Format string
    query = "SELECT * FROM users WHERE username = '%s'" % username
    cursor.execute(query)
    return cursor.fetchall()

def get_user_fstring(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # VULNERABLE: f-string
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()

# Command Injection vulnerabilities
def ping_host(host):
    # VULNERABLE: shell=True with user input
    subprocess.call(f"ping -c 4 {host}", shell=True)

def run_command(cmd):
    # VULNERABLE: os.system with user input
    os.system(cmd)

# Path Traversal vulnerabilities
def read_file(filename):
    # VULNERABLE: No path validation
    with open(filename, 'r') as f:
        return f.read()

def write_file(filename, content):
    # VULNERABLE: User controlled path
    with open(filename, 'w') as f:
        f.write(content)

# Insecure Deserialization vulnerabilities
def load_pickle(data):
    # VULNERABLE: pickle.loads with untrusted data
    return pickle.loads(data)

def load_yaml_unsafe(data):
    # VULNERABLE: yaml.load without SafeLoader
    return yaml.load(data)

# Hardcoded secrets
API_KEY = "sk-1234567890abcdef"
PASSWORD = "supersecret123"
JWT_SECRET = "my-jwt-secret-key-that-is-long-enough"

def authenticate(token):
    # VULNERABLE: Hardcoded secret in JWT
    import jwt
    return jwt.decode(token, JWT_SECRET, algorithms=['HS256'])

if __name__ == "__main__":
    # Test calls
    get_user_unsafe("admin' OR '1'='1")
    get_user_format("admin' OR '1'='1")
    get_user_fstring("admin' OR '1'='1")
    ping_host("google.com; rm -rf /")
    run_command("ls; cat /etc/passwd")
    read_file("../../etc/passwd")
    write_file("../../tmp/evil.txt", "hacked")
    load_pickle(b"malicious_pickle_data")
    load_yaml_unsafe("!!python/object/apply:os.system ['rm -rf /']")