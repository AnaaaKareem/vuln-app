import os
import sqlite3
from flask import Flask, request, render_template_string, escape

app = Flask(__name__)

# --- SECRETS ---

# [SAST TP] Hardcoded Secret
AWS_ACCESS_KEY_ID = "AKIAVG1234567890" 
DB_PASSWORD = "supersecretpassword123"

# [SAST FP] Safe Secret Usage
# Looks like a secret but comes from env or is a placeholder in a safe context
SAFE_API_KEY = os.getenv("SAFE_API_KEY", "default_placeholder_value")


# --- DATABASE SETUP ---
def init_db():
    conn = sqlite3.connect(':memory:')
    c = conn.cursor()
    c.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)')
    c.execute('INSERT INTO users (username, password) VALUES ("admin", "admin123")')
    c.execute('INSERT INTO users (username, password) VALUES ("user", "user123")')
    conn.commit()
    return conn

# Global db connection for simplicity in this vuln app (not thread safe but fine for purpose)
# In a real app we'd use g or connect per request, but this works for simple DAST testing.
db_conn = init_db()

@app.route('/')
def index():
    return """
    <h1>Vulnerable App for SAST/DAST Benchmarking</h1>
    <ul>
        <li><a href="/sqli_tp?user=admin">SQL Injection TP</a></li>
        <li><a href="/sqli_fp?user=admin">SQL Injection FP</a></li>
        <li><a href="/xss_tp?q=hello">XSS Reflected TP</a></li>
        <li><a href="/xss_fp?q=hello">XSS Reflected FP</a></li>
        <li><a href="/cmd_tp?ip=127.0.0.1">Command Injection TP</a></li>
        <li><a href="/cmd_fp?ip=127.0.0.1">Command Injection FP</a></li>
    </ul>
    """

# --- SQL INJECTION ---

@app.route('/sqli_tp')
def sqli_tp():
    """
    [SAST/DAST TP] SQL Injection
    Vulnerability: Concatenating user input directly into SQL query.
    Effect: Attackers can view all users.
    Payload: /sqli_tp?user=admin' OR '1'='1
    """
    user = request.args.get('user', '')
    # VULNERABLE DIRECT CONCATENATION
    query = "SELECT * FROM users WHERE username = '" + user + "'"
    
    try:
        c = db_conn.cursor()
        c.execute(query)
        rows = c.fetchall()
        return f"Query: {query} <br> Result: {rows}"
    except Exception as e:
        return f"Error: {e}"

@app.route('/sqli_fp')
def sqli_fp():
    """
    [SAST/DAST FP] Safe SQL Query
    Why FP? It might look like concatenation or use string formatting,
    but we use parameterized queries which are safe.
    """
    user = request.args.get('user', '')
    # SAFE PARAMETERIZED QUERY
    query = "SELECT * FROM users WHERE username = ?"
    
    try:
        c = db_conn.cursor()
        c.execute(query, (user,))
        rows = c.fetchall()
        return f"Safe Query executed for user: {escape(user)} <br> Result: {rows}"
    except Exception as e:
        return f"Error: {e}"


# --- CROSS-SITE SCRIPTING (XSS) ---

@app.route('/xss_tp')
def xss_tp():
    """
    [SAST/DAST TP] Reflected XSS
    Vulnerability: Returning user input without escaping.
    Payload: /xss_tp?q=<script>alert(1)</script>
    """
    q = request.args.get('q', '')
    # VULNERABLE: render_template_string helps demonstrate SSTI too, but mostly XSS here if referenced directly
    # Using simple return for direct reflection
    return f"Search results for: {q}"

@app.route('/xss_fp')
def xss_fp():
    """
    [SAST/DAST FP] Safe XSS
    Why FP? Input is explicitly escaped.
    """
    q = request.args.get('q', '')
    # SAFE: escape() handles HTML entities
    safe_q = escape(q)
    return f"Search results for: {safe_q}"


# --- COMMAND INJECTION ---

@app.route('/cmd_tp')
def cmd_tp():
    """
    [SAST/DAST TP] Command Injection
    Vulnerability: Passing unvalidated input to os.system
    Payload: /cmd_tp?ip=127.0.0.1; ls
    """
    ip = request.args.get('ip', '127.0.0.1')
    # VULNERABLE
    cmd = f"ping -c 1 {ip}"
    output = os.popen(cmd).read()
    return f"<pre>{output}</pre>"

@app.route('/cmd_fp')
def cmd_fp():
    """
    [SAST/DAST FP] Safe Command Execution
    Why FP? Input is validated to ensure it's just an IP address.
    """
    ip = request.args.get('ip', '127.0.0.1')
    
    # Simple validation
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return "Invalid IP format"
        
    # Still usage of basic string formatting but input is strictly validated
    cmd = f"ping -c 1 {ip}"
    # In a real secure app we'd also use subprocess.run with shell=False and list args
    # But for an FP, showing validation works
    try:
        output = os.popen(cmd).read()
        return f"<pre>{output}</pre>"
    except Exception as e:
        return f"Error: {e}"

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
