from flask import Flask, request, session, redirect, render_template_string 

import json 

import datetime 

import secrets 

import os 

 

app = Flask(__name__) 

app.secret_key = secrets.token_hex(32) 

 

# Demo users 

USERS = { 

"john": "1234", 

"reem": "1234", 

"lara": "1234" 

} 

 

# ───────────────────────────────────────────── 

# LOGGING SETUP 

# ───────────────────────────────────────────── 

LOG_DIR = "/app/logs" 

LOG_FILE = f"{LOG_DIR}/honeypot.log" 

 

# Ensure log directory exists 

os.makedirs(LOG_DIR, exist_ok=True) 

 

 

def log_event(data): 

try: 

with open(LOG_FILE, "a") as f: 

f.write(json.dumps(data, ensure_ascii=False) + "\n") 

f.flush() 

 

print("LOGGED EVENT:", data) 

 

except Exception as e: 

print("LOGGING ERROR:", str(e)) 

 

 

# ───────────────────────────────────────────── 

# CSS THEME 

# ───────────────────────────────────────────── 

BASE_STYLE = """ 

<style> 

body { 

margin: 0; 

font-family: Arial, sans-serif; 

background: linear-gradient(180deg, #070d18 0%, #0a1628 100%); 

color: #eaeef5; 

} 

 

.topbar { 

background: #0a1628; 

color: white; 

padding: 14px 20px; 

display: flex; 

justify-content: space-between; 

align-items: center; 

} 

 

.container { 

padding: 20px; 

} 

 

.card { 

background: rgba(255, 255, 255, 0.05); 

padding: 20px; 

border-radius: 10px; 

margin: 10px 0; 

border: 1px solid rgba(201, 168, 76, 0.15); 

} 

 

.nav a { 

margin-right: 15px; 

color: #c9a84c; 

text-decoration: none; 

} 

 

button { 

background: #c9a84c; 

border: none; 

padding: 10px 14px; 

cursor: pointer; 

border-radius: 6px; 

} 

 

input { 

padding: 10px; 

margin: 6px 0; 

width: 100%; 

border-radius: 6px; 

border: 1px solid rgba(255,255,255,0.2); 

background: rgba(255,255,255,0.05); 

color: white; 

} 

 

.login-box { 

width: 320px; 

margin: 100px auto; 

background: rgba(10, 22, 40, 0.9); 

padding: 24px; 

border-radius: 12px; 

border: 1px solid rgba(201, 168, 76, 0.2); 

} 

 

.small { 

color: #8a9ab5; 

font-size: 12px; 

} 

</style> 

""" 

 

# ───────────────────────────────────────────── 

# LOGIN PAGE 

# ───────────────────────────────────────────── 

@app.route("/", methods=["GET", "POST"]) 

def login(): 

 

error = "" 

 

if request.method == "POST": 

 

# Support BOTH JSON requests and HTML form requests 

data = request.get_json(silent=True) or {} 

 

u = data.get("username") or request.form.get("username") or "" 

p = data.get("password") or request.form.get("password") or "" 

 

# Better IP extraction 

client_ip = request.headers.get( 

"X-Forwarded-For", 

request.remote_addr 

) 

 

log = { 

"ip": client_ip, 

"timestamp": str(datetime.datetime.utcnow()), 

"username": u, 

"password": p, 

"user_agent": request.headers.get("User-Agent"), 

"endpoint": "/login", 

"status": "failed" 

} 

 

# Successful login 

if u in USERS and USERS[u] == p: 

 

log["status"] = "success" 

 

log_event(log) 

 

session["user"] = u 

 

return redirect("/dashboard") 

 

# Failed login 

log_event(log) 

 

error = "Invalid login" 

 

return render_template_string(f""" 

{BASE_STYLE} 

 

<div class="login-box"> 

<h2>NorthBridge Login</h2> 

 

<form method="POST"> 

<input name="username" placeholder="Username"> 

<input name="password" type="password" placeholder="Password"> 

<button type="submit">Login</button> 

</form> 

 

<p style="color:red">{error}</p> 

</div> 

""") 

 

 

# ───────────────────────────────────────────── 

# DASHBOARD 

# ───────────────────────────────────────────── 

@app.route("/dashboard") 

def dashboard(): 

 

if "user" not in session: 

return redirect("/") 

 

return render_template_string(f""" 

{BASE_STYLE} 

 

<div class="topbar"> 

<div>NorthBridge Bank</div> 

 

<div> 

{session['user']} | 

<a href="/logout" style="color:#c9a84c"> 

Logout 

</a> 

</div> 

</div> 

 

<div class="container"> 

 

<div class="nav"> 

<a href="/dashboard">Dashboard</a> 

<a href="/accounts">Accounts</a> 

<a href="/transfer">Transfer</a> 

<a href="/statements">Statements</a> 

<a href="/settings">Settings</a> 

<a href="/activity">Activity</a> 

</div> 

 

<div class="card"> 

<h3>Overview</h3> 

<p>Checking: $124,839</p> 

<p>Savings: $58,210</p> 

</div> 

 

</div> 

""") 

 

 

# ───────────────────────────────────────────── 

# ACCOUNTS 

# ───────────────────────────────────────────── 

@app.route("/accounts") 

def accounts(): 

 

if "user" not in session: 

return redirect("/") 

 

return render_template_string(f""" 

{BASE_STYLE} 

 

<div class="topbar"> 

<div>Accounts</div> 

</div> 

 

<div class="container"> 

<div class="card"> 

Checking ****4821 - $124,839 

</div> 

 

<div class="card"> 

Savings ****3740 - $58,210 

</div> 

</div> 

""") 

 

 

# ───────────────────────────────────────────── 

# TRANSFER 

# ───────────────────────────────────────────── 

@app.route("/transfer", methods=["GET", "POST"]) 

def transfer(): 

 

if "user" not in session: 

return redirect("/") 

 

msg = "" 

 

if request.method == "POST": 

msg = "Transfer submitted (demo only)" 

 

return render_template_string(f""" 

{BASE_STYLE} 

 

<div class="topbar"> 

<div>Transfer</div> 

</div> 

 

<div class="container"> 

 

<div class="card"> 

 

<form method="POST"> 

<input name="recipient" placeholder="Recipient"> 

<input name="amount" placeholder="Amount"> 

<button>Send</button> 

</form> 

 

<p>{msg}</p> 

 

</div> 

 

</div> 

""") 

 

 

# ───────────────────────────────────────────── 

# STATEMENTS 

# ───────────────────────────────────────────── 

@app.route("/statements") 

def statements(): 

 

if "user" not in session: 

return redirect("/") 

 

return render_template_string(f""" 

{BASE_STYLE} 

 

<div class="topbar"> 

<div>Statements</div> 

</div> 

 

<div class="container"> 

<div class="card">Salary +$6,250</div> 

<div class="card">Groceries -$134</div> 

<div class="card">Rent -$2,840</div> 

</div> 

""") 

 

 

# ───────────────────────────────────────────── 

# SETTINGS 

# ───────────────────────────────────────────── 

@app.route("/settings") 

def settings(): 

 

if "user" not in session: 

return redirect("/") 

 

return render_template_string(f""" 

{BASE_STYLE} 

 

<div class="topbar"> 

<div>Settings</div> 

</div> 

 

<div class="container"> 

<div class="card">2FA Enabled</div> 

<div class="card">Device Management</div> 

</div> 

""") 

 

 

# ───────────────────────────────────────────── 

# ACTIVITY 

# ───────────────────────────────────────────── 

@app.route("/activity") 

def activity(): 

 

if "user" not in session: 

return redirect("/") 

 

return render_template_string(f""" 

{BASE_STYLE} 

 

<div class="topbar"> 

<div>Activity Log</div> 

</div> 

 

<div class="container"> 

<div class="card small"> 

Login attempt monitoring enabled 

</div> 

 

<div class="card small"> 

All events logged to: 

{LOG_FILE} 

</div> 

</div> 

""") 

 

 

# ───────────────────────────────────────────── 

# LOGOUT 

# ───────────────────────────────────────────── 

@app.route("/logout") 

def logout(): 

 

session.clear() 

 

return redirect("/") 

 

 

# ───────────────────────────────────────────── 

# RUN SERVER 

# ───────────────────────────────────────────── 

if __name__ == "__main__": 

 

app.run( 

host="0.0.0.0", 

port=5000, 

debug=False 

) 