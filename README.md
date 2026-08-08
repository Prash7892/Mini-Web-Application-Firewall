# 🛡️ Ghost Shield

# **Enterprise Web Application Firewall (WAF)**

### 🔒 Intelligent Threat Detection • 🚦 Rate Limiting • 📊 Real-Time Security Dashboard

A modern **Enterprise Web Application Firewall (WAF)** built with **FastAPI** and a responsive **web-based dashboard** to detect, monitor, and mitigate common web application attacks in real time.

**Project Status:** 🎓 **College / Academic Project**
**Deployment:** ✅ Local Deployment Supported *(Cloud deployment can be added in a future version.)*

---

## 🌐 Live Demo

🔗 **https://web-application-firewall.prashantsingh.workers.dev/**

---

## ✨ Features

🔐 Threat Detection

Ghost Shield currently detects several common attack patterns:

SQL Injection
Cross-Site Scripting (XSS)
Path Traversal
Command Injection
JNDI / Log4Shell injection
🚦 Rate Limiting

The backend includes IP-based rate limiting to restrict excessive requests within a defined time window.

## 🚫 IP Blocking

Administrators can manually:

Block an IP address
Unblock an IP address
View currently blocked IP addresses

## 📊 Security Dashboard

The frontend provides a dashboard for monitoring:

Total requests
Allowed requests
Blocked requests
SQL Injection attempts
XSS attempts
Command Injection attempts
Rate-limited requests
Backend uptime
Recent request logs

## 📝 Request Logging

The WAF records information such as:

Timestamp
Source IP
HTTP method
Requested URL
Request status
Detection reason
HTTP response code
User-Agent

The backend also provides log pagination and filtering/search functionality.

## Technologies Used:

Frontend
HTML5
CSS3
JavaScript
Font Awesome
LocalStorage
Backend
Python
FastAPI
Uvicorn
Regular Expressions
JSON-based logging
CORS

## ⚙️ Requirements
Python 3.9 or newer
pip
Modern web browser

## 🚀 Installation

1. Clone the repository
git clone https://github.com/YOUR-USERNAME/Ghost-Shield-WAF.git
cd Ghost-Shield-WAF
2. Install backend dependencies
pip install -r requirements.txt
3. Start the WAF backend
cd backend
python waf_backend.py

The backend will start at:

http://127.0.0.1:8080
4. Open the frontend

Open:

frontend/index.html

in a modern web browser.

The dashboard will attempt to connect to the backend at:

http://127.0.0.1:8080

## 🧪 Attack Testing

A dedicated test endpoint allows security testing using custom payloads to determine whether the WAF would classify a request as malicious.

## 📊 Dashboard

The dashboard provides a visual overview of WAF activity and periodically retrieves data from the FastAPI backend.

It displays:

Connection status
Security statistics
Request logs
Attack categories
Rate limiting information
Backend uptime

Add a screenshot of your dashboard to the screenshots/ folder and display it here:

![Ghost Shield Dashboard](screenshots/dashboard.png)
## 🔍 Detection Categories

Ghost Shield uses pattern-based detection rules for:

SQL Injection

Detects patterns associated with SQL injection attempts.

XSS

Detects common script injection patterns and JavaScript-based payloads.

Path Traversal

Detects traversal sequences attempting to access files outside the intended directory.

Command Injection

Detects common shell command injection patterns.

## 🎓 Project Purpose

Ghost Shield was developed as an academic cybersecurity project to demonstrate concepts related to:

Web Application Firewalls
Network and application security
HTTP request inspection
Attack detection
Rate limiting
Security logging
API development
Cybersecurity monitoring

## 👨‍💻 Developer

Prashant Kumar Singh
Cybersecurity Student | Web Security Enthusiast | Ethical Hacking Learner
