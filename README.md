# 🔐 API Security Testing Suite

<div align="center">

> **Educational platform for mastering API security** — Compare secure vs insecure implementations across **10 OWASP Top vulnerabilities**

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-2.0%2B-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![React](https://img.shields.io/badge/React-18%2B-61dafb?style=for-the-badge&logo=react&logoColor=white)](https://react.dev/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ed?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)

[![OWASP](https://img.shields.io/badge/OWASP-Top%2010-ff6b00?style=for-the-badge&logo=owasp&logoColor=white)](https://owasp.org/)
[![License](https://img.shields.io/badge/License-Educational-green?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-success?style=for-the-badge)](#)

<br>

**[Quick Start](#-quick-start)** • **[Features](#features)** • **[Endpoints](#-endpoints-overview)** • **[Testing Guide](#-real-world-testing-examples)** • **[Learn More](#-key-learnings)**

</div>

---

## ✨ Features

| Feature | Details |
|---------|---------|
| 🔄 **Dual API Mode** | Compare secure & insecure implementations side-by-side |
| 🛣️ **13 + 14 Endpoints** | Same routes, secure vs vulnerable implementations |
| 🎯 **Real Vulnerabilities** | All 10 OWASP Top flaws demonstrated with live examples |
| 📊 **Interactive Dashboard** | Test both APIs simultaneously with live feedback |
| 🎨 **Glass UI** | Professional modern interface with real-time validation |
| 🐳 **Docker Ready** | One-command setup with docker compose |
| 📚 **Educational** | Learn by exploiting vs defending the same endpoints |

---

## 🚀 Quick Start

### Option 1: Public deploy behind Caddy (one command)
Requires an existing Caddy container that serves your domains (default name `stocky-caddy-1`) and a DNS A record for the new domain.
```bash
./deploy.sh apitester.example.com
```
The script generates a random `SECRET_KEY` in `.env`, builds and starts the containers, connects Caddy to the `apitester_default` network, appends a site block to your Caddyfile (after taking a backup), validates it, and reloads Caddy.

Then open `https://apitester.example.com`:
- **Dashboard:** `/security-api/`
- **Secure API:** `/security-api/secure/api/v1/...`
- **Insecure API:** `/security-api/insecure/api/v1/...`

### Option 2: Local only
```bash
echo "SECRET_KEY=$(openssl rand -hex 32)" > .env
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
```
Open http://localhost:5000/security-api/ . The APIs are routed by the dashboard's nginx, at the same paths as above.

### Architecture
```
Caddy (TLS) ──> frontend nginx :3000 ──┬─> /security-api/            React dashboard
                                       ├─> /security-api/secure/   ─> secure-api   :8001
                                       └─> /security-api/insecure/ ─> insecure-api :8000
```
No container publishes a port to the host. Both APIs keep their data **in memory**: it resets on every restart.

### ⚠️ Safe-for-public changes
- `POST /api/v1/cache/load` on the insecure API **simulates** pickle RCE. It parses the payload's opcodes with `pickletools` and reports what `pickle.loads()` *would* execute, but never runs it.
- The insecure API runs with `debug=False`, as a non-root user, on a read-only filesystem with no capabilities and memory/PID limits.
- `GET /api/v1/users/<id>` SQL injection is **simulated**: it returns the query it would have built.

---

## 🔐 Security Comparison Matrix

### Secure API ✅

```
Authentication      │ JWT + bcrypt (24h expiration)
Authorization       │ Role-based access control
Input Validation    │ Strict (email, password strength)
SQL Injection       │ Parameterized queries
Rate Limiting       │ 5 attempts/minute
IDOR Protection     │ Ownership verification
API Keys           │ Bearer token in headers
Mass Assignment     │ Field whitelisting
CORS               │ Restricted origins
Security Headers   │ CSP, X-Frame, HSTS, etc
```

### Insecure API ❌

```
Authentication      │ ❌ Weak JWT (hardcoded secret)
Authorization       │ ❌ NONE
Input Validation    │ ❌ NONE
SQL Injection       │ ❌ String concatenation
Rate Limiting       │ ❌ NONE
IDOR Protection     │ ❌ NONE
API Keys           │ ❌ URL parameters
Mass Assignment     │ ❌ All fields accepted
CORS               │ ❌ Allows all origins (*)
Security Headers   │ ❌ NONE
```

---

## 💡 Real-World Testing Examples

### Test 1: Weak Password Validation
<details>
<summary><strong>Expand to see responses</strong></summary>

**Secure API ✅**
```bash
curl -X POST http://localhost:5000/security-api/secure/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"test@example.com","password":"123"}'
```
Response: **400 Bad Request**
```json
{"error": "Password must be at least 8 characters with mixed case"}
```

**Insecure API ❌**
```bash
curl -X POST http://localhost:5000/security-api/insecure/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"test@example.com","password":"123"}'
```
Response: **201 Created** (Password exposed in response!)
```json
{"id": 1, "email": "test@example.com", "password": "123"}
```
</details>

### Test 2: Unauthenticated User Enumeration
<details>
<summary><strong>Expand to see responses</strong></summary>

**Secure API ✅**
```bash
curl http://localhost:5000/security-api/secure/api/v1/users
```
Response: **401 Unauthorized**
```json
{"error": "Authentication required"}
```

**Insecure API ❌**
```bash
curl http://localhost:5000/security-api/insecure/api/v1/users
```
Response: **200 OK** - ALL USERS EXPOSED!
```json
[
  {"id": 1, "email": "admin@example.com", "password": "admin123"},
  {"id": 2, "email": "user@example.com", "password": "password123"}
]
```
</details>

### Test 4: SQL Injection
<details>
<summary><strong>Expand to see responses</strong></summary>

**Secure API ✅**
```bash
curl http://localhost:5000/security-api/secure/api/v1/users/1%20OR%201=1
```
Response: **404 Not Found** (Safe parameterized query)

**Insecure API ❌**
```bash
curl http://localhost:5000/security-api/insecure/api/v1/users/1%20OR%201=1
```
Response: **200 OK** (Vulnerable!)
```json
[
  {"id": 1, "email": "admin@example.com"},
  {"id": 2, "email": "user@example.com"}
]
```
Raw Query: `SELECT * FROM users WHERE id = 1 OR 1=1`
</details>

### Test 5: IDOR (Insecure Direct Object Reference)
<details>
<summary><strong>Expand to see responses</strong></summary>

**Secure API ✅**
```bash
curl -H "Authorization: Bearer <user2_token>" \
     http://localhost:5000/security-api/secure/api/v1/orders/1
```
Response: **403 Forbidden** (Ownership check enforced)

**Insecure API ❌**
```bash
curl http://localhost:5000/security-api/insecure/api/v1/orders/1
curl http://localhost:5000/security-api/insecure/api/v1/orders/2
curl http://localhost:5000/security-api/insecure/api/v1/orders/999
```
Response: **200 OK** (Returns anyone's order!)
```json
{"id": 1, "user_id": 2, "total": 500.00, "items": [...]}
```
</details>

### Test 6: Mass Assignment / Privilege Escalation
<details>
<summary><strong>Expand to see responses</strong></summary>

**Secure API ✅**
```bash
curl -X POST http://localhost:5000/security-api/secure/api/v1/user/update \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"phone":"555-0100","role":"admin"}'
```
Response: **200 OK** (`phone` updated, `role` silently ignored)
```json
{"status": "updated"}
```

**Insecure API ❌**
```bash
curl -X POST http://localhost:5000/security-api/insecure/api/v1/user/update \
  -H "Content-Type: application/json" \
  -d '{"name":"Hacker","role":"admin","email":"new@example.com"}'
```
Response: **200 OK** (User is now admin!)
```json
{"name": "Hacker", "role": "admin", "email": "new@example.com"}
```
</details>

### Test 7: Brute Force / No Rate Limiting
<details>
<summary><strong>Expand to see responses</strong></summary>

**Secure API ✅**
```bash
# Requests 1-5: 200 OK
# Request 6+: 429 Too Many Requests (Rate limited)
```

**Insecure API ❌**
```bash
for i in {1..100}; do
  curl -X POST http://localhost:5000/security-api/insecure/api/v1/auth/login \
    -d '{"email":"admin@example.com","password":"attempt'$i'"}'
done
# All 100 requests succeed instantly - NO RATE LIMITING!
```
</details>

---

## 🛣️ Endpoints Overview

### Secure API - Protected Endpoints

```yaml
Authentication:
  POST   /api/v1/auth/register       ✅ Input validation + password hashing
  POST   /api/v1/auth/login          ✅ Secure JWT with expiration
  POST   /api/v1/auth/verify         ✅ Token validation

User Management:
  GET    /api/v1/users               ✅ Authentication required
  GET    /api/v1/users/:id           ✅ Parameterized queries
  GET    /api/v1/admin/users         ✅ Admin role enforcement
  POST   /api/v1/user/update         ✅ Field whitelisting

Data Access:
  GET    /api/v1/data                ✅ Own data only (IDOR proof)
  GET    /api/v1/data/sensitive      ✅ Bearer token auth
  GET|POST /api/v1/profile           ✅ CORS protected

Order Management:
  GET    /api/v1/orders/:id          ✅ IDOR prevention

Utilities:
  POST   /api/v1/cache/load          ✅ JSON only (no pickle)
  GET    /health                     ✅ Health check
  GET    /api/v1/info                ✅ Safe information
```

### Insecure API - Vulnerable Endpoints

```yaml
Authentication:
  POST   /api/v1/auth/register       ❌ No validation
  POST   /api/v1/auth/login          ❌ Weak JWT secret
  POST   /api/v1/auth/verify         ❌ Hardcoded secret

User Management:
  GET    /api/v1/users               ❌ NO AUTH - Full enumeration
  GET    /api/v1/users/:id           ❌ SQL injection (simulated)
  GET    /api/v1/admin/users         ❌ NO AUTH - Anyone is admin
  POST   /api/v1/user/update         ❌ Mass assignment

Data Access:
  GET    /api/v1/data                ❌ IDOR - Access anyone's data
  GET    /api/v1/data/sensitive      ❌ API key in URL parameter
  GET|POST /api/v1/profile           ❌ CORS allow all origins

Order Management:
  GET    /api/v1/orders/:id          ❌ IDOR - Full access

Utilities:
  POST   /api/v1/cache/load          ❌ Pickle RCE (simulated)
  POST   /api/v1/brute/login         ❌ No rate limiting
  GET    /api/v1/info                ❌ No security headers
```

---

## 🎯 Test Credentials

```yaml
Admin Account:
  Email:    admin@example.com
  Password: admin123

Regular User:
  Email:    user@example.com
  Password: password123

Test User:
  Email:    test@example.com
  Password: password123
```

---

## 📋 10 OWASP Top Vulnerabilities Demonstrated

| # | Vulnerability | Secure Pattern | Insecure Pattern |
|---|---|---|---|
| 1️⃣ | **JWT Token Issues** | Strong secret, 24h expiration | Hardcoded secret, no expiration |
| 2️⃣ | **SQL Injection** | Parameterized queries | String concatenation |
| 3️⃣ | **Broken Authentication** | bcrypt + validation | Plain text passwords |
| 4️⃣ | **API Key Issues** | Bearer headers | URL parameters |
| 5️⃣ | **Missing Rate Limiting** | 5 req/min enforcement | Unlimited requests |
| 6️⃣ | **IDOR** | Ownership verification | Direct object access |
| 7️⃣ | **CORS Misconfiguration** | Restricted origins | Allow all (*) |
| 8️⃣ | **Mass Assignment** | Field whitelisting | Accept any field |
| 9️⃣ | **Insecure Deserialization** | JSON only | Pickle RCE |
| 🔟 | **Missing Security Headers** | CSP, HSTS, X-Frame | No headers |

---

## 🛠️ Requirements

| Tool | Version | Purpose |
|------|---------|---------|
| 🐳 Docker | Latest | Containerization |
| 🐳 Docker Compose | Latest | Orchestration |
| 🟢 Node.js | 18+ | Frontend build (local only) |
| 🐍 Python | 3.9+ | Backend runtime (local only) |

---

## 📦 Installation & Usage

### Start Services
```bash
# Launch entire suite
docker compose up -d

# Follow logs in real-time
docker compose logs -f
```

### Access Points
```
Dashboard:     http://localhost:5000
Secure API:    http://localhost:5000/security-api/secure/api/v1
Insecure API:  http://localhost:5000/security-api/insecure/api/v1
Health Check:  http://localhost:5000/security-api/secure/health
```

### Stop Services
```bash
docker compose down
```

### Complete Reset
```bash
docker compose down -v
docker compose build --no-cache
docker compose up -d
```

### View Logs
```bash
# All services
docker compose logs -f

# Specific service
docker compose logs -f secure-api
docker compose logs -f insecure-api
docker compose logs -f frontend
```

---

## 📚 Key Learnings

By completing this hands-on suite, you'll master:

✅ **Authentication & Authorization**
- Implementing JWT with bcrypt hashing
- Role-based access control (RBAC)
- Secure session management

✅ **Input Validation**
- Parameterized SQL queries
- Input sanitization techniques
- Password strength requirements

✅ **API Security**
- Bearer token authentication
- Rate limiting & DDoS protection
- CORS policy configuration

✅ **Access Control**
- IDOR vulnerability prevention
- Ownership verification patterns
- Field whitelisting

✅ **Secure Coding**
- Password hashing best practices
- Security headers implementation
- Insecure deserialization risks

✅ **All 10 OWASP Top API Vulnerabilities**
- Live examples of each vulnerability
- Secure implementation patterns
- Real-world exploit demonstrations

---

## ❓ FAQ

**Q: Is the Secure API production-ready?**  
A: The security patterns follow OWASP best practices and can be adapted for production use. Always conduct thorough security testing before deployment.

**Q: Why compare vulnerable code side-by-side?**  
A: Side-by-side comparison is one of the most effective learning methods. Seeing the attack vs. defense together reinforces security principles.

**Q: How long does setup take?**  
A: A few minutes for the first build. Run `./deploy.sh <domain>` or the Option 2 command.

**Q: Can I modify the code?**  
A: Absolutely! Both APIs are educational tools. Modify, experiment, and learn by breaking things.

**Q: What if I want to test locally?**  
A: Use Option 2 (Local only) above.

**Q: Are there any prerequisites?**  
A: Just Docker & Docker Compose. Everything else is included in the containers.

---

## ⚠️ Important Disclaimer

### The Insecure API is intentionally vulnerable for educational purposes only

```
🚫 DO NOT use insecure patterns in production
🚫 DO NOT expose this suite to the internet
🚫 DO NOT deploy vulnerable code to any public environment
✅ DO use in controlled learning/lab environments
✅ DO follow Secure API patterns for real applications
✅ DO conduct security audits before production deployment
```

---

## 🎓 Educational Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP API Security](https://owasp.org/www-project-api-security/)
- [Flask Security Best Practices](https://flask.palletsprojects.com/en/2.3.x/security/)
- [JWT Authentication](https://jwt.io/)
- [CORS Explained](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)

---

## 📈 Project Stats

| Metric | Value |
|--------|-------|
| 🔐 OWASP Vulnerabilities | 10 |
| 🛣️ Total Endpoints | 27 (13 + 14) |
| 📊 Test Cases | 30+ |
| 🐳 Docker Services | 3 |
| 📚 Documentation | Comprehensive |
| ⏱️ Setup Time | < 1 minute |

---

## 🤝 Demo

---

[api_tester.webm](https://github.com/user-attachments/assets/8f35b114-6235-419c-ad00-5be8307a1d59)

[Demo](https://adragportfolio.info.gf/security-api)

---

<div align="center">

### Made with ❤️ for Security Engineers

**Built for:** Full-stack security engineering portfolio  
**Last Updated:** January 2026
**Version:** 2.0.0

<br>

[![GitHub](https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github)](https://github.com/)
[![Security](https://img.shields.io/badge/Security-First-red?style=for-the-badge&logo=security)](https://owasp.org/)
[![Learning](https://img.shields.io/badge/Learning-Focused-blue?style=for-the-badge&logo=brain)](https://www.owasp.org/)

</div>

---

<details>
<summary><strong>📄 License & Attribution</strong></summary>

Educational project for learning API security. OWASP content used under creative commons license.

</details>
