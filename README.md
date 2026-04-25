# Secure API — Flask + JWT + RBAC

A production-grade template demonstrating **JWT authentication** and **Role-Based Access Control (RBAC)** with Flask.

---

## Project Structure

```
secure_api/
├── app.py               ← Application factory (entry-point)
├── auth.py              ← JWT issuance/validation, bcrypt helpers, decorators
├── database.py          ← SQLite setup and CRUD helpers
├── middleware.py        ← Defensive security logging
├── routes/
│   ├── auth_routes.py   ← /register  /login  /logout
│   └── user_routes.py   ← /profile   /users  /user/<id>
├── logs/
│   └── security.log     ← Created automatically on first 401/403 event
├── users.db             ← SQLite database (created on first run)
├── requirements.txt
└── tests.py             ← Full integration test suite
```

---

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the server
python app.py

# 3. (Optional) Run all tests
python tests.py
```

The server listens on **http://localhost:5000** by default.

Set `SECRET_KEY` and `PORT` via environment variables for production.

---

## API Reference

### Public Endpoints

| Method | Path        | Description          |
|--------|-------------|----------------------|
| GET    | `/health`   | Health-check         |
| POST   | `/register` | Create a new account |
| POST   | `/login`    | Obtain a JWT         |

### Protected Endpoints

| Method | Path           | Required Role    |
|--------|----------------|------------------|
| POST   | `/logout`      | user **or** admin |
| GET    | `/profile`     | user **or** admin |
| GET    | `/users`       | **admin** only    |
| DELETE | `/user/<id>`   | **admin** only    |

All protected endpoints require the header:
```
Authorization: Bearer <token>
```

---

## cURL Examples

### 1. Register users

```bash
# Create a regular user
curl -s -X POST http://localhost:5000/register \
     -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"AlicePass1!","role":"user"}' | python3 -m json.tool

# Create an admin user
curl -s -X POST http://localhost:5000/register \
     -H "Content-Type: application/json" \
     -d '{"username":"bob","password":"BobPass1!","role":"admin"}' | python3 -m json.tool
```

### 2. Login — receive JWT

```bash
TOKEN=$(curl -s -X POST http://localhost:5000/login \
        -H "Content-Type: application/json" \
        -d '{"username":"alice","password":"AlicePass1!"}' \
        | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

echo "Token: $TOKEN"
```

### 3. Access your profile (user & admin)

```bash
curl -s http://localhost:5000/profile \
     -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

### 4. Try an admin-only route as a regular user (expect 403)

```bash
curl -s -X DELETE http://localhost:5000/user/999 \
     -H "Authorization: Bearer $TOKEN"
# → {"error": "Admin privileges required"}
```

### 5. Login as admin & delete a user

```bash
ADMIN_TOKEN=$(curl -s -X POST http://localhost:5000/login \
              -H "Content-Type: application/json" \
              -d '{"username":"bob","password":"BobPass1!"}' \
              | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# List users to find an ID
curl -s http://localhost:5000/users \
     -H "Authorization: Bearer $ADMIN_TOKEN" | python3 -m json.tool

# Delete user with id=1
curl -s -X DELETE http://localhost:5000/user/1 \
     -H "Authorization: Bearer $ADMIN_TOKEN" | python3 -m json.tool
```

### 6. Logout (token blacklisted immediately)

```bash
curl -s -X POST http://localhost:5000/logout \
     -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# The same token is now rejected:
curl -s http://localhost:5000/profile \
     -H "Authorization: Bearer $TOKEN"
# → {"error": "Token has been revoked"}
```

---

## Security Design Decisions

| Concern | Solution |
|---|---|
| Password storage | bcrypt with 12 rounds (configurable). Salt is embedded in the hash — never reused. |
| JWT signing | HS256. In production, switch to RS256 so the public key can verify without exposing the signing key. |
| Token expiry | 1 hour TTL hardcoded in `auth.py → TOKEN_TTL`. |
| Token revocation | In-memory blacklist keyed by `jti` (UUID4). Replace with Redis in production so all API workers share state. |
| Username enumeration | `/login` returns the *same* error for "user not found" and "wrong password". `verify_password` is always called to prevent timing attacks. |
| Privilege escalation | `@admin_required` stacks on `@login_required` — callers must pass *both* checks. |
| Defensive logging | Every 401/403 event is written to `logs/security.log` with timestamp, IP, method, and path. |
| Self-deletion | Admins cannot delete their own account (prevents lock-out). |
| Principle of Least Privilege | Default role on registration is `'user'`. Elevation to `'admin'` must be explicit. |

---

## Testleri Çalıştırma

```bash
python tests.py -v
```

Tüm 6 gerekli görevi kapsayan 19 test:

- **Görev 1** — bcrypt hash depolanır, düz metin reddedilir, yinelenen kullanıcı adı → 409
- **Görev 2** — Oturum açma sırasında JWT döndürülür, claim'ler doğrulanır (`sub`, `role`, `jti`, `exp`)
- **Görev 3** — Eksik/hatalı/süresi dolmuş token → 401
- **Görev 4** — `GET /profile` her iki role açık; `DELETE /user/<id>` sadece admin → kullanıcılar için 403
- **Görev 5** — İptal edilen token doğal son kullanma tarihinden önce bile reddedilir; yeni oturum açma yine çalışır
- **Görev 6** — `security.log` oluşturulur ve `UNAUTHORIZED` etiketi içerir

---

## Görev-Görev Özeti (Türkçe)

**Görev 1 — Güvenli Şifre Depolama** (`auth.py`, `database.py`)
bcrypt, SQLite'a dokunmadan önce her şifreyi 12 turlu hash ile kodlar. Düz metin dize hiçbir zaman isteğin süresinden daha uzun tutulmaz. Test tarafından doğrulanır; veritabanı satırı okunur ve `$2b$` ile başladığı doğrulanır.

**Görev 2 — JWT Düzenleme** (`auth.py → issue_token`, `routes/auth_routes.py → /login`)
Başarılı oturum açma işleminde, `sub`, `role`, `jti` (benzersiz token ID), `iat` ve `exp` içeren HS256 imzalı bir JWT döndürülür. Zamanlama tabanlı kullanıcı adı numaralandırmasını önlemek için bilinmeyen kullanıcı adları için de sahte bir hash çalıştırılır.

**Görev 3 — Token Doğrulama** (`auth.py → @login_required`)
`@login_required` dekoratörü `Bearer` token'ini çıkartır, imzayı çözer ve doğrular, son kullanma tarihini kontrol eder ve kara listeyi kontrol eder — tümü rota işlevi çalışmadan önce. Çözülen yük, Flask'ın `g.current_user` nesnesine yerleştirilir.

**Görev 4 — Role Tabanlı Yönlendirme** (`auth.py → @admin_required`, `routes/user_routes.py`)
`GET /profile` `@login_required` kullanır (her iki rol geçer). `DELETE /user/<id>` ve `GET /users` `@admin_required` kullanır; bu, `@login_required` üzerine yığınlanır ve `role` claim'i `"admin"` olmayan çağıranları **403** ile reddeder.

**Görev 5 — Token İptal Etme** (`auth.py → revoke_token / _blacklist`, `routes/auth_routes.py → /logout`)
`POST /logout` çağıranın mevcut token'ından `jti` okur ve bunu bellek içi bir sözlüğe ekler. `decode_token()` sonraki her istekte bu sözlüğü kontrol eder — token hemen ölü olur, `exp` claim'inden bağımsız olarak.

**Görev 6 — Savunmacı Günlüğü** (`middleware.py`)
`log_unauthorized()` yardımcısı `logs/security.log` dosyasına ISO-8601 zaman damgası, önem seviyesi, istemci IP'si, HTTP yöntemi, rota ve nedenle yazar. `@login_required`, `@admin_required` ve Flask'ın `after_request` kancası tarafından çağrılır; bu nedenle hiçbir 401/403 olayı kaçırılmaz.
