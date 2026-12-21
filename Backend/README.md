# HTB Backend

| | |
|---|---|
| OS | Linux |
| Difficulty | Medium |
| Key techniques | API enumeration, information disclosure, BOLA (password reset), arbitrary file read, JWT forgery with leaked secret, RCE via admin endpoint, credentials in logs |

## Summary
A FastAPI backend with no frontend. An unauthenticated user endpoint leaks the admin's GUID. The password-update endpoint accepts any GUID without checking ownership, so the admin password can be changed. As admin, a file-read endpoint leaks the JWT signing secret, which is used to forge a token with a `debug` claim required by a command-execution endpoint. Root comes from a password typed into a username field and stored in an auth log.

## Recon
```
nmap -sC -sV <IP>
```
- 22/tcp SSH
- 80/tcp uvicorn (Python ASGI → FastAPI)

Fuzzing paths found `/api` → `/api/v1` → `/user` and `/admin`.

## Information disclosure
`GET /api/v1/user/1` without authentication returned the admin's details: email, GUID and `is_superuser: true`.

**Why:** The endpoint returns full user objects without authentication or field filtering.
**Fix:** Require authentication, and return only the fields the caller is allowed to see.

## Getting a token
- Signup: `POST /api/v1/user/signup` with `Content-Type: application/json` and `{"email": "...", "password": "..."}`
- Login: `POST /api/v1/user/login` with `Content-Type: application/x-www-form-urlencoded` and `username=<email>&password=<password>` → returns a JWT.

Pitfalls I hit (worth remembering):
- A trailing newline after the form body became part of the password ("Incorrect username or password"). Spotted it because `Content-Length` was 2 bytes larger than the body.
- A GET request without the blank line after the headers timed out.
- A JSON body sent with a form `Content-Type` returned `422 value is not a valid dict`.

With the token in `Authorization: Bearer <token>`, `/docs` and `/openapi.json` revealed all endpoints.

## Account takeover: BOLA on password update

**What:** Broken Object Level Authorization in `POST /api/v1/user/updatepass`.

**Why:** The endpoint takes a `guid` and a new `password`. The server checks that the caller is authenticated, but not that the GUID belongs to the caller.

**Exploit:**
```json
{"guid": "<admin guid>", "password": "<new password>"}
```
Then logged in as the admin with the new password.

**Fix:** Derive the user from the token on the server side and ignore any user identifier sent in the body.

## Leaking the JWT secret: arbitrary file read

**What:** The admin file endpoint reads any file path supplied by the user.

**Why:** No restriction on the path (path traversal / arbitrary file read).

**Exploit:** Read `/proc/self/environ` to find the application directory, then read the app's config file, which contained the JWT signing secret.

**Fix:** Do not expose file-read functionality; if needed, map IDs to files on the server (allowlist). Keep secrets out of source code (environment variables or a secrets manager). Note: a strong secret would not have helped here, because it was read, not cracked.

## RCE: admin exec endpoint

`GET /api/v1/admin/exec/whoami` → `Debug key missing from JWT`.

Forged a new token with the leaked secret, adding `"debug": true` to the payload, then:
```
GET /api/v1/admin/exec/<url-encoded base64 reverse shell piped to bash>
```
(`405 Method Not Allowed` with POST: the endpoint only accepts GET; check `openapi.json` for methods.)

**What:** Remote command execution.
**Why:** The endpoint passes the path parameter directly to a shell.
**Fix:** Never expose shell execution through an API. If unavoidable, a fixed list of commands, no shell, no user input concatenated into commands.

## Privilege escalation: password in auth log

The app directory contained an `auth.log` with a failed login where the "username" was clearly a password. The admin had typed the password into the username field. `su root` with that value → root.

**Why:** Failed logins are logged with the submitted username in clear text, and the log was readable by the app user.
**Fix:** Restrict log permissions, do not log submitted values verbatim, and rotate any password that ends up in logs.

## Lessons
- Read FastAPI error messages: `loc` tells you where, `msg` tells you what.
- When requests fail with no visible difference, look at the bytes (`Content-Length`, blank lines, newlines).
- Check which `Content-Type` each endpoint expects.
