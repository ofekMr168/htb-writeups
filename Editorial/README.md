# HTB Editorial

| | |
|---|---|
| OS | Linux |
| Difficulty | Easy |
| Key techniques | Blind SSRF, internal port discovery, internal API abuse, Git history secrets, GitPython command injection (CVE-2022-24439) |

## Summary
A book-publishing site fetches a cover image from a user-supplied URL. That feature is an SSRF that reaches an internal API on localhost. The API leaks SSH credentials for `dev`. Git history in the `dev` user's home leaks credentials for `prod`. `prod` can run a Python script as root that passes user input to GitPython, which allows command execution through the `ext::` transport.

## Recon
```
nmap -sC -sV <IP>
```
- 22/tcp SSH
- 80/tcp nginx, redirects to `editorial.htb` (added to `/etc/hosts`)

The site has a "Publish with us" page with a field for a book cover URL and a **Preview** button.

## Foothold: SSRF to internal API

**What:** Server-Side Request Forgery in the cover URL preview (`POST /upload-cover`).

**Why:** The server fetches whatever URL the user supplies and does not restrict the destination. Because the request comes from the server itself, it can reach services bound to `127.0.0.1` that are not exposed externally.

**Exploit:**
1. Pointed the cover URL at `http://127.0.0.1:<port>` and fuzzed ports with Burp Intruder / ffuf, filtering on response length.
2. One port (5000) returned a different response length. The response was a path to a file under `static/uploads/`.
3. Downloading that file returned JSON listing the internal API endpoints.
4. Requesting the authors/messages endpoint through the SSRF returned a welcome message containing credentials for the `dev` user.
5. `ssh dev@editorial.htb` → user flag.

**Fix (defense):**
- Allowlist of permitted destination hosts for URL fetching.
- Block internal ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, ...) **after** DNS resolution, so a domain pointing to an internal IP is also blocked.
- Run the fetching service in an isolated network segment with no access to internal services.
- Never put credentials in API responses.

## Lateral movement: Git history

**What:** Secrets committed to a Git repository.

**Why:** Removing a secret in a later commit does not remove it from history. `git log -p` shows every past version.

**Exploit:**
```
cd ~/apps
git log --oneline
git show <commit>
```
A commit downgrading the API from prod to dev contained the `prod` user's credentials → `su prod`.

**Fix:** Never commit secrets; use environment variables or a secrets manager. If a secret was committed, rotate it (rewriting history is not enough).

## Privilege escalation: GitPython command injection

```
sudo -l
(root) /usr/bin/python3 /opt/internal_apps/clone_changes/clone_prod_change.py *
```

**What:** Command injection through GitPython (CVE-2022-24439).

**Why:** The script passes the user-supplied URL straight to `Repo.clone_from()` and enables the `ext` protocol. Git's `ext::` transport runs a command, so the "URL" becomes a command executed as root.

**Exploit:**
```
sudo /usr/bin/python3 /opt/internal_apps/clone_changes/clone_prod_change.py 'ext::sh -c <command>'
```
Used it to make `/bin/bash` SUID (or spawn a reverse shell) → root.

**Fix:** Validate the URL against an allowlist of schemes (`https://` only), never enable `protocol.ext.allow`, update GitPython, and do not give users sudo on scripts that take free-form arguments.

## Lessons
- A difference in response length is enough to detect a blind SSRF. Fuzz all ports and filter by length.
- Always check `.git` directories and their history.
