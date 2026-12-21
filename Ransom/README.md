# HTB Ransom

| | |
|---|---|
| OS | Linux |
| Difficulty | Medium |
| Key techniques | PHP type juggling auth bypass, ZipCrypto known-plaintext attack (bkcrack), hardcoded credentials, password reuse |

## Summary
A Laravel app's login API compares the password with PHP's loose comparison. Sending a boolean `true` instead of a string bypasses authentication. Behind the login is an encrypted ZIP of a user's home directory. It uses ZipCrypto, so a known file (`.bash_logout`) recovers the internal keys without the password, giving an SSH private key. Root comes from a hardcoded password in the app's source that is reused for root.

## Recon
```
nmap -sC -sV <IP>
```
- 22/tcp SSH
- 80/tcp Apache, Laravel app with a password-only login

## Foothold part 1: PHP type juggling

**What:** Authentication bypass through PHP type juggling.

**Why:** The code compares the submitted password with the real one using `==` (loose comparison). PHP converts both sides to the same type before comparing. A boolean `true` compared with a non-empty string is `true`. JSON lets the client choose the type, so the attacker controls it.

**Exploit:** Intercepted the login API request in Burp, switched it to JSON, and sent:
```
Content-Type: application/json

{"password": true}
```
→ "Login successful".

**Fix:** Use strict comparison (`===`) or, better, `hash_equals()` with hashed passwords, and validate that the input is a string before comparing.

## Foothold part 2: ZipCrypto known-plaintext attack

The portal offered `uploaded-file-3422.zip`, an encrypted archive of a home directory.

`zip2john` showed `PKZIP Encr` (ZipCrypto) and files such as `.bash_logout`, `.bashrc`, `.profile`, `.ssh/id_rsa`.

Cracking with rockyou failed (full wordlist, no hit), so I attacked the encryption instead of the password.

**What:** Known-plaintext attack on ZipCrypto.

**Why:** ZipCrypto uses a small internal key (three 32-bit values) and a weak stream cipher. With ~12+ bytes of known plaintext from one file, the internal keys can be recovered. All files in the archive share the same keys, so one known file unlocks everything. AES-encrypted ZIPs are not vulnerable to this.

**Exploit:**
```
# Verify the known file matches (uncompressed size 220 bytes)
wc -c /etc/skel/.bash_logout

cp /etc/skel/.bash_logout .
zip plain.zip .bash_logout
bkcrack -C uploaded-file-3422.zip -c .bash_logout -P plain.zip -p .bash_logout
# → keys recovered in seconds

bkcrack -C uploaded-file-3422.zip -k <k0> <k1> <k2> -U unlocked.zip <newpassword>
unzip unlocked.zip
```
`.ssh/id_rsa` + the username from `authorized_keys` → SSH as `htb`.

**Fix:** Use AES-256 encryption for archives, never ZipCrypto. Do not expose backups of home directories through the web app.

## Privilege escalation: hardcoded credentials + reuse

Searched the web root for the login error string to find the auth code:
```
cd /srv/prod
grep -r "Invalid Password"
cat app/Http/Controllers/AuthController.php
```
The controller contained the password in clear text. The same password worked for `su root`.

**What:** Hardcoded credentials and password reuse.
**Fix:** Keep secrets in environment variables or a secrets manager, never in code. Root must have a unique password that is not used anywhere else.

## Lessons
- If a wordlist fails against an archive, check the encryption type before trying bigger wordlists.
- Grepping for an error message is a fast way to find the code that produces it.
- `john -w <list>` with a space does not work as expected; use `--wordlist=<list>`, and unzip `rockyou.txt.gz` first.
