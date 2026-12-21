# HTB Photobomb

| | |
|---|---|
| OS | Linux |
| Difficulty | Easy |
| Key techniques | Credentials in client-side JS, blind OS command injection (confirmed with ICMP), sudo SETENV + disabled builtin → PATH hijack |

## Summary
Credentials for a protected `/printer` page are hardcoded in a JavaScript file. The image download form passes the `filetype` parameter into a shell command, giving blind command injection. Root comes from a sudo rule with `SETENV` on a cleanup script whose environment disables the `[` builtin, so it can be hijacked through `PATH`.

## Recon
```
nmap -sV -sC -Pn <IP>
```
- 22/tcp OpenSSH 8.2p1
- 80/tcp nginx 1.18.0, redirects to `photobomb.htb` (added to `/etc/hosts`)

The site's JavaScript (`photobomb.js`) contained HTTP Basic Auth credentials for `/printer`.

**Fix:** Never ship credentials in client-side code; everything sent to the browser is public.

## Foothold: blind command injection

`/printer` lets you download a photo. The POST request has three parameters: `photo`, `filetype`, `dimensions`.

**What:** OS command injection in `filetype`.

**Why:** The server inserts `filetype` into an image-conversion shell command without validation.

**How I found the right parameter:** Tested each parameter separately, appending `;ping -c 3 <my IP>` (and `;id`). Output is not returned, so I confirmed execution out-of-band:
```
sudo tcpdump -ni tun0 icmp
```
ICMP echo requests from the target arrived only when the payload was in `filetype` → blind injection confirmed.

**Exploit:** Replaced the ping with a URL-encoded Python reverse shell:
```
filetype=jpg;<url-encoded reverse shell>
```
```
nc -lnvp 5858
```
→ shell as `wizard` → user flag.

**Fix:** Allowlist the value (`jpg` or `png` only), and never pass user input to a shell; call the image library directly or use argument arrays without a shell.

## Privilege escalation: SETENV + disabled builtin

```
sudo -l
(root) SETENV: NOPASSWD: /opt/cleanup.sh
```
`/opt/cleanup.sh` sources `/opt/.bashrc`, which contains:
```
enable -n [
```
and then uses `[ ... ]` and `find` without full paths.

**What:** PATH hijacking of a command run as root.

**Why:**
1. `[` is normally a bash builtin, so bash does not look it up in `PATH`.
2. `enable -n [` disables the builtin, so bash searches `PATH` for an executable named `[`.
3. `SETENV` lets the user set environment variables (including `PATH`) for the sudo command, overriding `secure_path`.
4. With `/tmp` first in `PATH`, root runs `/tmp/[`.

**Exploit:**
```
echo '/bin/bash' > /tmp/[
chmod +x /tmp/[
sudo PATH=/tmp:$PATH /opt/cleanup.sh
```
→ root shell. (`find` was a second option with the same technique.)

**Fix:** Remove `SETENV` from the sudo rule, use absolute paths in scripts run as root (`/usr/bin/find`), and do not disable builtins.

## Lessons
- For blind command injection, confirm out-of-band (ping + tcpdump, or a DNS/HTTP callback) before trying a reverse shell.
- In `sudo -l`, `SETENV` is a red flag: it means you control the environment of a root process.
