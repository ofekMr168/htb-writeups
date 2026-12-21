# HTB Networked

| | |
|---|---|
| OS | Linux (CentOS) |
| Difficulty | Easy |
| Key techniques | Source code disclosure, file upload bypass (double extension + magic bytes), command injection via filename in a cron job, sudo script injection |

## Summary
A backup archive exposes the source of an image upload feature. The checks can be bypassed with a double extension and image magic bytes, and Apache executes the file as PHP. A cron script run as `guly` passes upload filenames into a shell command, giving command injection. `guly` can run a network-config script as root, where a space in a value leads to command execution.

## Recon
```
nmap -sC -sV <IP>
```
- 22/tcp SSH
- 80/tcp Apache with PHP

Directory fuzzing found `/backup/` containing `backup.tar` with the site's source: `upload.php`, `lib.php`, `photos.php`, `index.php`.

## Foothold: file upload bypass

From the source, the upload checks:
- The file's MIME type (from its content) must be an image.
- The filename must end with an allowed image extension.
- Uploaded files are renamed after the uploader's IP and shown in `photos.php` from `/uploads/`.

**What:** Unrestricted file upload leading to RCE.

**Why:** The checks trust things the attacker controls (file content and the end of the filename), and Apache is configured to execute any file with `.php` anywhere in its name.

**Exploit:**
1. Created `shell.php.png` starting with PNG magic bytes followed by:
   ```php
   <?php system($_GET['cmd']); ?>
   ```
2. Uploaded it, found it in `photos.php`, and opened it under `/uploads/`.
3. `?cmd=id` → code execution as `apache` → reverse shell.

The three conditions for a webshell (accepted / known location / executed) were all met. The developer did not break any of them.

**Fix:**
- Allowlist of extensions checked on the **final** extension, plus re-encoding images server-side.
- Random server-generated filenames, stored outside the web root (breaks "known location").
- No script execution in the upload directory (breaks "executed").

## Lateral movement: command injection in a cron script

`/home/guly/check_attack.php` runs every few minutes as `guly`. It loops over files in the uploads directory and, for unexpected names, runs `exec()` with the filename inserted into an `rm` command.

**What:** OS command injection through a filename.
**Why:** The filename is concatenated into a shell command without escaping.

**Exploit:** Created a file in the uploads directory whose name begins with `;` followed by a reverse shell command (no `/` allowed in filenames, so used `nc -c bash <IP> <PORT>` or a base64 payload). On the next cron run → shell as `guly` → user flag.

**Fix:** Never build shell commands from file names or user input; use language functions (`unlink()`) instead of shell commands, or `escapeshellarg()` at minimum.

## Privilege escalation: network-scripts injection

```
sudo -l
(root) NOPASSWD: /usr/local/sbin/changename.sh
```
The script asks for values (NAME, PROXY_METHOD, ...), writes them to `/etc/sysconfig/network-scripts/ifcfg-guly` and brings the interface up.

**What:** Command injection in a root-owned config script.
**Why:** On CentOS, network-scripts files are sourced by the shell. A value containing a space is parsed as a variable assignment followed by a command, so the text after the space runs as root.

**Exploit:** Entered `x bash` as a value → root shell.

**Fix:** Validate input against a strict regex (no spaces or shell characters), and do not give users sudo on scripts that write files later executed by root.

## Lessons
- Look for backups (`/backup`, `.tar`, `.zip`, `.bak`): source code turns guessing into reading.
- Three of the four bugs are the same root cause: user input passed on without validation.
