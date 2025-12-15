```markdown
# EXIF-Verification Discord Bot

Features:
- Capture images via a bot command before Discord strips EXIF (bot downloads attachment bytes directly).
- Extract EXIF using exiftool.
- Produce structured embed with capture time, camera model, GPS (if present), and SHA256 hash.
- Log verification events to SQLite for an audit trail.
- Restrict usage by role names or user IDs.
- Alert if EXIF is missing and support trusted-hash marking to detect tampering.
- Per-server GPS redaction toggle via `!redactgps`.

Quickstart
1. Copy `.env.example` to `.env` and fill in your values (DISCORD_TOKEN etc).
2. Install Python dependencies:
   pip install -r requirements.txt
3. Ensure exiftool is installed on the host (macOS: `brew install exiftool`; Debian/Ubuntu: `apt install libimage-exiftool-perl`; Windows: download from exiftool.org)
4. Run:
   python bot.py

Docker
- Build:
  docker build -t exif-bot .
- Run (persist DB at ./data):
  docker run -v "$(pwd)/data:/data" --env-file .env exif-bot

Commands
- `!upload` — attach an image to the command to verify & log EXIF.
- `!settrusted <sha256> <label>` — mark a hash as trusted.
- `!verifyhash <sha256>` — check trust status.
- `!latest` — show your latest 5 verification logs.
- `!guildlatest` — show the guild's latest 5 verification logs.
- `!redactgps [status|on|off|toggle]` — manage per-server GPS redaction.

Notes & privacy
- EXIF can contain GPS/location. Consider limiting who can use the bot and restrict visibility of logs.
- EXIF can be edited or stripped prior to upload. Treat the output as an aid, not definitive proof.
- The bot stores EXIF JSON and SHA256 in a local SQLite DB for auditing.
```