#!/usr/bin/env python3
"""
bot.py - EXIF-verifying Discord bot with audit trail, permissions, tamper alerts,
and optional per-server GPS redaction toggle.

Features:
- Download attachment bytes directly (captures EXIF before Discord strips it).
- Extract EXIF via exiftool (fallback to temp file).
- Return structured embeds with capture time, camera model, GPS (or redacted), and SHA256.
- Log verification events to SQLite for an audit trail.
- Restrict usage by role names or user IDs.
- Alert if EXIF is missing and support trusted-hash marking to detect tampering.
- Per-server GPS redaction toggle with a `!redactgps` command.
"""

import os
import io
import json
import hashlib
import sqlite3
import subprocess
import tempfile
import logging
import shutil
from datetime import datetime, timezone
from typing import Optional, Tuple, Dict, Any

import discord
from discord.ext import commands
from dotenv import load_dotenv

# -----------------------------
# Basic logging
# -----------------------------
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("exifbot")

# -----------------------------
# Configuration & Environment
# -----------------------------
load_dotenv()

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "")
ALLOWED_ROLE_NAMES = {r.strip() for r in os.getenv("ALLOWED_ROLE_NAMES", "").split(",") if r.strip()}
# Parse user IDs robustly
ALLOWED_USER_IDS = set()
for part in os.getenv("ALLOWED_USER_IDS", "").split(","):
    part = part.strip()
    if not part:
        continue
    try:
        ALLOWED_USER_IDS.add(int(part))
    except ValueError:
        log.warning("Ignored invalid ALLOWED_USER_IDS entry: %r", part)

# Optional: if you want to scope trusted hashes to a single guild
GUILD_ID = None
_gid = os.getenv("GUILD_ID", "").strip()
if _gid:
    try:
        GUILD_ID = int(_gid)
    except ValueError:
        log.warning("Invalid GUILD_ID in env; ignoring: %r", _gid)
        GUILD_ID = None

# SQLite DB file
DB_FILE = os.getenv("DB_FILE", "photo_verification.db")

# Exiftool path (override if not in PATH)
EXIFTOOL_BIN = os.getenv("EXIFTOOL_BIN", "exiftool")

# Limits
MAX_ATTACHMENT_BYTES = int(os.getenv("MAX_ATTACHMENT_BYTES", str(8 * 1024 * 1024)))  # default 8 MiB

# Bot intents
intents = discord.Intents.default()
intents.message_content = True
intents.guilds = True
intents.members = True

bot = commands.Bot(command_prefix="!", intents=intents, help_command=None)

# -----------------------------
# Initialization checks
# -----------------------------
def ensure_exiftool_available():
    path = shutil.which(EXIFTOOL_BIN)
    if not path:
        log.warning("exiftool (%s) not found on PATH. EXIF extraction will likely fail.", EXIFTOOL_BIN)
    else:
        log.info("Using exiftool at: %s", path)

ensure_exiftool_available()

# -----------------------------
# Database setup
# -----------------------------
def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS exif_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guild_id INTEGER,
            channel_id INTEGER,
            message_id INTEGER,
            user_id INTEGER,
            username TEXT,
            original_filename TEXT,
            sha256 TEXT,
            captured_datetime TEXT,
            camera_model TEXT,
            gps_lat REAL,
            gps_lon REAL,
            exif_json TEXT,
            missing_exif INTEGER,
            created_at TEXT
        )
        """)
        conn.execute("""
        CREATE TABLE IF NOT EXISTS trusted_hashes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guild_id INTEGER,
            sha256 TEXT UNIQUE,
            label TEXT,
            created_by INTEGER,
            created_at TEXT
        )
        """)
        # New table: per-server settings (currently only redact_gps)
        conn.execute("""
        CREATE TABLE IF NOT EXISTS server_settings (
            guild_id INTEGER PRIMARY KEY,
            redact_gps INTEGER DEFAULT 0
        )
        """)
        conn.commit()

init_db()

# -----------------------------
# Utility functions
# -----------------------------
def has_permission(member: discord.Member) -> bool:
    """
    Check whether a Member has permission to use the bot.
    If ALLOWED_USER_IDS or ALLOWED_ROLE_NAMES are set, require membership.
    If neither is set, allow by default.
    """
    if member is None:
        return False

    # If an admin-scoped GUILD_ID is set, deny if not in that guild
    if GUILD_ID is not None and member.guild and member.guild.id != GUILD_ID:
        return False

    if ALLOWED_USER_IDS and member.id in ALLOWED_USER_IDS:
        return True
    if ALLOWED_ROLE_NAMES:
        member_roles = {r.name for r in member.roles}
        if ALLOWED_ROLE_NAMES.intersection(member_roles):
            return True
    # If no restrictions configured, allow by default
    return not (ALLOWED_ROLE_NAMES or ALLOWED_USER_IDS)

def sha256_bytes(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

def run_exiftool_bytes(data: bytes) -> Optional[Dict[str, Any]]:
    """
    Run exiftool on in-memory bytes by writing a temporary file.
    Returns the first JSON object returned by exiftool or None on failure.
    """
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(data)
            tmp.flush()
            tmp_path = tmp.name

        cmd = [EXIFTOOL_BIN, "-json", "-n", tmp_path]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        try:
            os_removed = False
            # Remove temp file now
            os.unlink(tmp_path)
            os_removed = True
        except Exception:
            log.debug("Failed to remove temp file %s", tmp_path)

        if proc.returncode != 0:
            log.debug("exiftool returned code %s; stderr: %s", proc.returncode, proc.stderr.decode("utf-8", errors="ignore"))
            return None

        out = proc.stdout.decode("utf-8", errors="ignore")
        arr = json.loads(out)
        if isinstance(arr, list) and arr:
            return arr[0]
        return None
    except Exception as e:
        log.exception("run_exiftool_bytes failed: %s", e)
        return None

def parse_exif_fields(exif: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[float], Optional[float]]:
    """
    Return captured_datetime (ISO), camera_model, gps_lat, gps_lon.
    exif keys vary by source and device.
    """
    # DateTimeOriginal or CreateDate are common; prefer DateTimeOriginal
    dt_raw = exif.get("DateTimeOriginal") or exif.get("CreateDate") or exif.get("MediaCreateDate")
    # Camera model
    camera_model = exif.get("Model") or exif.get("DeviceModelName") or exif.get("Make")
    # GPS
    gps_lat = exif.get("GPSLatitude") or exif.get("GPSLatitudeDecimal")
    gps_lon = exif.get("GPSLongitude") or exif.get("GPSLongitudeDecimal")

    # Normalize datetime to ISO if possible
    def normalize_dt(s: str) -> Optional[str]:
        if not s or not isinstance(s, str):
            return None
        # exiftool often returns "YYYY:MM:DD HH:MM:SS" or "YYYY-MM-DD HH:MM:SS"
        s_norm = s.replace(":", "-", 2)  # only first two colons to dashes in date portion
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(s_norm, fmt)
                return dt.replace(tzinfo=timezone.utc).isoformat()
            except Exception:
                continue
        # If parsing fails, return raw
        return s

    captured_iso = normalize_dt(dt_raw) if isinstance(dt_raw, str) else None

    # Normalize camera_model to a readable string
    if isinstance(camera_model, (int, float)):
        camera_model = str(camera_model)

    # GPS may be strings or floats; try to parse floats
    def as_float(v):
        try:
            return float(v)
        except Exception:
            # exiftool sometimes returns "51 deg 30' 12.34\" N" etc; leave as None in that case
            return None

    lat = as_float(gps_lat)
    lon = as_float(gps_lon)

    return captured_iso, camera_model, lat, lon

# -----------------------------
# Database helpers
# -----------------------------
def save_log(
    guild_id: int,
    channel_id: int,
    message_id: int,
    user_id: int,
    username: str,
    original_filename: str,
    sha256: str,
    captured_datetime: Optional[str],
    camera_model: Optional[str],
    gps_lat: Optional[float],
    gps_lon: Optional[float],
    exif_json: Optional[Dict[str, Any]],
    missing_exif: bool
):
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute("""
            INSERT INTO exif_logs (
                guild_id, channel_id, message_id, user_id, username, original_filename, sha256,
                captured_datetime, camera_model, gps_lat, gps_lon, exif_json, missing_exif, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                guild_id, channel_id, message_id, user_id, username, original_filename, sha256,
                captured_datetime, camera_model, gps_lat, gps_lon,
                json.dumps(exif_json or {}, ensure_ascii=False),
                1 if missing_exif else 0,
                datetime.now(timezone.utc).isoformat()
            ))
            conn.commit()
    except Exception:
        log.exception("Failed to save log to DB")

def add_trusted_hash(guild_id: int, sha256: str, label: str, created_by: int):
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute("""
            INSERT OR IGNORE INTO trusted_hashes (guild_id, sha256, label, created_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            """, (guild_id, sha256, label, created_by, datetime.now(timezone.utc).isoformat()))
            conn.commit()
    except Exception:
        log.exception("Failed to insert trusted hash")

def is_trusted_hash(guild_id: int, sha256: str) -> Optional[str]:
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cur = conn.execute("""
            SELECT label FROM trusted_hashes WHERE guild_id = ? AND sha256 = ?
            """, (guild_id, sha256))
            row = cur.fetchone()
            if row:
                return row[0]
    except Exception:
        log.exception("Failed to query trusted_hashes")
    return None

# Server settings helpers (for GPS redaction)
def get_redact_gps(guild_id: int) -> bool:
    """Return True if GPS redaction is enabled for the given guild_id."""
    if not guild_id:
        return False
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cur = conn.execute("SELECT redact_gps FROM server_settings WHERE guild_id = ?", (guild_id,))
            row = cur.fetchone()
            if row:
                return bool(row[0])
    except Exception:
        log.exception("Failed to get server setting redact_gps")
    return False

def set_redact_gps(guild_id: int, value: bool):
    """Set the redact_gps flag for the given guild_id."""
    if not guild_id:
        return
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute("""
            INSERT INTO server_settings (guild_id, redact_gps)
            VALUES (?, ?)
            ON CONFLICT(guild_id) DO UPDATE SET redact_gps = excluded.redact_gps
            """, (guild_id, 1 if value else 0))
            conn.commit()
    except Exception:
        log.exception("Failed to set server setting redact_gps")

# -----------------------------
# Embeds
# -----------------------------
def make_embed_verification(
    author: discord.Member,
    filename: str,
    sha256: str,
    captured_iso: Optional[str],
    camera_model: Optional[str],
    gps_lat: Optional[float],
    gps_lon: Optional[float],
    missing_exif: bool,
    trusted_label: Optional[str],
    redact_gps: bool = False
) -> discord.Embed:
    title = "Photo Verification"
    color = discord.Color.green() if not missing_exif else discord.Color.orange()
    embed = discord.Embed(title=title, color=color, timestamp=datetime.now(timezone.utc))
    embed.add_field(name="Uploader", value=f"{author.mention} ({author.id})", inline=False)
    embed.add_field(name="Original filename", value=filename or "Unknown", inline=True)
    embed.add_field(name="SHA256", value=sha256, inline=False)

    if trusted_label:
        embed.add_field(name="Trust status", value=f"Trusted ({trusted_label})", inline=True)
    else:
        embed.add_field(name="Trust status", value="Untrusted / Unknown", inline=True)

    if missing_exif:
        embed.add_field(name="EXIF status", value="No EXIF detected (common if edited or stripped).", inline=False)
    else:
        if captured_iso:
            embed.add_field(name="Captured (UTC)", value=captured_iso, inline=True)
        if camera_model:
            embed.add_field(name="Camera", value=camera_model, inline=True)
        if gps_lat is not None and gps_lon is not None:
            if redact_gps:
                embed.add_field(name="GPS", value="REDACTED (server setting)", inline=True)
            else:
                embed.add_field(name="GPS", value=f"{gps_lat:.6f}, {gps_lon:.6f}", inline=True)

    embed.set_footer(text="This verification proves upload details and any available capture metadata.")
    return embed

# -----------------------------
# Commands
# -----------------------------
@bot.command(name="help")
async def help_cmd(ctx: commands.Context):
    if not has_permission(ctx.author):
        return await ctx.reply("You don't have permission to use this bot.")
    msg = (
        "**Commands:**\n"
        "- **!upload** Attach an image to this command to verify EXIF and log to the audit trail.\n"
        "- **!settrusted <sha256> <label>** Mark a file hash as trusted with a label.\n"
        "- **!verifyhash <sha256>** Check if a hash is trusted.\n"
        "- **!latest** Show your latest 5 verification logs.\n"
        "- **!guildlatest** Show the guild's latest 5 verification logs.\n"
        "- **!redactgps [status|on|off|toggle]** Manage per-server GPS redaction (default: status).\n"
    )
    await ctx.reply(msg)

@bot.command(name="upload")
async def upload_cmd(ctx: commands.Context):
    # Permission check
    if not has_permission(ctx.author):
        return await ctx.reply("You don't have permission to use this command.")

    if not ctx.message.attachments:
        return await ctx.reply("Please attach an image file to the !upload command.")

    # Process first attachment only for simplicity
    attachment: discord.Attachment = ctx.message.attachments[0]

    # Basic validations: MIME type and size
    if attachment.size and attachment.size > MAX_ATTACHMENT_BYTES:
        return await ctx.reply(f"Attachment too large (limit {MAX_ATTACHMENT_BYTES} bytes).")

    content_type = attachment.content_type or ""
    if content_type and not content_type.startswith("image/"):
        # not guaranteed, but helps
        return await ctx.reply("Please attach a valid image file.")

    try:
        # Download bytes
        data = await attachment.read()
    except Exception:
        log.exception("Failed to read attachment bytes")
        return await ctx.reply("Failed to download the attachment. Try again.")

    if not data:
        return await ctx.reply("Attachment appears to be empty.")

    sha = sha256_bytes(data)

    # Run exiftool
    exif = run_exiftool_bytes(data)
    missing_exif = exif is None or (isinstance(exif, dict) and len(exif) == 0)

    captured_iso = camera_model = None
    gps_lat = gps_lon = None
    if exif:
        captured_iso, camera_model, gps_lat, gps_lon = parse_exif_fields(exif)

    # Trust check (scope to guild id or 0 if DM)
    guild_scope = ctx.guild.id if ctx.guild else 0
    trusted_label = is_trusted_hash(guild_scope, sha)

    # Get server setting for GPS redaction
    redact = get_redact_gps(guild_scope) if guild_scope else False

    # Save log
    try:
        save_log(
            guild_id=guild_scope,
            channel_id=ctx.channel.id,
            message_id=ctx.message.id,
            user_id=ctx.author.id,
            username=str(ctx.author),
            original_filename=attachment.filename,
            sha256=sha,
            captured_datetime=captured_iso,
            camera_model=camera_model,
            gps_lat=gps_lat,
            gps_lon=gps_lon,
            exif_json=exif,
            missing_exif=missing_exif
        )
    except Exception:
        log.exception("Failed to save verification log")

    # Embed
    embed = make_embed_verification(
        author=ctx.author,
        filename=attachment.filename,
        sha256=sha,
        captured_iso=captured_iso,
        camera_model=camera_model,
        gps_lat=gps_lat,
        gps_lon=gps_lon,
        missing_exif=missing_exif,
        trusted_label=trusted_label,
        redact_gps=redact
    )

    # Alerts for missing EXIF
    if missing_exif:
        embed.description = "Alert: EXIF appears to be missing or stripped. This often occurs after image editing or platform re-uploads."

    await ctx.reply(embed=embed)

@bot.command(name="settrusted")
async def settrusted_cmd(ctx: commands.Context, sha256: str, *, label: str = "Trusted"):
    if not has_permission(ctx.author):
        return await ctx.reply("You don't have permission to use this command.")
    sha_clean = sha256.lower().strip()
    if len(sha_clean) != 64 or any(c not in "0123456789abcdef" for c in sha_clean):
        return await ctx.reply("Please provide a valid SHA256 hash (64 hex characters).")
    guild_scope = ctx.guild.id if ctx.guild else 0
    add_trusted_hash(guild_scope, sha_clean, label, ctx.author.id)
    await ctx.reply(f"Hash {sha_clean} marked as trusted with label: {label}")

@bot.command(name="verifyhash")
async def verifyhash_cmd(ctx: commands.Context, sha256: str):
    if not has_permission(ctx.author):
        return await ctx.reply("You don't have permission to use this command.")
    sha_clean = sha256.lower().strip()
    if len(sha_clean) != 64 or any(c not in "0123456789abcdef" for c in sha_clean):
        return await ctx.reply("Please provide a valid SHA256 hash (64 hex characters).")
    label = is_trusted_hash(ctx.guild.id if ctx.guild else 0, sha_clean)
    if label:
        await ctx.reply(f"Trusted ({label})")
    else:
        await ctx.reply("Not trusted / Unknown.")

@bot.command(name="latest")
async def latest_cmd(ctx: commands.Context):
    if not has_permission(ctx.author):
        return await ctx.reply("You don't have permission to use this command.")
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cur = conn.execute("""
            SELECT original_filename, sha256, captured_datetime, camera_model, missing_exif, created_at
            FROM exif_logs
            WHERE user_id = ?
            ORDER BY id DESC LIMIT 5
            """, (ctx.author.id,))
            rows = cur.fetchall()
    except Exception:
        log.exception("Failed to query latest logs for user")
        return await ctx.reply("Failed to query logs.")

    if not rows:
        return await ctx.reply("No logs found for you.")
    lines = []
    for fn, sha, cap, cam, miss, created in rows:
        exif_status = "Missing EXIF" if miss else "EXIF OK"
        lines.append(f"- {fn} | {sha[:10]}… | {exif_status} | captured: {cap or 'n/a'} | camera: {cam or 'n/a'} | logged: {created}")
    await ctx.reply("\n".join(lines))

@bot.command(name="guildlatest")
async def guildlatest_cmd(ctx: commands.Context):
    if not has_permission(ctx.author):
        return await ctx.reply("You don't have permission to use this command.")
    if not ctx.guild:
        return await ctx.reply("This command must be used in a guild.")
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cur = conn.execute("""
            SELECT username, original_filename, sha256, captured_datetime, camera_model, missing_exif, created_at
            FROM exif_logs
            WHERE guild_id = ?
            ORDER BY id DESC LIMIT 5
            """, (ctx.guild.id,))
            rows = cur.fetchall()
    except Exception:
        log.exception("Failed to query guild latest logs")
        return await ctx.reply("Failed to query logs.")

    if not rows:
        return await ctx.reply("No guild logs found.")
    lines = []
    for user, fn, sha, cap, cam, miss, created in rows:
        exif_status = "Missing EXIF" if miss else "EXIF OK"
        lines.append(f"- {user} | {fn} | {sha[:10]}… | {exif_status} | captured: {cap or 'n/a'} | camera: {cam or 'n/a'} | logged: {created}")
    await ctx.reply("\n".join(lines))

@bot.command(name="redactgps")
async def redactgps_cmd(ctx: commands.Context, action: Optional[str] = "status"):
    """
    Manage per-server GPS redaction.
    Usage:
      !redactgps status   -> show current setting
      !redactgps on       -> enable redaction
      !redactgps off      -> disable redaction
      !redactgps toggle   -> toggle current value
    Only usable in a guild.
    """
    if not has_permission(ctx.author):
        return await ctx.reply("You don't have permission to use this command.")
    if not ctx.guild:
        return await ctx.reply("This command must be used in a guild (server).")

    guild_id = ctx.guild.id
    action = (action or "status").strip().lower()

    current = get_redact_gps(guild_id)

    if action in ("status", "get"):
        await ctx.reply(f"GPS redaction is currently {'ENABLED' if current else 'DISABLED'} for this server.")
        return

    if action in ("toggle", "flip"):
        new_val = not current
        set_redact_gps(guild_id, new_val)
        await ctx.reply(f"GPS redaction is now {'ENABLED' if new_val else 'DISABLED'} for this server.")
        return

    if action in ("on", "enable", "enabled"):
        if current:
            await ctx.reply("GPS redaction is already ENABLED for this server.")
            return
        set_redact_gps(guild_id, True)
        await ctx.reply("GPS redaction has been ENABLED for this server.")
        return

    if action in ("off", "disable", "disabled"):
        if not current:
            await ctx.reply("GPS redaction is already DISABLED for this server.")
            return
        set_redact_gps(guild_id, False)
        await ctx.reply("GPS redaction has been DISABLED for this server.")
        return

    # Unknown action
    await ctx.reply("Unknown action. Use: status | on | off | toggle")

# -----------------------------
# Bot lifecycle
# -----------------------------
@bot.event
async def on_ready():
    log.info("Logged in as %s (ID: %s)", bot.user, bot.user.id)
    log.info("Bot is ready.")

if __name__ == "__main__":
    if not DISCORD_TOKEN:
        raise RuntimeError("DISCORD_TOKEN not set in environment or .env")
    bot.run(DISCORD_TOKEN)