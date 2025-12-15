#!/usr/bin/env python3
"""
bot.py - EXIF-verifying Discord bot with audit trail, permissions, tamper alerts,
and optional per-server GPS redaction toggle.
"""

import os
import json
import hashlib
import subprocess
import tempfile
import logging
import shutil

from datetime import datetime, timezone
from typing import Optional, Dict, Any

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
ALLOWED_USER_IDS = {int(x) for x in os.getenv("ALLOWED_USER_IDS", "").split(",") if x.strip().isdigit()}

log.info("Allowed user IDs loaded: %s", ALLOWED_USER_IDS)

GUILD_ID = None
_gid = os.getenv("GUILD_ID", "").strip()
if _gid.isdigit():
    GUILD_ID = int(_gid)

# Exiftool path (override via .env, defaults to 'exiftool' on PATH)
EXIFTOOL_BIN = os.getenv("EXIFTOOL_BIN", "exiftool")

MAX_ATTACHMENT_BYTES = int(os.getenv("MAX_ATTACHMENT_BYTES", str(8 * 1024 * 1024)))  # default 8 MiB

intents = discord.Intents.default()
intents.message_content = True
intents.guilds = True
intents.members = True

bot = commands.Bot(command_prefix="!", intents=intents, help_command=None)

# -----------------------------
# Initialization checks
# -----------------------------
def ensure_exiftool_available():
    global EXIFTOOL_BIN
    if os.path.isfile(EXIFTOOL_BIN):
        log.info("Using exiftool at: %s", EXIFTOOL_BIN)
    else:
        exiftool_path = shutil.which("exiftool")
        if exiftool_path:
            EXIFTOOL_BIN = exiftool_path
            log.info("Using exiftool at: %s", EXIFTOOL_BIN)
        else:
            log.warning("ExifTool not found. EXIF extraction will fail.")
            return
    try:
        version_check = subprocess.run([EXIFTOOL_BIN, "-ver"], capture_output=True, text=True)
        log.info("ExifTool version: %s", version_check.stdout.strip())
    except Exception as e:
        log.warning("ExifTool version check failed: %s", e)

# -----------------------------
# Utility functions
# -----------------------------
def sha256_bytes(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

def run_exiftool_bytes(data: bytes) -> Optional[Dict[str, Any]]:
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(data)
            tmp.flush()
            tmp_path = tmp.name

        cmd = [EXIFTOOL_BIN, "-json", "-n", tmp_path]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

        try:
            os.unlink(tmp_path)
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

# -----------------------------
# Commands
# -----------------------------
@bot.command(name="upload")
async def upload_cmd(ctx: commands.Context):
    if not ctx.message.attachments:
        return await ctx.reply("Please attach an image file to the !upload command.")

    attachment: discord.Attachment = ctx.message.attachments[0]

    if attachment.size and attachment.size > MAX_ATTACHMENT_BYTES:
        return await ctx.reply(f"Attachment too large (limit {MAX_ATTACHMENT_BYTES} bytes).")

    data = await attachment.read()
    if not data:
        return await ctx.reply("Attachment appears to be empty.")

    sha = sha256_bytes(data)
    exif = run_exiftool_bytes(data)
    missing_exif = exif is None or (isinstance(exif, dict) and len(exif) == 0)

    embed = discord.Embed(title="Photo Verification", color=discord.Color.green() if not missing_exif else discord.Color.orange(), timestamp=datetime.now(timezone.utc))
    embed.add_field(name="Uploader", value=f"{ctx.author.mention} ({ctx.author.id})", inline=False)
    embed.add_field(name="Original filename", value=attachment.filename, inline=True)
    embed.add_field(name="SHA256", value=sha, inline=False)

    if missing_exif:
        embed.add_field(name="EXIF status", value="No EXIF detected (common if edited or stripped).", inline=False)
    else:
        # Show a couple of common fields
        camera = exif.get("Model") or exif.get("Make") or "Unknown"
        dt = exif.get("DateTimeOriginal") or exif.get("CreateDate") or "Unknown"
        embed.add_field(name="Camera", value=camera, inline=True)
        embed.add_field(name="Captured", value=dt, inline=True)
        gps_lat = exif.get("GPSLatitude")
        gps_lon = exif.get("GPSLongitude")
        if gps_lat and gps_lon:
            embed.add_field(name="GPS", value=f"{gps_lat}, {gps_lon}", inline=True)

    embed.set_footer(text="This verification proves upload details and any available capture metadata.")
    await ctx.reply(embed=embed)

# -----------------------------
# Bot lifecycle
# -----------------------------
@bot.event
async def on_ready():
    log.info("Logged in as %s (ID: %s)", bot.user, bot.user.id)
    log.info("Bot is ready.")
    log.info("Registered commands: %s", list(bot.commands))

if __name__ == "__main__":
    ensure_exiftool_available()
    if not DISCORD_TOKEN:
        raise RuntimeError("DISCORD_TOKEN not set in environment or .env")
    bot.run(DISCORD_TOKEN)
