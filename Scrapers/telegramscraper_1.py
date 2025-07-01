import sqlite3
from datetime import datetime
from telethon import TelegramClient, functions, types, errors
import re
import asyncio
import random
import sys
from tabulate import tabulate
import time

# --- Debugging Utilities ---
DEBUG = True

def debug_print(message):
    if DEBUG:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open('log.txt', 'a') as log_file:
            log_file.write(f"[DEBUG][{timestamp}] {message}\n")

# --- Configuration ---
API_ID = 23067328
API_HASH = '1e14e63e67b8cccc9f67f63c5b6966a2'
SESSION_NAME = 'cve_user_session'
CVE_PATTERN = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.IGNORECASE)
CHANNEL_LINK_PATTERN = re.compile(r'(?:https?://)?t\.me/(\w+)', re.IGNORECASE)
SCAN_LIMIT = 100
COOLDOWN = 5
TARGET_CHANNELS = 500
NEW_CHANNELS_FILE = 'new_channels.txt'

# --- Custom Channel List ---
CUSTOM_USERNAMES = [
    'SecurityLabNews',
    'Z_Security',
    'ExploitWare',
    'CVE_updates',
    'CyberSecNews',
]

SEARCH_KEYWORDS = [
    'CVE', 'zero day', '0day', 'zero-day', 'exploit', 'poC', 'proof of concept',
    'vulnerability', 'buffer overflow', 'heap overflow', 'stack overflow',
    'privilege escalation', 'sandbox escape', 'remote code execution',
    'RCE', 'local privilege escalation', 'LPE',
]

# --- Database Setup ---
def init_db():
    conn = sqlite3.connect('cve_monitor.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS channels
                 (id INTEGER PRIMARY KEY,
                  username TEXT UNIQUE,
                  title TEXT,
                  last_scanned DATETIME,
                  has_cve INTEGER DEFAULT 0)''')
    c.execute('''CREATE TABLE IF NOT EXISTS cve_mentions
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  cve_id TEXT,
                  channel_id INTEGER,
                  message TEXT,
                  timestamp DATETIME,
                  message_url TEXT,
                  FOREIGN KEY(channel_id) REFERENCES channels(id))''')
    c.execute('''CREATE TABLE IF NOT EXISTS channel_flags
                 (channel_name TEXT PRIMARY KEY,
                  has_cve INTEGER DEFAULT 0)''')
    conn.commit()
    conn.close()
    debug_print("Database initialised")

# --- Sleep Countdown ---
async def sleep_countdown(seconds):
    while seconds:
        minutes, sec = divmod(seconds, 60)
        sys.stdout.write(f"\rWaiting {minutes} minutes {sec} seconds remaining...")
        sys.stdout.flush()
        await asyncio.sleep(1)
        seconds -= 1
    print()

# --- Channel Scanning ---
async def scan_channel(client, channel, discovered_channels, seen_ids):
    conn = sqlite3.connect('cve_monitor.db')
    c = conn.cursor()
    try:
        debug_print(f"Scanning channel: {getattr(channel, 'username', None) or channel.title}")
        c.execute('''INSERT OR IGNORE INTO channels (id, username, title) VALUES (?, ?, ?)''',
                  (channel.id, getattr(channel, 'username', None), channel.title))

        has_cve = 0
        async for message in client.iter_messages(channel, limit=SCAN_LIMIT):
            if not message.text:
                continue
            matches = CVE_PATTERN.findall(message.text)
            if matches:
                has_cve = 1
                for cve_id in set(matches):
                    message_url = (
                        f"https://t.me/{channel.username}/{message.id}"
                        if getattr(channel, 'username', None)
                        else f"channel_id:{channel.id}/msg:{message.id}")
                    c.execute('''INSERT INTO cve_mentions (cve_id, channel_id, message, timestamp, message_url)
                                 VALUES (?, ?, ?, ?, ?)''',
                              (cve_id.upper(), channel.id, message.text, datetime.now(), message_url))

            links = CHANNEL_LINK_PATTERN.findall(message.text)
            if links:
                debug_print("Looking for new channels in message...")
            for username in links:
                debug_print(f"Found link: {username}")
                if username.lower() not in discovered_channels:
                    try:
                        debug_print(f"Resolving username: {username}")
                        entity = await client.get_entity(username)
                        if isinstance(entity, types.Channel) and entity.id not in seen_ids:
                            discovered_channels[username.lower()] = entity
                            seen_ids.add(entity.id)
                            debug_print(f"Channel successfully loaded: {username}")
                            with open(NEW_CHANNELS_FILE, 'a') as f:
                                f.write(f"{username}\n")
                            await asyncio.sleep(random.uniform(30, 50))
                    except errors.FloodWaitError as e:
                        wait_time = e.seconds + 2
                        debug_print(f"Flood wait: sleeping for {wait_time} seconds")
                        await sleep_countdown(wait_time)
                    except Exception as e:
                        debug_print(f"Channel not found or error loading {username}: {str(e)}")

        c.execute('''UPDATE channels SET has_cve = ?, last_scanned = ? WHERE id = ?''',
                  (has_cve, datetime.now(), channel.id))

        channel_name = getattr(channel, 'username', None) or channel.title
        c.execute('''INSERT OR REPLACE INTO channel_flags (channel_name, has_cve) VALUES (?, ?)''',
                  (channel_name, has_cve))

        conn.commit()
        debug_print(f"Scan completed for: {getattr(channel, 'username', None) or channel.title}. CVE found: {bool(has_cve)}")

    except Exception as e:
        debug_print(f"Error scanning channel: {str(e)}")
    finally:
        conn.close()

# --- Main Execution ---
async def main():
    init_db()
    client = TelegramClient(SESSION_NAME, API_ID, API_HASH)
    await client.start()
    debug_print("Client started successfully")

    try:
        discovered_channels = {}
        seen_ids = set()

        open(NEW_CHANNELS_FILE, 'w').close()

        for username in CUSTOM_USERNAMES:
            debug_print(f"Loading custom channel: {username}")
            try:
                entity = await client.get_entity(username)
                if isinstance(entity, types.Channel):
                    discovered_channels[username.lower()] = entity
                    seen_ids.add(entity.id)
                    debug_print(f"Loaded custom channel: {username}")
            except Exception as e:
                debug_print(f"Error loading @{username}: {str(e)}")

        for keyword in SEARCH_KEYWORDS:
            if len(discovered_channels) >= TARGET_CHANNELS:
                break
            debug_print(f"Searching for channels with keyword: {keyword}")
            try:
                result = await client(functions.contacts.SearchRequest(q=keyword, limit=50))
                for chat in result.chats:
                    if isinstance(chat, types.Channel) and chat.id not in seen_ids:
                        if getattr(chat, 'username', None):
                            discovered_channels[chat.username.lower()] = chat
                            seen_ids.add(chat.id)
                            debug_print(f"Discovered channel via search: {chat.username}")
            except Exception as e:
                debug_print(f"Search failed for '{keyword}': {str(e)}")

        debug_print(f"Starting with {len(discovered_channels)} channels")

        channels_to_scan = list(discovered_channels.values())
        idx = 0

        while idx < len(channels_to_scan) and len(channels_to_scan) < TARGET_CHANNELS:
            channel = channels_to_scan[idx]
            debug_print(f"--- [{idx+1}/{len(channels_to_scan)}] Scanning {getattr(channel, 'username', None) or channel.title} ---")

            conn = sqlite3.connect('cve_monitor.db')
            c = conn.cursor()
            c.execute('SELECT last_scanned FROM channels WHERE id = ?', (channel.id,))
            row = c.fetchone()
            conn.close()

            if row and row[0]:
                last_scanned_time = datetime.strptime(row[0], '%Y-%m-%d %H:%M:%S.%f')
                if (datetime.now() - last_scanned_time).days == 0:
                    debug_print(f"Skipping {getattr(channel, 'username', None)} — already scanned today.")
                    idx += 1
                    continue

            await scan_channel(client, channel, discovered_channels, seen_ids)
            await asyncio.sleep(COOLDOWN)

            channels_to_scan = list(discovered_channels.values())
            idx += 1

        debug_print("Scan complete. Disconnecting...")
        await client.disconnect()

        try:
            with open(NEW_CHANNELS_FILE, 'r') as f:
                unique_usernames = sorted(set(line.strip() for line in f if line.strip()))
            with open(NEW_CHANNELS_FILE, 'w') as f:
                for username in unique_usernames:
                    f.write(f"{username}\n")
            debug_print("Removed duplicates from new_channels.txt")
        except Exception as e:
            debug_print(f"Failed to clean new_channels.txt: {str(e)}")

    except KeyboardInterrupt:
        debug_print("Script interrupted by user")
    finally:
        debug_print("Client disconnected")

def run_bot():
    while True:
        try:
            asyncio.run(main())
        except Exception as e:
            with open('log.txt', 'a') as log_file:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                log_file.write(f"[FATAL][{timestamp}] {str(e)}\n")
            time.sleep(300)  # Wait 5 minutes before restarting

if __name__ == '__main__':
    run_bot()