import base64
import io
import json
import math
import os
import struct
import time
import uuid
import wave
from pathlib import Path

import requests
from dotenv import dotenv_values
from pymongo import MongoClient

ROOT = Path(__file__).parent
cfg = dotenv_values(ROOT / ".env")
api = "http://127.0.0.1:8000/api"
mongo = MongoClient("mongodb://127.0.0.1:27017", serverSelectionTimeoutMS=3000)
db = mongo[cfg["DB_NAME"]]
tag = "LOCAL_AUDIO_" + uuid.uuid4().hex
phone = "919900" + uuid.uuid4().hex[:8]
created_contact_id = None
created_conversation_id = None
created_media_path = None

try:
    login = requests.post(api + "/auth/login", json={"email": cfg["ADMIN_EMAIL"], "password": cfg["ADMIN_PASSWORD"]}, timeout=5)
    if login.status_code != 200:
        raise RuntimeError(f"Local admin login failed with HTTP {login.status_code}")
    session = requests.Session()
    session.headers["Authorization"] = "Bearer " + login.json()["token"]
    tenant_id = login.json()["tenant"]["id"]

    sample = io.BytesIO()
    rate = 16000
    with wave.open(sample, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(rate)
        pcm = b"".join(struct.pack("<h", int(5000 * math.sin(2 * math.pi * 440 * n / rate))) for n in range(rate // 2))
        wav.writeframes(pcm)
    audio_bytes = sample.getvalue()
    b64 = base64.b64encode(audio_bytes).decode("ascii")

    payload = {
        "event": "messages.upsert",
        "instance": "local-audio-smoke",
        "data": {
            "key": {"remoteJid": phone + "@s.whatsapp.net", "fromMe": False, "id": tag},
            "pushName": "Local audio smoke test",
            "messageTimestamp": int(time.time()),
            "message": {"audioMessage": {"mimetype": "audio/wav", "fileName": "local-smoke.wav"}},
            "base64": b64,
        },
    }
    response = requests.post(api + f"/webhook/inbound/{tenant_id}", json=payload, timeout=10)
    if response.status_code != 200 or response.json().get("received") != 1:
        raise RuntimeError(f"Local audio webhook failed: HTTP {response.status_code}")

    convs = session.get(api + "/conversations", params={"search": phone}, timeout=5)
    convs.raise_for_status()
    conv = next((item for item in convs.json() if item.get("contact_phone") == phone), None)
    if not conv:
        raise RuntimeError("Audio webhook did not create a visible local conversation")
    created_conversation_id = conv["id"]
    created_contact_id = conv.get("contact_id")

    messages = session.get(api + f"/conversations/{conv['id']}/messages", timeout=5)
    messages.raise_for_status()
    message = next((item for item in messages.json() if item.get("external_id") == tag), None)
    if not message or message.get("type") != "audio" or message.get("direction") != "inbound":
        raise RuntimeError("Inbound message was not returned as audio")
    media_path = message.get("media_url")
    if not media_path or not media_path.startswith("/api/files/"):
        raise RuntimeError("Inbound audio was not saved to the local media route")
    created_media_path = ROOT / "uploads" / Path(media_path).name
    playback = requests.get("http://127.0.0.1:8000" + media_path, timeout=5)
    playback.raise_for_status()
    with wave.open(io.BytesIO(playback.content), "rb") as wav:
        duration = wav.getnframes() / wav.getframerate()
    if playback.content != audio_bytes or not (0.49 <= duration <= 0.51):
        raise RuntimeError("Local audio playback response did not match the generated WAV fixture")

    print("PASS: local inbound audio webhook accepted (received=1)")
    print("PASS: audio appears in conversation as inbound audio")
    print(f"PASS: player media URL serves valid {duration:.1f}s WAV ({len(playback.content)} bytes)")
finally:
    if created_conversation_id:
        db.messages.delete_many({"conversation_id": created_conversation_id, "external_id": tag})
        db.conversations.delete_one({"id": created_conversation_id})
    if created_contact_id:
        db.contacts.delete_one({"id": created_contact_id})
    if created_media_path and created_media_path.is_file():
        created_media_path.unlink()
    mongo.close()
