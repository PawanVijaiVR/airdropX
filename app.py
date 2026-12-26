import hashlib
import hmac
import ipaddress
import json
import logging
import os
import platform
import secrets
import socket
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, current_app, jsonify, render_template, request, send_from_directory
from werkzeug.utils import secure_filename


DISCOVERY_MESSAGE = "airdropx-discovery"
DISCOVERY_INTERVAL = 3
PEER_TTL = 12


class UploadValidationError(Exception):
    def __init__(self, message, status_code):
        super().__init__(message)
        self.status_code = status_code


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def _connect_db():
    connection = sqlite3.connect(current_app.config["DATABASE"])
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def _init_db(app):
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(app.config["DATABASE"])
    try:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS transfers (
                    id TEXT PRIMARY KEY,
                    file_name TEXT NOT NULL,
                    stored_name TEXT,
                    size INTEGER NOT NULL,
                    sender_name TEXT NOT NULL,
                    sender_host TEXT NOT NULL,
                    sender_client_id TEXT,
                    receiver_client_id TEXT,
                    status TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(transfers)").fetchall()
            }
            if "sender_client_id" not in columns:
                connection.execute("ALTER TABLE transfers ADD COLUMN sender_client_id TEXT")
            if "receiver_client_id" not in columns:
                connection.execute("ALTER TABLE transfers ADD COLUMN receiver_client_id TEXT")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS browser_clients (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    last_seen REAL NOT NULL
                )
                """
            )
    finally:
        connection.close()


def _allowed_origin(origin):
    if not origin:
        return False
    try:
        host = urlparse(origin).hostname
        if not host:
            return False
        if host.lower() == "localhost":
            return True
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def _discovery_loop(app):
    peers = app.config["PEERS"]
    lock = app.config["PEERS_LOCK"]
    try:
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("", app.config["DISCOVERY_PORT"]))
        listener.settimeout(0.5)
        broadcaster = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        broadcaster.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    except OSError:
        app.logger.exception("LAN discovery could not start")
        return

    next_broadcast = 0
    while True:
        now = time.time()
        if now >= next_broadcast:
            message = json.dumps(
                {
                    "type": DISCOVERY_MESSAGE,
                    "id": app.config["DEVICE_ID"],
                    "name": app.config["DEVICE_NAME"],
                    "port": app.config["PORT"],
                    "scheme": "https" if app.config["SSL_CERT_FILE"] else "http",
                }
            ).encode("utf-8")
            try:
                broadcaster.sendto(
                    message,
                    ("255.255.255.255", app.config["DISCOVERY_PORT"]),
                )
            except OSError:
                app.logger.exception("LAN discovery announcement failed")
            next_broadcast = now + DISCOVERY_INTERVAL

        try:
            payload, address = listener.recvfrom(2048)
            device = json.loads(payload.decode("utf-8"))
            if not isinstance(device, dict):
                continue
            port = int(device.get("port", 0))
            scheme = device.get("scheme", "http")
            if (
                device.get("type") == DISCOVERY_MESSAGE
                and isinstance(device.get("id"), str)
                and bool(device["id"])
                and device.get("id") != app.config["DEVICE_ID"]
                and 1 <= port <= 65535
                and scheme in ("http", "https")
            ):
                with lock:
                    peers[device["id"]] = {
                        "id": device["id"],
                        "name": str(device.get("name", "Nearby device"))[:64],
                        "host": address[0],
                        "port": port,
                        "scheme": scheme,
                        "seen": time.time(),
                    }
        except socket.timeout:
            pass
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError, AttributeError):
            app.logger.debug("Ignored malformed LAN discovery packet")
        except OSError:
            app.logger.exception("LAN discovery listener failed")
            time.sleep(1)


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=str(Path(app.instance_path) / "airdropx.sqlite3"),
        RECEIVED_DIR=str(Path(app.instance_path) / "received"),
        MAX_FILE_SIZE=100 * 1024 * 1024,
        MAX_CONTENT_LENGTH=101 * 1024 * 1024,
        DEVICE_ID=secrets.token_urlsafe(12),
        DEVICE_NAME=platform.node() or "AirDropX device",
        PORT=8765,
        DISCOVERY_PORT=39876,
        DISCOVERY_ENABLED=True,
        SSL_CERT_FILE=os.environ.get("AIRDROPX_CERT_FILE"),
        SSL_KEY_FILE=os.environ.get("AIRDROPX_KEY_FILE"),
    )
    if test_config:
        app.config.update(test_config)
    if bool(app.config["SSL_CERT_FILE"]) != bool(app.config["SSL_KEY_FILE"]):
        raise ValueError("Set both AIRDROPX_CERT_FILE and AIRDROPX_KEY_FILE to enable HTTPS.")
    if app.config["SSL_CERT_FILE"] and (
        not Path(app.config["SSL_CERT_FILE"]).is_file()
        or not Path(app.config["SSL_KEY_FILE"]).is_file()
    ):
        raise FileNotFoundError("AirDropX HTTPS certificate or private key file was not found.")
    app.config["DEVICE_NAME"] = str(app.config["DEVICE_NAME"])[:64]
    app.config["PEERS"] = {}
    app.config["PEERS_LOCK"] = threading.Lock()

    Path(app.config["RECEIVED_DIR"]).mkdir(parents=True, exist_ok=True)
    _init_db(app)
    logging.basicConfig(level=logging.INFO)

    @app.after_request
    def add_lan_cors_headers(response):
        origin = request.headers.get("Origin")
        if request.path.startswith("/api/") and _allowed_origin(origin):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Upload-Token"
            response.headers["Access-Control-Max-Age"] = "600"
            response.headers["Vary"] = "Origin"
        return response

    @app.route("/api/<path:path>", methods=["OPTIONS"])
    def api_preflight(path):
        return ("", 204)

    @app.get("/models/hand_landmarker.task")
    def hand_landmarker_model():
        return send_from_directory(
            app.root_path,
            "hand_landmarker.task",
            as_attachment=False,
            mimetype="application/octet-stream",
        )

    @app.get("/")
    def index():
        return render_template("index.html", device_name=app.config["DEVICE_NAME"])

    @app.get("/api/devices")
    def list_devices():
        now = time.time()
        client_id = request.args.get("client_id", "")
        with app.config["PEERS_LOCK"]:
            available = [
                {key: value for key, value in peer.items() if key != "seen"}
                for peer in app.config["PEERS"].values()
                if now - peer["seen"] <= PEER_TTL
            ]
        with _connect_db() as connection:
            connection.execute(
                "DELETE FROM browser_clients WHERE last_seen < ?",
                (now - PEER_TTL,),
            )
            clients = connection.execute(
                "SELECT id, name FROM browser_clients WHERE id != ? ORDER BY name",
                (client_id,),
            ).fetchall()
        available.extend(
            {
                "id": f"browser:{client['id']}",
                "clientId": client["id"],
                "kind": "browser",
                "name": client["name"],
                "host": "This AirDropX host",
                "port": app.config["PORT"],
            }
            for client in clients
        )
        return jsonify({"devices": available})

    @app.post("/api/clients/register")
    def register_browser_client():
        data = request.get_json(silent=True) or {}
        client_id = str(data.get("clientId", ""))
        try:
            uuid.UUID(client_id)
        except (ValueError, AttributeError):
            return jsonify({"error": "A valid browser client ID is required."}), 400
        name = str(data.get("name", "Browser device")).strip()[:64] or "Browser device"
        with _connect_db() as connection:
            connection.execute(
                """
                INSERT INTO browser_clients (id, name, last_seen) VALUES (?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen
                """,
                (client_id, name, time.time()),
            )
        return jsonify({"id": client_id, "name": name})

    @app.post("/api/clients/heartbeat")
    def heartbeat_browser_client():
        data = request.get_json(silent=True) or {}
        client_id = str(data.get("clientId", ""))
        with _connect_db() as connection:
            result = connection.execute(
                "UPDATE browser_clients SET last_seen = ? WHERE id = ?",
                (time.time(), client_id),
            )
        if result.rowcount != 1:
            return jsonify({"error": "Browser device is not registered."}), 404
        return jsonify({"ok": True})

    @app.post("/api/transfers/incoming")
    def create_incoming_offer():
        data = request.get_json(silent=True) or {}
        file_name = secure_filename(str(data.get("fileName", "")).strip())
        sender_name = str(data.get("senderName", "Nearby device")).strip()[:64]
        sender_client_id = data.get("senderClientId")
        receiver_client_id = data.get("receiverClientId")
        if sender_client_id is not None:
            sender_client_id = str(sender_client_id)
        if receiver_client_id is not None:
            receiver_client_id = str(receiver_client_id)
        try:
            size = int(data.get("size", -1))
        except (TypeError, ValueError):
            size = -1
        if not file_name or size < 0 or size > app.config["MAX_FILE_SIZE"]:
            return jsonify({"error": "Invalid file name or file size."}), 400
        if receiver_client_id is not None:
            with _connect_db() as connection:
                recipient = connection.execute(
                    "SELECT 1 FROM browser_clients WHERE id = ?",
                    (receiver_client_id,),
                ).fetchone()
                sender = (
                    connection.execute(
                        "SELECT 1 FROM browser_clients WHERE id = ?",
                        (sender_client_id,),
                    ).fetchone()
                    if sender_client_id is not None
                    else None
                )
            if recipient is None or sender is None:
                return jsonify({"error": "Sender or receiver browser is no longer online."}), 404

        transfer_id = uuid.uuid4().hex
        upload_token = secrets.token_urlsafe(32)
        with _connect_db() as connection:
            connection.execute(
                """
                INSERT INTO transfers
                    (id, file_name, size, sender_name, sender_host, sender_client_id,
                     receiver_client_id, status, token_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    transfer_id,
                    file_name,
                    size,
                    sender_name or "Nearby device",
                    request.remote_addr or "unknown",
                    sender_client_id,
                    receiver_client_id,
                    hashlib.sha256(upload_token.encode()).hexdigest(),
                    _utc_now(),
                ),
            )
        return jsonify({"id": transfer_id, "uploadToken": upload_token}), 201

    @app.get("/api/transfers/incoming")
    def list_incoming_offers():
        client_id = request.args.get("client_id")
        with _connect_db() as connection:
            if client_id:
                rows = connection.execute(
                    """
                    SELECT id, file_name, size, sender_name, sender_host, status, created_at
                    FROM transfers
                    WHERE status = 'pending' AND
                        (receiver_client_id IS NULL OR receiver_client_id = ?)
                    ORDER BY created_at DESC
                    """,
                    (client_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT id, file_name, size, sender_name, sender_host, status, created_at
                    FROM transfers WHERE status = 'pending' AND receiver_client_id IS NULL
                    ORDER BY created_at DESC
                    """
                ).fetchall()
        return jsonify({"offers": [dict(row) for row in rows]})

    @app.post("/api/transfers/<transfer_id>/decision")
    def decide_transfer(transfer_id):
        data = request.get_json(silent=True) or {}
        accepted = data.get("accepted")
        if not isinstance(accepted, bool):
            return jsonify({"error": "An accepted boolean is required."}), 400
        status = "accepted" if accepted else "rejected"
        with _connect_db() as connection:
            offer = connection.execute(
                "SELECT receiver_client_id FROM transfers WHERE id = ? AND status = 'pending'",
                (transfer_id,),
            ).fetchone()
            if offer is None:
                return jsonify({"error": "This offer is no longer pending."}), 409
            if (
                offer["receiver_client_id"] is not None
                and data.get("clientId") != offer["receiver_client_id"]
            ):
                return jsonify({"error": "This request belongs to another browser device."}), 403
            receiver_client_id = offer["receiver_client_id"]
            if receiver_client_id is None and accepted and data.get("clientId"):
                receiver_client_id = str(data["clientId"])
                registered = connection.execute(
                    "SELECT 1 FROM browser_clients WHERE id = ?",
                    (receiver_client_id,),
                ).fetchone()
                if registered is None:
                    return jsonify({"error": "Browser device is not registered."}), 403
            result = connection.execute(
                """
                UPDATE transfers SET status = ?, receiver_client_id = ?
                WHERE id = ? AND status = 'pending'
                """,
                (status, receiver_client_id, transfer_id),
            )
        if result.rowcount != 1:
            return jsonify({"error": "This offer is no longer pending."}), 409
        return jsonify({"id": transfer_id, "status": status})

    @app.get("/api/transfers/<transfer_id>")
    def get_transfer(transfer_id):
        with _connect_db() as connection:
            row = connection.execute(
                "SELECT id, file_name, size, status, created_at FROM transfers WHERE id = ?",
                (transfer_id,),
            ).fetchone()
        if row is None:
            return jsonify({"error": "Transfer not found."}), 404
        return jsonify(dict(row))

    @app.post("/api/transfers/<transfer_id>/upload")
    def upload_transfer(transfer_id):
        upload = request.files.get("file")
        if upload is None:
            return jsonify({"error": "A file is required."}), 400
        supplied_token = request.headers.get("X-Upload-Token", "")
        with _connect_db() as connection:
            row = connection.execute(
                "SELECT file_name, size, status, token_hash FROM transfers WHERE id = ?",
                (transfer_id,),
            ).fetchone()
            if row is None:
                return jsonify({"error": "Transfer not found."}), 404
            if row["status"] != "accepted":
                return jsonify({"error": "The receiver has not accepted this transfer."}), 409
            expected_hash = row["token_hash"]
            supplied_hash = hashlib.sha256(supplied_token.encode()).hexdigest()
            if not hmac.compare_digest(expected_hash, supplied_hash):
                return jsonify({"error": "Invalid upload authorization."}), 403
            if upload.filename is None or secure_filename(upload.filename) != row["file_name"]:
                return jsonify({"error": "Uploaded file does not match the offer."}), 400
            update = connection.execute(
                "UPDATE transfers SET status = 'uploading' WHERE id = ? AND status = 'accepted'",
                (transfer_id,),
            )
            if update.rowcount != 1:
                return jsonify({"error": "This transfer is already being uploaded."}), 409

        destination_dir = Path(app.config["RECEIVED_DIR"])
        stored_name = f"{transfer_id}-{row['file_name']}"
        destination = destination_dir / stored_name
        temporary = destination_dir / f".{transfer_id}.upload"
        written = 0
        try:
            with temporary.open("wb") as target:
                while True:
                    chunk = upload.stream.read(64 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > app.config["MAX_FILE_SIZE"] or written > row["size"]:
                        raise UploadValidationError(
                            "Uploaded file exceeds the offered size.",
                            413,
                        )
                    target.write(chunk)
            if written != row["size"]:
                raise UploadValidationError(
                    "Uploaded file size does not match the offer.",
                    400,
                )
            os.replace(temporary, destination)
            with _connect_db() as connection:
                connection.execute(
                    "UPDATE transfers SET status = 'received', stored_name = ? WHERE id = ?",
                    (stored_name, transfer_id),
                )
        except UploadValidationError as error:
            temporary.unlink(missing_ok=True)
            destination.unlink(missing_ok=True)
            with _connect_db() as connection:
                connection.execute(
                    "UPDATE transfers SET status = 'accepted' WHERE id = ? AND status = 'uploading'",
                    (transfer_id,),
                )
            return jsonify({"error": str(error)}), error.status_code
        except Exception:
            temporary.unlink(missing_ok=True)
            destination.unlink(missing_ok=True)
            with _connect_db() as connection:
                connection.execute(
                    "UPDATE transfers SET status = 'accepted' WHERE id = ? AND status = 'uploading'",
                    (transfer_id,),
                )
            raise

        return jsonify({"id": transfer_id, "status": "received"}), 201

    @app.get("/api/transfers")
    def list_history():
        client_id = request.args.get("client_id")
        with _connect_db() as connection:
            if client_id:
                rows = connection.execute(
                    """
                    SELECT id, file_name, size, sender_name, status, created_at
                    FROM transfers WHERE status = 'received'
                        AND receiver_client_id = ?
                    ORDER BY created_at DESC LIMIT 50
                    """,
                    (client_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT id, file_name, size, sender_name, status, created_at
                    FROM transfers WHERE status = 'received' AND receiver_client_id IS NULL
                    ORDER BY created_at DESC LIMIT 50
                    """
                ).fetchall()
        return jsonify({"transfers": [dict(row) for row in rows]})

    @app.get("/api/transfers/<transfer_id>/download")
    def download_transfer(transfer_id):
        client_id = request.args.get("client_id")
        with _connect_db() as connection:
            row = connection.execute(
                """
                SELECT file_name, stored_name, status, receiver_client_id
                FROM transfers WHERE id = ?
                """,
                (transfer_id,),
            ).fetchone()
        if row is None or row["status"] != "received" or not row["stored_name"]:
            return jsonify({"error": "Received file not found."}), 404
        if row["receiver_client_id"] is not None and client_id != row["receiver_client_id"]:
            return jsonify({"error": "This file belongs to another browser device."}), 403
        return send_from_directory(
            app.config["RECEIVED_DIR"],
            row["stored_name"],
            as_attachment=True,
            download_name=row["file_name"],
        )

    return app


def start_discovery(app):
    if not app.config["DISCOVERY_ENABLED"]:
        return
    worker = threading.Thread(target=_discovery_loop, args=(app,), daemon=True)
    worker.start()


app = create_app()


if __name__ == "__main__":
    start_discovery(app)
    ssl_context = (
        (app.config["SSL_CERT_FILE"], app.config["SSL_KEY_FILE"])
        if app.config["SSL_CERT_FILE"]
        else None
    )
    app.run(
        host="0.0.0.0",
        port=app.config["PORT"],
        threaded=True,
        use_reloader=False,
        ssl_context=ssl_context,
    )
