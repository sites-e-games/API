# Python - main.py - signed offline license service - Render / Python 3
from __future__ import annotations

import base64
import calendar
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
import uuid
from collections import OrderedDict, deque
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import parse_qs

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, Boolean, Column, MetaData, String, Table, create_engine, delete, insert, select, update

PLANS = {
    "monthly": {"name": "Mensal", "months": 1, "price_cents": 1000, "currency": "BRL"},
    "quarterly": {"name": "Trimestral", "months": 3, "price_cents": 2999, "currency": "BRL"},
    "yearly": {"name": "Anual", "months": 12, "price_cents": 7299, "currency": "BRL"},
}
KEY_PATTERN = re.compile(r"ZERXS-[A-F0-9]{48}\Z")
DEVICE_PATTERN = re.compile(r"[a-f0-9]{64}\Z")
metadata = MetaData()
keys = Table(
    "license_keys", metadata,
    Column("id", String(32), primary_key=True),
    Column("key_hash", String(64), nullable=False, unique=True),
    Column("hint", String(4), nullable=False),
    Column("plan", String(16), nullable=False),
    Column("created_at", BigInteger, nullable=False),
    Column("device", String(64), nullable=True, index=True),
    Column("activated_at", BigInteger, nullable=True),
    Column("expires_at", BigInteger, nullable=True),
    Column("revoked", Boolean, nullable=False, default=False),
)


def add_months(timestamp: int, months: int) -> int:
    date = datetime.fromtimestamp(timestamp, timezone.utc)
    total = date.year * 12 + date.month - 1 + months
    year, month = divmod(total, 12)
    month += 1
    day = min(date.day, calendar.monthrange(year, month)[1])
    return int(date.replace(year=year, month=month, day=day).timestamp())


def signed_license(private_key: ec.EllipticCurvePrivateKey, row, issued_at: int) -> str:
    payload = (
        f"ZERXS-LICENSE-V1\n{row['id']}\n{row['plan']}\n{row['device']}\n"
        f"{row['activated_at']}\n{row['expires_at']}\n{issued_at}\n"
    ).encode("ascii")
    der = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(payload).decode("ascii") + "." + base64.b64encode(raw).decode("ascii")


class GenerateKeys(BaseModel):
    plan: Literal["monthly", "quarterly", "yearly"]
    quantity: int = Field(default=1, ge=1, le=100)


class DeleteAllKeys(BaseModel):
    confirm: Literal["APAGAR TODAS AS KEYS"]


class RateLimit:
    """Bounded per-process activation limiter; no keys or tokens are logged."""
    def __init__(self):
        self.entries = OrderedDict()
        self.lock = threading.Lock()

    def check(self, identity: str):
        now = time.monotonic()
        with self.lock:
            recent = self.entries.pop(identity, deque())
            while recent and recent[0] <= now - 60:
                recent.popleft()
            if len(recent) >= 20:
                self.entries[identity] = recent
                raise HTTPException(429, "rate_limited", headers={"Retry-After": "60"})
            recent.append(now)
            self.entries[identity] = recent
            while len(self.entries) > 10000:
                self.entries.popitem(last=False)


def create_app(settings: dict | None = None) -> FastAPI:
    config = dict(os.environ) if settings is None else dict(settings)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        database_url = config.get("DATABASE_URL", "")
        if database_url.startswith("postgres://"):
            database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)
        elif database_url.startswith("postgresql://"):
            database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)
        testing = config.get("LICENSE_TESTING") == "1"
        if not database_url or (not testing and not database_url.startswith("postgresql+psycopg://")):
            raise RuntimeError("Configure DATABASE_URL com um banco PostgreSQL persistente.")
        token = config.get("LICENSE_ADMIN_TOKEN", "")
        if len(token) < 32:
            raise RuntimeError("Configure LICENSE_ADMIN_TOKEN com pelo menos 32 caracteres.")
        try:
            der = base64.b64decode(config["LICENSE_PRIVATE_KEY_B64"], validate=True)
            private_key = serialization.load_der_private_key(der, password=None)
            if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
                raise ValueError("wrong key type")
        except Exception:
            raise RuntimeError("LICENSE_PRIVATE_KEY_B64 deve conter uma chave privada P-256 valida.") from None
        options = {"connect_args": {"check_same_thread": False, "timeout": 20}} if database_url.startswith("sqlite") else {}
        engine = create_engine(database_url, pool_pre_ping=True, **options)
        try:
            metadata.create_all(engine)
            application.state.engine = engine
            application.state.private_key = private_key
            application.state.admin_token = token
            application.state.limiter = RateLimit()
            yield
        finally:
            engine.dispose()

    application = FastAPI(title="Zerxs Licencas", version="1.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)

    @contextmanager
    def transaction():
        engine = application.state.engine
        if engine.dialect.name == "sqlite":
            # Used only in tests. Serialize writes just as a PostgreSQL row lock does.
            with engine.connect() as connection:
                connection.exec_driver_sql("BEGIN IMMEDIATE")
                try:
                    yield connection
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        else:
            with engine.begin() as connection:
                yield connection

    def admin(authorization: str | None = Header(default=None)):
        provided = authorization or ""
        expected = "Bearer " + application.state.admin_token
        if not hmac.compare_digest(provided.encode(), expected.encode()):
            raise HTTPException(401, "unauthorized")

    @application.get("/")
    def health():
        return {"service": "zerxs-licenses", "version": 1, "ready": True}

    @application.get("/v1/plans")
    def plans():
        return {"plans": [{"id": name, **value} for name, value in PLANS.items()]}

    @application.post("/v1/admin/keys", dependencies=[Depends(admin)])
    def generate(body: GenerateKeys):
        created = int(time.time())
        result = []
        with transaction() as connection:
            for _ in range(body.quantity):
                key = "ZERXS-" + secrets.token_hex(24).upper()
                key_id = uuid.uuid4().hex
                connection.execute(insert(keys).values(
                    id=key_id, key_hash=hashlib.sha256(key.encode("ascii")).hexdigest(),
                    hint=key[-4:], plan=body.plan, created_at=created, revoked=False,
                ))
                result.append({"id": key_id, "key": key, "plan": body.plan, **PLANS[body.plan]})
        return {"keys": result}

    @application.get("/v1/admin/keys", dependencies=[Depends(admin)])
    def list_keys():
        with application.state.engine.connect() as connection:
            rows = connection.execute(select(
                keys.c.id, keys.c.hint, keys.c.plan, keys.c.created_at, keys.c.activated_at,
                keys.c.expires_at, keys.c.revoked,
            ).order_by(keys.c.created_at.desc()).limit(1000)).mappings().all()
            return {"keys": [dict(row) for row in rows]}

    @application.post("/v1/admin/keys/delete-all", dependencies=[Depends(admin)])
    def delete_all_keys(body: DeleteAllKeys):
        # Removing the rows makes every former key invalid for new activations.
        # The table, server credentials and signing identity remain unchanged.
        with transaction() as connection:
            result = connection.execute(delete(keys))
            deleted = result.rowcount
        return {
            "deleted": deleted,
            "existing_sessions_note": "Sessoes ja liberadas e recibos offline emitidos continuam validos ate o vencimento; as keys apagadas nao permitem novas ativacoes.",
        }

    @application.post("/v1/admin/keys/{key_id}/revoke", dependencies=[Depends(admin)])
    def revoke(key_id: str):
        if not re.fullmatch(r"[a-f0-9]{32}", key_id):
            raise HTTPException(404, "key_not_found")
        with transaction() as connection:
            result = connection.execute(update(keys).where(keys.c.id == key_id).values(revoked=True))
            if not result.rowcount:
                raise HTTPException(404, "key_not_found")
        return {"revoked": True, "offline_note": "Existing offline receipts remain valid until their signed expiry."}

    @application.post("/v1/activate", response_class=PlainTextResponse)
    async def activate(request: Request):
        application.state.limiter.check(request.client.host if request.client else "unknown")
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            raise HTTPException(415, "invalid_content_type")
        content = bytearray()
        async for chunk in request.stream():
            content.extend(chunk)
            if len(content) > 1024:
                raise HTTPException(413, "request_too_large")
        try:
            fields = parse_qs(content.decode("ascii"), strict_parsing=True, max_num_fields=2)
            if set(fields) != {"key", "device"} or any(len(v) != 1 for v in fields.values()):
                raise ValueError("fields")
            key, device = fields["key"][0].strip().upper(), fields["device"][0]
            if not KEY_PATTERN.fullmatch(key) or not DEVICE_PATTERN.fullmatch(device):
                raise ValueError("format")
        except (ValueError, UnicodeError):
            raise HTTPException(400, "invalid_request") from None
        key_hash = hashlib.sha256(key.encode("ascii")).hexdigest()
        now = int(time.time())
        with transaction() as connection:
            row = connection.execute(select(keys).where(keys.c.key_hash == key_hash).with_for_update()).mappings().first()
            if row is None:
                raise HTTPException(401, "invalid_key")
            if row["revoked"]:
                raise HTTPException(403, "key_revoked_or_bound")
            if row["device"] is not None and row["device"] != device:
                raise HTTPException(403, "key_revoked_or_bound")
            if row["device"] is None:
                # The subscription begins only on first activation, never on key generation.
                values = {"device": device, "activated_at": now, "expires_at": add_months(now, PLANS[row["plan"]]["months"])}
                connection.execute(update(keys).where(keys.c.id == row["id"]).values(**values))
                row = {**row, **values}
            if now >= row["expires_at"]:
                raise HTTPException(410, "expired_key")
            receipt = signed_license(application.state.private_key, row, now)
        return PlainTextResponse(receipt, headers={"Cache-Control": "no-store"})

    return application


app = create_app()
