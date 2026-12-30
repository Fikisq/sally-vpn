import hashlib
import json
import logging
import re
import secrets
import time

from sqlalchemy import text

from .db import audit
from .panel import PanelError

log = logging.getLogger(__name__)


class Denied(Exception):
    pass


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def identity(client):
    return digest(client["subId"])


def safe_tg_id(value):
    """Parse 3x-ui tgId defensively; returns None if non-numeric/malformed."""
    if value in (None, "", 0, "0"):
        return 0
    if isinstance(value, bool):
        return None
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def origin(client):
    """Stable record marker independent of a subscription link rotation."""
    record_id = client.get("id")
    if not record_id:
        return None
    return digest(json.dumps([client["email"], record_id, client.get("createdAt")]))


class RequestHandled(Denied):
    pass


async def _finish_join_request(conn, uid, state, email=None, mode=None):
    result = await conn.execute(
        text(
            "UPDATE join_requests SET state=:state, updated_at=:now "
            "WHERE uid=:uid AND state='pending'"
        ),
        {"uid": uid, "state": state, "now": int(time.time())},
    )
    if result.rowcount != 1:
        raise RequestHandled()
    event = f"join_request.approved.{mode} {uid} {email}" if email else f"join_request.denied {uid}"
    await audit(conn, event)


async def deny_join_request(db, uid):
    async with db.subscription_lock(uid), db.write() as conn:
        if await conn.scalar(text("SELECT 1 FROM users WHERE uid=:uid"), {"uid": uid}):
            raise RequestHandled()
        await _finish_join_request(conn, uid, "denied")


async def _reserve_approval(
    db, panel, uid, username, email, settings, *, replace_pending_bind=False
):
    payload = {}
    fingerprint = None
    if email is not None:
        if not email:
            raise ValueError()
        fingerprint = identity((await panel.client(email))["client"])
    else:
        if not settings.inbounds:
            raise ValueError("inbounds")
        email = "tg-" + secrets.token_hex(12)
        payload = {
            "client": {
                "email": email,
                "tgId": uid,
                "totalGB": settings.gb * 1024**3,
                "limitIp": settings.ips,
                "enable": True,
                "expiryTime": (int(time.time()) + settings.days * 86400) * 1000 if settings.days else 0,
            },
            "inboundIds": settings.inbounds,
        }
    approval_id = secrets.token_hex(24)
    async with db.write() as conn:
        if await conn.scalar(
            text("SELECT 1 FROM users WHERE uid=:uid OR email=:email"),
            {"uid": uid, "email": email},
        ):
            raise Denied()
        if replace_pending_bind:
            await conn.execute(
                text(
                    "DELETE FROM invites WHERE uid=:uid AND state='pending' "
                    "AND identity IS NOT NULL"
                ),
                {"uid": uid},
            )
        await conn.execute(
            text(
                "INSERT INTO invites(hash,username,email,identity,uid,state,payload) "
                "VALUES(:h,:u,:e,:i,:uid,'pending',:payload)"
            ),
            {
                "h": approval_id,
                "u": username,
                "e": email,
                "i": fingerprint,
                "uid": uid,
                "payload": json.dumps(payload),
            },
        )
        await audit(conn, "invite")
    return approval_id, email, fingerprint, payload


async def approve_invite(db, panel, uid, username, email=None, *, join_request=False):
    """Apply or resume the owner's approval for this Telegram account."""
    username = username.removeprefix("@").strip().lower()
    if not re.fullmatch("[a-z0-9_]{5,32}", username):
        raise ValueError()
    email = email.strip() if email is not None else None
    mode = "new" if email is None else "bind"
    async with db.subscription_lock(uid):
        if join_request and not await db.rows(
            "SELECT 1 FROM join_requests WHERE uid=:uid AND state='pending'", uid=uid
        ):
            raise RequestHandled()
        settings = await db.settings()
        rows = await db.rows("SELECT * FROM invites WHERE uid=:uid", uid=uid)
        fresh = not rows
        if rows:
            row = rows[0]
            if row["state"] == "done":
                if row["username"] != username or (
                    (email is None and row["identity"] is not None)
                    or (email is not None and (not row["identity"] or row["email"] != email))
                ):
                    raise Denied()
                client = (await account(db, panel, uid))["client"]
                if client["email"] != row["email"]:
                    raise Denied()
                if join_request:
                    async with db.write() as conn:
                        await _finish_join_request(conn, uid, "approved", client["email"], mode)
                return client
            if row["state"] != "pending":
                raise Denied()
            if row["identity"] is None:
                # Pending new-client creation: keep the reserved tg-* email to avoid orphans,
                # while allowing retries if the user changed their Telegram @username.
                if email is not None:
                    raise Denied()
                approval_id, email, fingerprint = row["hash"], row["email"], row["identity"]
                payload = json.loads(row["payload"] or "{}")
            elif email is None or row["email"] != email or row["username"] != username:
                # Pending bind never created a client in 3x-ui; safe to replace.
                approval_id, email, fingerprint, payload = await _reserve_approval(
                    db, panel, uid, username, email, settings, replace_pending_bind=True
                )
                fresh = True
            else:
                approval_id, email, fingerprint = row["hash"], row["email"], row["identity"]
                payload = json.loads(row["payload"] or "{}")
        else:
            approval_id, email, fingerprint, payload = await _reserve_approval(
                db, panel, uid, username, email, settings
            )
        client = await _complete_approval(
            db,
            panel,
            uid,
            username,
            approval_id,
            email,
            fingerprint,
            payload,
            fresh=fresh,
            request_mode=mode if join_request else None,
        )
        await _apply_default_sally(panel, email, payload, settings)
        return client


async def _complete_approval(
    db, panel, uid, username, approval_id, email, expected_identity, payload, *, fresh, request_mode
):
    if fresh and payload:
        await _create_client(panel, email, payload)
    try:
        record = await panel.client(email)
    except PanelError:
        if fresh or not payload:
            raise
        # A manual retry uses the same unique 3x-ui email and original payload.
        await _create_client(panel, email, payload)
        record = await panel.client(email)
    client = record["client"]
    fingerprint = identity(client)
    tg_id = safe_tg_id(client.get("tgId"))
    if client["email"] != email or (expected_identity and expected_identity != fingerprint):
        raise Denied()
    if tg_id not in (0, uid):
        raise Denied()
    if payload and (set(record.get("inboundIds") or []) != set(payload["inboundIds"]) or tg_id != uid):
        raise PanelError("partial")
    async with db.write() as conn:
        if await conn.scalar(
            text("SELECT 1 FROM users WHERE uid=:uid OR identity=:i OR email=:e"),
            {"uid": uid, "i": fingerprint, "e": email},
        ):
            raise Denied()
        result = await conn.execute(
            text("UPDATE invites SET state='done', username=:name WHERE hash=:h AND state='pending'"),
            {"h": approval_id, "name": username},
        )
        if result.rowcount != 1:
            raise Denied()
        await conn.execute(
            text(
                "INSERT INTO users(uid,username,email,identity,bot_origin) VALUES(:uid,:name,:email,:i,:origin)"
            ),
            {
                "uid": uid,
                "name": username,
                "email": email,
                "i": fingerprint,
                "origin": origin(client) if payload else None,
            },
        )
        if request_mode:
            await _finish_join_request(conn, uid, "approved", email, request_mode)
        await audit(conn, "activated")
    return client


async def _create_client(panel, email, payload):
    try:
        await panel.call("clients/add", "POST", json=payload)
    except PanelError as exc:
        log.debug("Panel clients/add failed for %s (reconciling): %s", email, exc)


async def _apply_default_sally(panel, email, payload, settings):
    # Apply default Sally auto-select profiles and Auto-JSON for newly created clients.
    if (
        payload
        and (settings.sally_profiles or settings.sally_auto_json)
        and hasattr(panel, "assign_sally")
    ):
        try:
            add_ids: list[int] = []
            if settings.sally_profiles and hasattr(panel, "sally_data"):
                sdata = await panel.sally_data()
                valid_ids = {
                    p["id"] for p in (sdata.get("profiles") or []) if isinstance(p, dict)
                }
                add_ids = [pid for pid in settings.sally_profiles if pid in valid_ids]
            auto_val = True if settings.sally_auto_json else None
            if add_ids or auto_val is not None:
                await panel.assign_sally(email, add=add_ids or None, auto_json=auto_val)
        except PanelError as exc:
            log.debug("Default Sally assignment skipped for %s: %s", email, exc)


async def reconcile_subscription_rotation(db, row, client):
    """Accept an updated identity only if it matches this user's saved rotation."""
    uid, email = row["uid"], row["email"]
    if client["email"] != email or safe_tg_id(client.get("tgId")) not in (0, uid):
        return False
    observed = identity(client)
    if observed == row["identity"]:
        return True
    async with db.write() as c:
        current = await c.scalar(
            text("SELECT identity FROM users WHERE uid=:uid AND email=:email"),
            {"uid": uid, "email": email},
        )
        if current == observed:
            return True
        pending = (
            await c.execute(text("SELECT * FROM subscription_rotations WHERE uid=:uid"), {"uid": uid})
        ).mappings().first()
        panel_origin = origin(client)
        if (
            not pending
            or pending["email"] != email
            or pending["old_identity"] != current
            or pending["new_sub_id"] != client["subId"]
            or pending["panel_origin"] != panel_origin
        ):
            return False
        if await c.scalar(
            text("SELECT 1 FROM users WHERE uid!=:uid AND identity=:new"),
            {"uid": uid, "new": observed},
        ):
            return False
        await c.execute(
            text(
                "UPDATE users SET identity=:new, "
                "bot_origin=CASE WHEN bot_origin=:origin THEN bot_origin ELSE NULL END WHERE uid=:uid"
            ),
            {"uid": uid, "new": observed, "origin": panel_origin},
        )
        await c.execute(text("DELETE FROM subscription_rotations WHERE uid=:uid"), {"uid": uid})
        await audit(c, f"user.rotate {uid}")
    return True


async def account(db, panel, uid):
    rows = await db.rows("SELECT * FROM users WHERE uid=:uid", uid=uid)
    if not rows:
        raise Denied()
    row = rows[0]
    record = await panel.client(row["email"])
    client = record["client"]
    if client.get("enable") is False or not await reconcile_subscription_rotation(db, row, client):
        raise Denied()
    return record
