import json
from urllib.parse import quote

import httpx


class PanelError(Exception):
    pass


class Panel:
    def __init__(self, url, token, transport=None):
        self.http = httpx.AsyncClient(
            base_url=url.rstrip("/") + "/panel/api/",
            timeout=15,
            transport=transport,
            headers={"Authorization": "Bearer " + token},
            trust_env=False,
        )

    async def call(self, path, method="GET", **kwargs):
        try:
            response = await self.http.request(method, path, **kwargs)
            response.raise_for_status()
            body = response.json()
            if isinstance(body, dict) and body.get("success") is True:
                return body.get("obj")
        except (ValueError, httpx.HTTPError, AttributeError, TypeError):
            pass
        raise PanelError(path.split("/")[0])

    async def client(self, email):
        record = await self.call("clients/get", params={"email": email})
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("client"), dict)
            or record["client"].get("email") != email
            or not record["client"].get("subId")
        ):
            raise PanelError("client")
        return record

    async def inbounds_info(self):
        raw = await self.call("inbounds/list")
        if not isinstance(raw, list):
            raise PanelError("inbounds")
        return [
            {
                "id": x["id"],
                "remark": x.get("remark") or str(x["id"]),
                "enable": x.get("enable", True) is not False,
                "port": x.get("port"),
                "protocol": x.get("protocol") or "",
                "nodeId": x.get("nodeId"),
            }
            for x in raw
            if isinstance(x, dict) and "id" in x
        ]

    async def inbounds(self):
        return {x["id"]: x["remark"] for x in await self.inbounds_info()}

    async def clients_summary(self):
        """Return deduplicated list of existing 3x-ui clients parsed from inbounds/list."""
        raw = await self.call("inbounds/list")
        if not isinstance(raw, list):
            raise PanelError("inbounds")
        found: dict[str, dict] = {}
        for ib in raw:
            if not isinstance(ib, dict):
                continue
            settings = ib.get("settings")
            if isinstance(settings, str):
                try:
                    settings = json.loads(settings)
                except ValueError:
                    settings = {}
            if not isinstance(settings, dict):
                settings = {}
            for client in settings.get("clients") or []:
                if not isinstance(client, dict):
                    continue
                email = str(client.get("email") or "").strip()
                if not email:
                    continue
                entry = found.setdefault(
                    email, {"email": email, "enable": False, "inbounds": 0, "tgId": ""}
                )
                entry["inbounds"] += 1
                if client.get("enable", True) is not False:
                    entry["enable"] = True
                raw_tg = client.get("tgId")
                if raw_tg and str(raw_tg).strip() not in ("", "0"):
                    entry["tgId"] = str(raw_tg).strip()
        return sorted(found.values(), key=lambda x: x["email"].casefold())

    async def traffic(self, email):
        if not email or email in (".", ".."):
            raise PanelError("traffic")
        return await self.call("clients/traffic/" + quote(email, safe=""))

    async def online_clients(self) -> set[str]:
        """Return casefolded emails of clients currently connected to Xray."""
        raw = await self.call("clients/onlines", "POST")
        if raw is None:
            return set()
        if not isinstance(raw, list):
            raise PanelError("clients")
        return {str(e).strip().casefold() for e in raw if isinstance(e, str) and e.strip()}

    async def sally_data(self) -> dict:
        """Fetch live Sally auto-select & per-client autoJson state from 3x-ui."""
        raw = await self.call("sub-balancers/sally/data", "GET")
        if not isinstance(raw, dict):
            raise PanelError("sub-balancers")
        people = raw.get("people") or []
        id_to_email: dict[int, str] = {}
        for person in people:
            if isinstance(person, dict) and isinstance(person.get("id"), int):
                email = str(person.get("email") or "").strip()
                if email:
                    id_to_email[person["id"]] = email.casefold()
        auto_by_id = raw.get("autoJsonByClient") or {}
        auto_by_email: dict[str, bool] = {}
        if isinstance(auto_by_id, dict):
            for cid_raw, enabled in auto_by_id.items():
                try:
                    cid = int(cid_raw)
                except (TypeError, ValueError):
                    continue
                email_key = id_to_email.get(cid)
                if email_key:
                    auto_by_email[email_key] = bool(enabled)
        profiles_by_email: dict[str, list[str]] = {}
        profile_ids_by_email: dict[str, set[int]] = {}
        profiles_list: list[dict] = []
        for prof in raw.get("profiles") or []:
            if not isinstance(prof, dict) or not isinstance(prof.get("id"), int):
                continue
            pid = prof["id"]
            remark = str(prof.get("remark") or f"#{pid}").strip()
            enabled = bool(prof.get("enabled", True))
            client_ids = [c for c in (prof.get("clients") or []) if isinstance(c, int)]
            profiles_list.append(
                {"id": pid, "remark": remark, "enabled": enabled, "clients": client_ids}
            )
            for cid in client_ids:
                email_key = id_to_email.get(cid)
                if email_key:
                    profile_ids_by_email.setdefault(email_key, set()).add(pid)
                    if enabled:
                        profiles_by_email.setdefault(email_key, []).append(remark)
        return {
            "auto_json_by_email": auto_by_email,
            "profiles_by_email": profiles_by_email,
            "profile_ids_by_email": profile_ids_by_email,
            "profiles": profiles_list,
        }

    async def assign_sally(
        self,
        email: str,
        *,
        add: list[int] | None = None,
        remove: list[int] | None = None,
        auto_json: bool | None = None,
    ) -> None:
        """Assign/unassign Sally auto-select profiles and/or toggle autoJson in 3x-ui."""
        if not email or email in (".", ".."):
            raise PanelError("sub-balancers")
        payload: dict = {"email": email}
        if add:
            payload["add"] = list(add)
        if remove:
            payload["remove"] = list(remove)
        if auto_json is not None:
            payload["autoJson"] = bool(auto_json)
        if len(payload) == 1:
            return
        await self.call("sub-balancers/sally/assign", "POST", json=payload)

    async def set_sally_auto_json(self, email: str, enabled: bool) -> None:
        """Toggle per-client autoJson in 3x-ui without touching profile assignments."""
        await self.assign_sally(email, auto_json=bool(enabled))
