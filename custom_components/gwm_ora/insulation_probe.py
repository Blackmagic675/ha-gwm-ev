"""Read-only ANZ probe for the battery-insulation switch status (fork-only diagnostic).

Asks GWM's Australian gateways for the "vehicle switch status" document that
the China app uses for Charging Insulation (``insertGunKeepWarm``) and Active
Insulation (``activeKeepWarm``). Every request is a GET: nothing is enrolled,
written or sent to the vehicle. Results are returned to the caller and logged
with the VIN and tokens removed.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .gwm_client._protocol import _Deadline, _TransportRequest
from .gwm_client.eu_identity import EuBootstrapMaterial, create_eu_bootstrap_ssl_context
from .gwm_client.regions import GatewayRole

_LOGGER = logging.getLogger(__name__)
_RESOURCES = Path(__file__).parent / "resources"
_H5 = "https://aus-h5-gateway.gwmcloud.com/app-api/api/"
_APP = "https://aus-app-gateway.gwmcloud.com/app-api/api/"
_COMMON = "https://aus-app-gateway-common.gwmcloud.com/app-api/api/"
_SWITCH_STATUS = "vehicle/switch/status"
_BODY_PREVIEW = 600


def _bootstrap_context():
    material = EuBootstrapMaterial(
        certificate_data=(_RESOURCES / "gwm_general.cer").read_bytes(),
        transformed_private_key_data=(_RESOURCES / "gwm_general.key").read_bytes(),
        ca_bundle=(_RESOURCES / "gwm_root.pem").read_bytes(),
    )
    return create_eu_bootstrap_ssl_context(material, now=datetime.now(UTC))


def _redact(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "<redacted>")
    return re.sub(r"[A-HJ-NPR-Z0-9]{17}", "<vin>", text)


async def async_probe_insulation(client: Any, vin_encoded: str, vin_display: str) -> list[dict[str, Any]]:
    """Run each read-only probe once and describe what GWM answered."""

    session = client._session
    if session is None:
        return [{"probe": "session", "result": "not signed in"}]
    secrets = [session.access_token, vin_encoded, vin_display]
    profile = client._protocol.gateway(GatewayRole.APP_V1).signing_profile
    try:
        bootstrap = await asyncio.get_running_loop().run_in_executor(None, _bootstrap_context)
        bootstrap_error = None
    except Exception as error:  # noqa: BLE001 - diagnostic only
        bootstrap, bootstrap_error = None, f"{type(error).__name__}: {error}"

    probes: list[tuple[str, str, str]] = [
        ("h5 v1 switch status", _H5 + "v1.0/" + _SWITCH_STATUS, "session"),
        ("h5 v2 switch status", _H5 + "v2.0/" + _SWITCH_STATUS, "session"),
        ("h5 v3 switch status", _H5 + "v3.0/" + _SWITCH_STATUS, "session"),
        ("app v1 switch status (default TLS)", _APP + "v1.0/" + _SWITCH_STATUS, "session"),
        ("app v3 switch status (default TLS)", _APP + "v3.0/" + _SWITCH_STATUS, "session"),
        ("app v3 switch status (generic cert)", _APP + "v3.0/" + _SWITCH_STATUS, "bootstrap"),
        ("common gateway handshake (generic cert)", _COMMON + "v1.0/appAuth/applyCertificate", "bootstrap"),
    ]
    results: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    for name, base_url, tls in probes:
        entry: dict[str, Any] = {"probe": name}
        if tls == "bootstrap" and bootstrap is None:
            entry["result"] = f"generic certificate unavailable: {bootstrap_error}"
            results.append(entry)
            continue
        try:
            url = base_url + ("?vin=" + vin_encoded if _SWITCH_STATUS in base_url else "")
            signed = client._sign_vehicle_read_request(profile, "GET", url)
            headers = {**client._authenticated_headers(session), "Accept": "application/json", **signed.headers}
            request = _TransportRequest(
                operation="insulation_probe",
                method="GET",
                url=signed.url,
                headers=headers,
                ssl_context=bootstrap if tls == "bootstrap" else session.app_ssl_context,
            )
            async with client._request_lock:
                response = await client._transport.execute(
                    request, deadline=_Deadline(loop.time() + 20), connect_timeout=10.0, read_timeout=10.0
                )
            body = response.body[:_BODY_PREVIEW].decode("utf-8", errors="replace")
            entry["status"] = response.status
            entry["body"] = _redact(body, secrets)
            entry["mentions_insulation"] = "KeepWarm" in response.body.decode("utf-8", errors="replace")
        except Exception as error:  # noqa: BLE001 - diagnostic only
            entry["result"] = _redact(f"{type(error).__name__}: {error}", secrets)
            cause = error.__cause__ or error.__context__
            if cause is not None:
                entry["cause"] = _redact(f"{type(cause).__name__}: {cause}", secrets)
        results.append(entry)
        _LOGGER.warning("GWM insulation probe: %s", entry)
    return results
