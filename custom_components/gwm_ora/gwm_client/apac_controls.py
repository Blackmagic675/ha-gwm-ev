"""Explicit APAC control payloads based on the previously tested integration."""

from __future__ import annotations

import re
from collections.abc import Mapping
from copy import deepcopy
from types import MappingProxyType

from .models import VehicleIdentifier

_ACTIONS: Mapping[str, tuple[str, dict[str, object]]] = MappingProxyType({
    "tailgate_open": ("0x09", {"switchOrder": "1", "operationTime": "0"}),
    "tailgate_close": ("0x09", {"switchOrder": "2", "operationTime": "0"}),
    "charge_now": ("0x01", {"switchOrder": "1"}),
    "charge_off": ("0x01", {"switchOrder": "2"}),
    "steering_wheel_heating": ("0x19", {"operationTime": "15", "switchOrder": "1"}),
    "steering_wheel_heatless": ("0x19", {"operationTime": "0", "switchOrder": "2"}),
    "lock": ("0x05", {"operationTime": "0", "switchOrder": "2"}),
    "unlock": ("0x05", {"operationTime": "0", "switchOrder": "1"}),
    "close_windows": ("0x08", {"switchOrder": "2", "window": {"leftFront": "0", "leftBack": "0", "rightFront": "0", "rightBack": "0", "skyLight": ""}}),
    "horn": ("0x06", {"search": {"whistle": "1", "flashing": "0"}}),
    "flash_lights": ("0x06", {"search": {"whistle": "0", "flashing": "1"}}),
    "horn_and_lights": ("0x06", {"search": {"whistle": "1", "flashing": "1"}}),
    "sunroof_close": ("0x08", {"window": {"skyLight": 0}}),
    "defrost_front_start": ("0x0B", {"defrost": {"defrostFront": 1, "operationTime": "15", "switchOrder": "1"}}),
    "defrost_front_stop": ("0x0B", {"defrost": {"defrostFront": 0, "operationTime": "0", "switchOrder": "2"}}),
    "defrost_back_start": ("0x0B", {"defrost": {"switchOrder": "1", "operationTime": "15", "defrostBack": "1"}}),
    "defrost_back_stop": ("0x0B", {"defrost": {"switchOrder": "2", "defrostBack": "1"}}),
    "cabin_clean": ("0x11", {"operationTime": "60", "switchOrder": "1"}),
    "remote_start": ("0x04", {"airConditioner": {"operationTime": "15", "switchOrder": "1", "temperature": "22"}}),
    "remote_stop": ("0x04", {"airConditioner": {"operationTime": "0", "switchOrder": "2"}}),
})
_SEAT_ACTIONS = frozenset({
    "seat_heating_start", "seat_heating_stop", "seat_heating_start_passenger", "seat_heating_stop_passenger",
    "seat_ventilation_start", "seat_ventilation_stop", "seat_ventilation_start_passenger", "seat_ventilation_stop_passenger",
} | {f"seat_{kind}{passenger}_level_{level}" for kind in ("heating", "ventilation") for passenger in ("", "_passenger") for level in (1, 2, 3)})


def control_remote_type(action: str) -> str:
    """Return the instruction family used by an allowlisted APAC action."""
    if not isinstance(action, str) or action not in _ACTIONS and action not in _SEAT_ACTIONS:
        raise ValueError("apac_control_invalid")
    return "0x0A" if action in _SEAT_ACTIONS else _ACTIONS[action][0]


def control_payload(
    identifier: VehicleIdentifier, action: str, *, security_password_hash: str, sequence_number: str,
    driver_right: bool | None = None,
) -> dict[str, object]:
    """Construct only previously implemented APAC T5 control payloads."""
    if (
        type(identifier) is not VehicleIdentifier
        or not isinstance(action, str)
        or action not in _ACTIONS and action not in _SEAT_ACTIONS
        or action in _SEAT_ACTIONS and type(driver_right) is not bool
        or not isinstance(security_password_hash, str)
        or re.fullmatch(r"[0-9a-f]{32}", security_password_hash) is None
        or not isinstance(sequence_number, str)
        or re.fullmatch(r"[0-9a-f]{32}1234", sequence_number) is None
    ):
        raise ValueError("apac_control_invalid")
    instruction, parameters = control_instructions(action, driver_right=driver_right)
    return {
        "instructions": {instruction: parameters},
        "remoteType": "0",
        "securityPassword": security_password_hash,
        "seqNo": sequence_number,
        "type": 2,
        "vin": identifier.value,
    }


# ANZ/EU T5 actions that differ from the APAC contract. The overseas app uses
# seconds for defrost run time (see the validated front-defroster command).
_OVERSEAS_OVERRIDES: Mapping[str, tuple[str, dict[str, object]]] = MappingProxyType({
    "defrost_back_start": ("0x0B", {"defrost": {"defrostBack": 1, "operationTime": "900", "switchOrder": "1"}}),
    "defrost_back_stop": ("0x0B", {"defrost": {"defrostBack": 0, "operationTime": "0", "switchOrder": "1"}}),
})
OVERSEAS_CONTROL_ACTIONS: frozenset[str] = frozenset(
    (set(_ACTIONS) | _SEAT_ACTIONS)
    - {"lock", "unlock", "close_windows", "defrost_front_start", "defrost_front_stop", "cabin_clean"}
)


# Run-time choices offered by the official ANZ app, in minutes.
REMOTE_START_RUN_MINUTES: tuple[int, ...] = (10, 15, 20, 25, 30)
COMFORT_RUN_MINUTES_RANGE: tuple[int, int] = (1, 30)
REAR_DEFROST_MAX_MINUTES = 15
OVERSEAS_TIMED_ACTIONS: frozenset[str] = frozenset({"remote_start", "steering_wheel_heating", "defrost_back_start"})


def valid_run_minutes(action: str, run_minutes: int | None) -> bool:
    """Return whether a run time is allowed for one timed action."""
    if run_minutes is None:
        return True
    if type(run_minutes) is not int or action not in OVERSEAS_TIMED_ACTIONS:
        return False
    if action == "remote_start":
        return run_minutes in REMOTE_START_RUN_MINUTES
    low, high = COMFORT_RUN_MINUTES_RANGE
    if action == "defrost_back_start":
        high = REAR_DEFROST_MAX_MINUTES
    return low <= run_minutes <= high


def overseas_control_instructions(
    action: str, *, driver_right: bool | None = None, run_minutes: int | None = None,
) -> tuple[str, dict[str, object]]:
    """Return the T5 instruction for an extended ANZ/EU control."""
    if not isinstance(action, str) or action not in OVERSEAS_CONTROL_ACTIONS or not valid_run_minutes(action, run_minutes):
        raise ValueError("overseas_control_invalid")
    if action in _OVERSEAS_OVERRIDES:
        instruction, parameters = _OVERSEAS_OVERRIDES[action]
        parameters = deepcopy(parameters)
    else:
        instruction, parameters = control_instructions(action, driver_right=driver_right)
    if run_minutes is not None:
        if action == "remote_start":
            parameters["airConditioner"]["operationTime"] = str(run_minutes)
        elif action == "steering_wheel_heating":
            parameters["operationTime"] = str(run_minutes)
        elif action == "defrost_back_start":
            # Overseas defrost run times are sent in seconds.
            parameters["defrost"]["operationTime"] = str(run_minutes * 60)
    return instruction, parameters


def control_instructions(action: str, *, driver_right: bool | None = None) -> tuple[str, dict[str, object]]:
    """Return one allowlisted T5 instruction family and its parameters."""
    if (
        not isinstance(action, str)
        or action not in _ACTIONS and action not in _SEAT_ACTIONS
        or action in _SEAT_ACTIONS and type(driver_right) is not bool
    ):
        raise ValueError("apac_control_invalid")
    parameters: dict[str, object]
    if action in _SEAT_ACTIONS:
        stopping = "stop" in action
        seat = {"operationMode": "1" if action.startswith("seat_heating_") else "2", "switchOrder": "2" if stopping else "1", "operationTime": "0" if stopping else "5"}
        if stopping:
            seat.update({"leftFront": "0", "rightFront": "0", "leftBack": "0", "rightBack": "0"})
        else:
            passenger = "passenger" in action
            right = driver_right != passenger
            seat["rightFront" if right else "leftFront"] = action[-1] if "_level_" in action else "3"
        return "0x0A", {"seat": seat}
    instruction, parameters = _ACTIONS[action]
    return instruction, deepcopy(parameters)


def validate_control_payload(body: object, identifier: str) -> None:
    """Reject all payloads other than the explicitly supported controls."""
    try:
        if type(body) is not dict:
            raise ValueError
        vehicle = VehicleIdentifier(identifier)
        if not any(
            body == control_payload(vehicle, action, security_password_hash=body["securityPassword"], sequence_number=body["seqNo"])
            for action in _ACTIONS
        ) and not any(
            body == control_payload(vehicle, action, security_password_hash=body["securityPassword"], sequence_number=body["seqNo"], driver_right=right)
            for action in _SEAT_ACTIONS for right in (False, True)
        ):
            raise ValueError
    except (TypeError, ValueError, KeyError):
        raise ValueError("apac_control_invalid") from None
