"""Windows Event Log XML parsing for defensive endpoint monitoring."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as element_tree
from typing import Any

from .validation import ValidationError, clean_text, event_time


_DATA_ALLOWLIST = {
    "authenticationpackagename", "logonprocessname", "logontype", "privilegelist",
    "processid", "processname", "newprocessid", "newprocessname", "status", "substatus",
    "subjectusersid", "targetusersid", "targetservername", "workstationname",
    "authenticationpackage", "failurecode", "ticketencryptiontype", "ticketoptions",
}
_ACCOUNT_FIELDS = ("TargetUserName", "SubjectUserName", "AccountName", "UserName")
_ADDRESS_FIELDS = ("IpAddress", "ClientAddress", "SourceAddress")
_EVENT_CLASSIFICATION = {
    4624: ("auth_success", "success", "INFO"),
    4625: ("auth_failure", "failure", "MEDIUM"),
    4672: ("privilege_change", "success", "HIGH"),
    1102: ("audit_log_cleared", "success", "HIGH"),
    4720: ("identity_created", "success", "HIGH"),
    4728: ("privilege_change", "success", "HIGH"),
    4732: ("privilege_change", "success", "HIGH"),
    4756: ("privilege_change", "success", "HIGH"),
}


def parse_windows_event_xml(xml_text: str, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Parse one bounded Windows Event XML record and retain selected metadata only."""
    if not isinstance(xml_text, str):
        raise ValidationError("Windows event input must be XML text")
    xml_text = xml_text.lstrip("\ufeff")
    try:
        encoded = xml_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as error:
        raise ValidationError("Windows event XML must contain valid Unicode") from error
    if len(encoded) > 16_384:
        raise ValidationError("Windows event XML exceeds the supported size")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml_text, re.IGNORECASE):
        raise ValidationError("Windows event XML declarations are not supported")
    try:
        root = element_tree.fromstring(xml_text)
    except element_tree.ParseError as error:
        raise ValidationError("Windows event XML is malformed") from error
    if _local_name(root.tag) != "Event":
        raise ValidationError("Windows event XML root must be Event")
    _validate_tree_bounds(root)
    system = _single_child(root, "System", required=True)
    assert system is not None
    event_id = _integer_child(system, "EventID", 1, 65_535, required=True)
    record_id = _integer_child(system, "EventRecordID", 0, 2**64 - 1, required=False)
    level = _integer_child(system, "Level", 0, 255, required=False)
    time_node = _single_child(system, "TimeCreated", required=True)
    assert time_node is not None
    occurred_at = event_time(time_node.attrib.get("SystemTime"))
    provider_node = _single_child(system, "Provider", required=False)
    computer_node = _single_child(system, "Computer", required=False)
    provider = _optional_text(provider_node.attrib.get("Name") if provider_node is not None else None,
                              "Provider.Name", 128)
    computer = _optional_text(computer_node.text if computer_node is not None else None,
                              "Computer", 253)
    event_data = _single_child(root, "EventData", required=False)
    named_values = _read_event_data(event_data)
    actor = _first_value(named_values, _ACCOUNT_FIELDS)
    address_value = _first_value(named_values, _ADDRESS_FIELDS)
    source_ip = _parse_address(address_value)
    event_type, outcome, severity = _EVENT_CLASSIFICATION.get(
        event_id, ("windows_event", "unknown", _level_severity(level))
    )
    attributes = {
        "platform": "windows",
        "provider": provider,
        "computer": computer,
        "event_id": event_id,
        "record_id": record_id,
        "level": level,
        "log_channel": _channel(root),
        "logon_type": _value_by_name(named_values, "LogonType"),
        "workstation": _value_by_name(named_values, "WorkstationName"),
        "status": _value_by_name(named_values, "Status"),
        "substatus": _value_by_name(named_values, "SubStatus"),
        "subject_sid": _value_by_name(named_values, "SubjectUserSid"),
        "target_sid": _value_by_name(named_values, "TargetUserSid"),
        "process_id": _value_by_name(named_values, "ProcessId"),
        "process_name": _value_by_name(named_values, "NewProcessName")
        or _value_by_name(named_values, "ProcessName"),
        "authentication_package": _value_by_name(named_values, "AuthenticationPackageName")
        or _value_by_name(named_values, "AuthenticationPackage"),
        "logon_process": _value_by_name(named_values, "LogonProcessName"),
        "privilege_list": _value_by_name(named_values, "PrivilegeList"),
        "data_fields": _safe_data_fields(named_values),
    }
    return {
        "source_id": source_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "severity": severity,
        "actor": actor[:128] if actor else None,
        "source_ip": source_ip,
        "destination_ip": None,
        "outcome": outcome,
        "country": None,
        "attributes": attributes,
    }


def looks_like_windows_event_xml(value: str) -> bool:
    """Recognize an Event XML document without parsing untrusted content twice."""
    if not isinstance(value, str) or len(value) > 16_384:
        return False
    normalized = value.lstrip("\ufeff")
    return bool(re.match(r"\s*(?:<\?xml[^>]*>\s*)?<(?:(?:[A-Za-z_][\w.-]*):)?Event(?:\s|>)", normalized))


def _read_event_data(node: element_tree.Element | None) -> dict[str, str]:
    if node is None:
        return {}
    result: dict[str, str] = {}
    for child in list(node):
        if _local_name(child.tag) != "Data":
            continue
        name = child.attrib.get("Name")
        if name is None:
            continue
        safe_name = clean_text(name, "EventData.Name", 128, 1)
        key = safe_name.casefold()
        if key in result:
            raise ValidationError("Windows event XML contains duplicate EventData names")
        if child.find("*") is not None:
            raise ValidationError("Windows event Data values must be plain text")
        text = child.text or ""
        if len(text) > 2_048:
            raise ValidationError("Windows event Data value exceeds its supported length")
        result[key] = clean_text(text, f"EventData.{safe_name}", 2_048, 0)
    if len(result) > 64:
        raise ValidationError("Windows event contains too many EventData fields")
    return result


def _safe_data_fields(values: dict[str, str]) -> dict[str, str]:
    selected = {}
    for name, value in values.items():
        if name not in _DATA_ALLOWLIST or not value or value == "-":
            continue
        selected[name[:128]] = value[:512]
    return selected


def _parse_address(value: str | None) -> str | None:
    if not value or value == "-":
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        if re.fullmatch(r"\d+(?:\.\d+){3}", value) or ":" in value:
            raise ValidationError("Windows event source address is malformed") from error
        return None


def _first_value(values: dict[str, str], names: tuple[str, ...]) -> str | None:
    for name in names:
        value = values.get(name.casefold())
        if value and value != "-":
            return value
    return None


def _value_by_name(values: dict[str, str], name: str) -> str | None:
    value = values.get(name.casefold())
    return value if value and value != "-" else None


def _level_severity(level: int | None) -> str:
    return {0: "INFO", 1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "INFO"}.get(level, "INFO")


def _integer_child(parent: element_tree.Element, name: str, minimum: int, maximum: int,
                   required: bool) -> int | None:
    node = _single_child(parent, name, required)
    if node is None or node.text is None:
        if required:
            raise ValidationError(f"Windows event {name} is required")
        return None
    try:
        value = int(node.text)
    except ValueError as error:
        raise ValidationError(f"Windows event {name} must be an integer") from error
    if not minimum <= value <= maximum:
        raise ValidationError(f"Windows event {name} is outside its supported range")
    return value


def _single_child(parent: element_tree.Element, name: str,
                  required: bool) -> element_tree.Element | None:
    matches = [child for child in list(parent) if _local_name(child.tag) == name]
    if len(matches) > 1 or (required and not matches):
        raise ValidationError(f"Windows event must contain one {name} element")
    return matches[0] if matches else None


def _channel(root: element_tree.Element) -> str | None:
    system = _single_child(root, "System", required=True)
    assert system is not None
    channel = _single_child(system, "Channel", required=False)
    return _optional_text(channel.text if channel is not None else None, "Channel", 128)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _optional_text(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return clean_text(value, field, maximum, 1)


def _validate_tree_bounds(root: element_tree.Element) -> None:
    nodes = 0
    pending = [(root, 0)]
    while pending:
        node, depth = pending.pop()
        nodes += 1
        if depth > 16 or nodes > 256:
            raise ValidationError("Windows event XML exceeds structural limits")
        pending.extend((child, depth + 1) for child in list(node))
