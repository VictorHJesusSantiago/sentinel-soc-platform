"""Kubernetes API audit-event mapping for defensive cluster monitoring."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from .validation import ValidationError, bounded_json, clean_text, event_time


_API_VERSION = re.compile(r"^audit\.k8s\.io/v\d+(?:(?:alpha|beta)\d+)?$")
_ROLE_RESOURCES = {"roles", "clusterroles", "rolebindings", "clusterrolebindings"}
_SENSITIVE_RESOURCES = {"secrets", "serviceaccounts"}
_MUTATION_VERBS = {"create", "update", "patch", "delete", "deletecollection"}
_READ_VERBS = {"get", "list", "watch"}
_REMOTE_SUBRESOURCES = {"attach", "exec", "portforward"}


def is_kubernetes_audit_event(record: Any) -> bool:
    return isinstance(record, dict) and record.get("kind") == "Event" \
        and isinstance(record.get("apiVersion"), str) \
        and record["apiVersion"].startswith("audit.k8s.io/")


def parse_kubernetes_audit(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Convert one audit.k8s.io event without storing request or response bodies."""
    if not isinstance(record, dict):
        raise ValidationError("Kubernetes audit record must be a JSON object")
    bounded_json(record)
    if record.get("kind") != "Event" or not isinstance(record.get("apiVersion"), str):
        raise ValidationError("Kubernetes audit kind and apiVersion are required")
    api_version = record["apiVersion"]
    if not _API_VERSION.fullmatch(api_version):
        raise ValidationError("Kubernetes audit apiVersion is unsupported")
    verb = clean_text(record.get("verb"), "verb", 32, 1).lower()
    stage = clean_text(record.get("stage", "ResponseComplete"), "stage", 64, 1)
    timestamp = _timestamp(record.get("stageTimestamp") or record.get("requestReceivedTimestamp"))
    user = record.get("user")
    if not isinstance(user, dict):
        raise ValidationError("Kubernetes audit user must be a JSON object")
    username = clean_text(user.get("username"), "user.username", 256, 1)
    groups = _string_list(user.get("groups", []), "user.groups", 32, 128)
    object_ref = record.get("objectRef", {})
    if not isinstance(object_ref, dict):
        raise ValidationError("Kubernetes objectRef must be a JSON object")
    resource = _text_optional(object_ref.get("resource"), "objectRef.resource", 128)
    namespace = _text_optional(object_ref.get("namespace"), "objectRef.namespace", 128)
    object_name = _text_optional(object_ref.get("name"), "objectRef.name", 253)
    subresource = _text_optional(object_ref.get("subresource"), "objectRef.subresource", 64)
    api_group = _text_optional(object_ref.get("apiGroup"), "objectRef.apiGroup", 128)
    api_object_version = _text_optional(object_ref.get("apiVersion"), "objectRef.apiVersion", 64)
    response = record.get("responseStatus", {})
    if response is None:
        response = {}
    if not isinstance(response, dict):
        raise ValidationError("Kubernetes responseStatus must be a JSON object")
    status_code = response.get("code")
    if status_code is not None and (isinstance(status_code, bool) or not isinstance(status_code, int)
                                    or not 100 <= status_code <= 599):
        raise ValidationError("Kubernetes responseStatus.code must be an HTTP status")
    source_ips = _string_list(record.get("sourceIPs", []), "sourceIPs", 16, 64)
    source_ip = _first_valid_ip(source_ips)
    audit_id = _text_optional(record.get("auditID"), "auditID", 128)
    request_uri = _safe_request_uri(record.get("requestURI"))
    annotations = record.get("annotations", {})
    if annotations is None:
        annotations = {}
    if not isinstance(annotations, dict):
        raise ValidationError("Kubernetes audit annotations must be a JSON object")
    if len(annotations) > 64:
        raise ValidationError("Kubernetes audit event contains too many annotations")
    event_type, outcome, severity = _classify(verb, resource, subresource, status_code)
    return {
        "source_id": source_id,
        "occurred_at": timestamp,
        "event_type": event_type,
        "severity": severity,
        "actor": username[:128],
        "source_ip": source_ip,
        "destination_ip": None,
        "outcome": outcome,
        "country": None,
        "attributes": {
            "cluster_provider": "kubernetes",
            "audit_api_version": api_version,
            "audit_id": audit_id,
            "stage": stage,
            "verb": verb,
            "request_uri": request_uri,
            "user_groups": groups,
            "resource": resource,
            "namespace": namespace,
            "object_name": object_name,
            "subresource": subresource,
            "api_group": api_group,
            "object_api_version": api_object_version,
            "response_code": status_code,
            "response_reason": _text_optional(response.get("reason"), "response reason", 128),
            "source_ip_count": len(source_ips),
            "annotations": annotations,
        },
    }


def _classify(verb: str, resource: str | None, subresource: str | None,
              status: int | None) -> tuple[str, str, str]:
    if status is not None and status >= 400:
        if status in {401, 403}:
            return "kube_api_denied", "failure", "HIGH"
        return "kube_api_error", "failure", "MEDIUM" if status < 500 else "HIGH"
    if resource in _ROLE_RESOURCES and verb in _MUTATION_VERBS:
        return "privilege_change", "success", "HIGH"
    if resource in _SENSITIVE_RESOURCES and verb in _READ_VERBS:
        return "kube_sensitive_access", "success", "MEDIUM"
    if resource in _SENSITIVE_RESOURCES and verb in _MUTATION_VERBS:
        return "kube_sensitive_resource_change", "success", "HIGH"
    if subresource in _REMOTE_SUBRESOURCES and verb in {"create", "get"}:
        return "kube_remote_session", "success", "HIGH"
    return "kube_api_event", "success" if status is not None and status < 400 else "unknown", "INFO"


def _timestamp(value: Any) -> str:
    try:
        return event_time(value)
    except ValidationError as error:
        raise ValidationError("Kubernetes audit timestamp must be timezone-aware ISO-8601") from error


def _string_list(value: Any, field: str, maximum_items: int, maximum_length: int) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum_items:
        raise ValidationError(f"Kubernetes {field} must be a bounded string array")
    result = []
    for index, item in enumerate(value):
        result.append(clean_text(item, f"{field}[{index}]", maximum_length, 1))
    return result


def _first_valid_ip(values: list[str]) -> str | None:
    first: str | None = None
    for value in values:
        try:
            parsed = str(ipaddress.ip_address(value))
        except ValueError as error:
            raise ValidationError("Kubernetes sourceIPs contains a malformed address") from error
        if first is None:
            first = parsed
    return first


def _safe_request_uri(value: Any) -> str | None:
    if value is None or value == "":
        return None
    text = clean_text(value, "requestURI", 2_048, 1)
    try:
        parsed = urlsplit(text)
    except ValueError as error:
        raise ValidationError("Kubernetes requestURI is malformed") from error
    path = parsed.path or "/"
    return path[:1_024]


def _text_optional(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return clean_text(value, field, maximum, 1)
