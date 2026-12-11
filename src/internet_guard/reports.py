"""Small, allowlisted inspection reports. Never serialize configuration or DOM."""
import json
import math
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .config import atomic_write
from .models import AuthCode
from .security import protect_directory


# Unknown attributes are omitted, not copied speculatively. These structural
# words cover ordinary login controls without retaining arbitrary account IDs,
# generated session identifiers, or text injected into attributes.
_WORDS = frozenset("user username userid usernumber account loginname name phone mobile tel email "
    "password passwd pwd pass captcha code verify verification validation auth authentication "
    "login signin sign in submit button btn input field text txt box form portal cas sso "
    "remember me checkbox radio reset cancel confirm next continue security number id logout self service "
    "loginbutton loginbtn loginform usernameinput passwordinput captcha_code".split())
_LABELS = frozenset(("立即登录", "登录", "登陆", "确认登录", "账号", "帐号", "用户名", "用户账号", "手机号码",
    "手机号", "密码", "验证码", "请输入账号", "请输入帐号", "请输入用户名", "请输入手机号码", "请输入手机号",
    "请输入密码", "请输入登录密码", "请输入验证码", "请输入您的账号", "请输入您的密码", "记住密码",
    "自动登录", "取消", "确认", "下一步", "校园网登录", "电信登录", "自助服务", "注销",
    "login", "log in", "sign in", "username", "password", "submit"))
_ROUTES = frozenset(("portal", "entry", "pc", "mobile", "authenticate", "cas-sso", "cas", "sso", "login",
    "logout", "terminalLoad", "self", "index", "index.html", "index.jsp", "auth", "connected", "leave",
    "srun_portal_pc", "srun_portal_success"))
_TYPES = frozenset(("text", "password", "tel", "email", "number", "submit", "button", "reset", "checkbox", "radio"))
_OUTCOMES = frozenset(code.value for code in AuthCode) | {
    "timeout", "inspection_error", "settings_changed", "restore_pending", "configuration_save_failed"}
_REPORT_NAME = re.compile(r"inspection-\d{8}T\d{12}Z-[0-9a-f]{12}\.json\Z")
_SRUN_REPORT_NAME = re.compile(r"srun-inspection-\d{8}T\d{12}Z-[0-9a-f]{12}\.json\Z")
MAX_REPORT_BYTES = 65536


def safe_identifier(value):
    if not isinstance(value, str) or not value or len(value) > 48:
        return ""
    # Split both camelCase and punctuation; permit only known structural words.
    words = re.sub(r"([a-z])([A-Z])", r"\1 \2", value).lower()
    parts = re.split(r"[ _\-:.]+", words)
    return value if all(part in _WORDS for part in parts) else "[omitted]"


def safe_label(value):
    if not isinstance(value, str) or len(value) > 40:
        return ""
    value = " ".join(value.split())
    return value if value.lower() in _LABELS else "[omitted]" if value else ""


def safe_path(value):
    """Keep known route components only; never query/fragment/matrix parameters."""
    if not isinstance(value, str) or len(value) > 8192:
        return ""
    try:
        path = urlsplit(value).path
    except ValueError:
        return ""
    return "/" + "/".join(component.split(";", 1)[0] if component.split(";", 1)[0] in _ROUTES
                          else "[omitted]" for component in path.split("/")[1:16] if component)


def _count(value, maximum=999):
    return min(maximum, max(0, value)) if type(value) is int else 0


def sanitize_structure(structure):
    frames = []
    if not isinstance(structure, (tuple, list)):
        return frames
    for frame in structure[:10]:
        if not isinstance(frame, dict) or frame.get("trusted_frame") is not True:
            continue
        result = {"trusted_frame": True, "frame_path": safe_path(frame.get("frame_path", "")),
                  "frame_kind": frame.get("frame_kind") if frame.get("frame_kind") in ("main", "iframe", "popup") else "main",
                  "auth_path_matches": frame.get("auth_path_matches") is True,
                  "controls_truncated": frame.get("controls_truncated") is True}
        for category, limit in (("visible_inputs", 20), ("visible_buttons", 10)):
            controls = []
            source = frame.get(category, [])
            if not isinstance(source, (tuple, list)):
                source = []
            for item in source[:limit]:
                if not isinstance(item, dict):
                    continue
                control = {"index": _count(item.get("index")),
                    "tag": item.get("tag") if item.get("tag") in ("input", "button", "a", "div", "span") else "other",
                    "type": item.get("type") if item.get("type") in _TYPES else "other",
                    "name": safe_identifier(item.get("name")), "id": safe_identifier(item.get("id")),
                    "enabled": item.get("enabled") is True}
                if category == "visible_inputs":
                    control.update(placeholder=safe_label(item.get("placeholder")), editable=item.get("editable") is True)
                else:
                    control.update(label=safe_label(item.get("label")), form_auth_path_matches=item.get("form_auth_path_matches") is True)
                controls.append(control)
            result[category] = controls
        matches = {}
        source = frame.get("rule_matches", {})
        if not isinstance(source, dict):
            source = {}
        for role in ("username", "password", "submit"):
            rule = source.get(role, {})
            if not isinstance(rule, dict):
                rule = {}
            matches[role] = {"total": _count(rule.get("total")), "visible": _count(rule.get("visible")),
                "usable": _count(rule.get("usable")), "scan_truncated": rule.get("scan_truncated") is True,
                "selector_error": rule.get("selector_error") is True}
        result["rule_matches"] = matches
        frames.append(result)
    return frames


def make_report(evidence=None, *, outcome=None, duration=0):
    code = getattr(getattr(evidence, "code", None), "value", "inspection_error")
    outcome = outcome if outcome in _OUTCOMES else code if code in _OUTCOMES else "inspection_error"
    duration = round(max(0, min(86400, duration)), 2) if isinstance(duration, (int, float)) and math.isfinite(duration) else 0
    return {"schema": 1, "app_version": __version__, "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "check": "login_page_without_submission", "outcome": outcome,
        "ready": outcome == AuthCode.READY and getattr(evidence, "ready", False) is True,
        "detail": getattr(evidence, "detail", "") if getattr(evidence, "detail", "") in {
            "navigation_away", "already_online", "network_identity_not_confirmed", "physical_route_not_confirmed",
            "fresh_entry_unavailable", "untrusted_entry", "network_changed"} else "",
        "entry_source": "network_redirect" if getattr(evidence, "entry_source", "") == "network_redirect" else "",
        "duration_seconds": duration, "credentials_submitted": False, "model_required": False,
        "structure": sanitize_structure(getattr(evidence, "structure", ())),
        "privacy": "No field values, cookies, session URLs, screenshots, page HTML, credentials or control secrets. Unknown labels/identifiers/routes are omitted."}


def make_srun_report(evidence, *, duration=None):
    return {
        "schema": 1, "app_version": __version__,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "check": "wired_srun_page_without_submission",
        "status": evidence.status.value,
        "entry_source": "srun_entry",
        **({"duration_seconds": round(max(0, min(86400, duration)), 2)} if duration is not None else {}),
        "credentials_submitted": False,
        "structure": sanitize_structure(evidence.structure),
    }


class ReportStore:
    def __init__(self, directory: Path):
        self.directory = directory

    def ensure_directory(self):
        protect_directory(self.directory)

    def save(self, evidence=None, *, outcome=None, duration=0):
        report = make_report(evidence, outcome=outcome, duration=duration)
        return self._save(report, "inspection", _REPORT_NAME)

    def save_srun(self, evidence, *, duration=None):
        return self._save(make_srun_report(evidence, duration=duration), "srun-inspection", _SRUN_REPORT_NAME)

    def _save(self, report, prefix, pattern):
        report["structure_truncated"] = False
        encoded = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
        while len(encoded) > MAX_REPORT_BYTES and report["structure"]:
            report["structure"].pop()
            report["structure_truncated"] = True
            encoded = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
        self.ensure_directory()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        path = self.directory / f"{prefix}-{stamp}-{uuid.uuid4().hex[:12]}.json"
        atomic_write(path, encoded)
        self._prune(path, pattern)
        return path

    def _prune(self, current, pattern):
        # Delete only this program's strictly named reports, never arbitrary files.
        try:
            paths = sorted((p for p in self.directory.iterdir() if p.is_file() and pattern.fullmatch(p.name)), reverse=True)
            cutoff = time.time() - 7 * 86400
            for index, path in enumerate(paths):
                if path != current and (index >= 50 or path.stat().st_mtime < cutoff):
                    try:
                        path.unlink()
                    except OSError:
                        pass
        except OSError:
            pass  # an already saved report is still a successful save
