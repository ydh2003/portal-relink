import logging
import re
from datetime import date, timedelta
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path

from .models import Credentials


def redact(text):
    text = re.sub(r"https?://[^\s\"<>]+", lambda m: m[0].split("?", 1)[0].split("#", 1)[0], str(text))
    text = re.sub(r"(?i)(password|secret|token|ticket|execution|croypto|captcha_payload|sessionid|username)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]", text)
    return re.sub(r"\b1[3-9]\d{9}\b", "[ACCOUNT]", text)


class SafeFormatter(logging.Formatter):
    def format(self, record):
        # Do not emit exception tracebacks: HTTP/browser errors can embed payloads/URLs.
        record.exc_info = None
        record.exc_text = None
        return redact(super().format(record))


class DailyLogHandler(TimedRotatingFileHandler):
    def expired(self):
        cutoff = date.today() - timedelta(days=7)
        result = []
        base = Path(self.baseFilename)
        for path in base.parent.glob(base.name + ".*"):
            try:
                day = date.fromisoformat(path.name[len(base.name) + 1:])
            except ValueError:
                continue
            if day < cutoff:
                result.append(str(path))
        return result

    def getFilesToDelete(self):
        return sorted(set(super().getFilesToDelete() + self.expired()))


def setup_logging(directory: Path):
    directory.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("internet_guard")
    log.setLevel(logging.INFO)
    if not log.handlers:
        handler = DailyLogHandler(directory / "guard.log", when="midnight", backupCount=7, encoding="utf-8")
        for filename in handler.expired():
            try:
                Path(filename).unlink()
            except OSError:
                pass
        handler.setFormatter(SafeFormatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(handler)
    return log


class CredentialVault:
    target = "InternetGuard/portal"

    def __init__(self, *, target=None, backend=None):
        if target is not None:
            self.target = target
        self._backend = backend  # injected only by offline tests

    def _api(self):
        if self._backend is not None:
            return self._backend
        import win32cred
        # CredRead converts its LastWritten FILETIME using this lazy native
        # dependency. Make it visible to packagers and validate it before use.
        import win32timezone
        return win32cred

    def _read(self):
        win32cred = self._api()
        data = win32cred.CredRead(self.target, win32cred.CRED_TYPE_GENERIC, 0)
        username, blob = data["UserName"], data["CredentialBlob"]
        if not isinstance(username, str) or not isinstance(blob, (str, bytes)):
            raise TypeError("invalid_credential_data")
        if not username or not blob:
            raise ValueError("empty_credentials")
        return username, blob

    def saved_username(self):
        username, _ = self._read()
        return username

    def get(self):
        username, blob = self._read()
        password = blob.decode("utf-16-le") if isinstance(blob, bytes) else blob
        return Credentials(username, password)

    def set(self, username, password):
        if not isinstance(username, str) or not isinstance(password, str):
            raise TypeError("invalid_credential_data")
        if not username.strip() or not password:
            raise ValueError("empty_credentials")
        win32cred = self._api()
        if len(password.encode("utf-16-le")) > getattr(win32cred, "CRED_MAX_CREDENTIAL_BLOB_SIZE", 2560):
            raise ValueError("credential_too_long")
        # Pywin32 converts Unicode text to the Windows credential blob itself.
        # Passing pre-encoded bytes raises TypeError before Windows can save it.
        # Reading still returns UTF-16-LE bytes, so get() decodes those separately.
        win32cred.CredWrite({"Type": win32cred.CRED_TYPE_GENERIC, "TargetName": self.target,
                            "UserName": username.strip(), "CredentialBlob": password,
                            "Persist": win32cred.CRED_PERSIST_LOCAL_MACHINE}, 0)

    def delete(self):
        win32cred = self._api()
        try:
            win32cred.CredDelete(self.target, win32cred.CRED_TYPE_GENERIC, 0)
        except Exception as exc:
            if getattr(exc, "winerror", None) != 1168:
                raise


def credential_error_code(exc):
    """Allowlisted diagnostics only: never expose exception text or credentials."""
    if isinstance(exc, ValueError) and str(exc) in {"empty_credentials", "credential_too_long"}:
        return str(exc)
    if isinstance(exc, (UnicodeError, TypeError)):
        return "credential_format_error"
    if isinstance(exc, ImportError):
        if getattr(exc, "name", None) == "win32timezone":
            return "credential_timezone_missing"
        return "credential_component_missing"
    return {5: "credential_access_denied", 1312: "credential_session_unavailable",
            1168: "credential_not_saved", 87: "credential_parameter_error"}.get(
                getattr(exc, "winerror", None), "credential_vault_unavailable")


def protect_directory(directory: Path):
    """User and SYSTEM only; credentials/journal never use a plaintext fallback."""
    import ntsecuritycon
    import win32api
    import win32con
    import win32security
    directory.mkdir(parents=True, exist_ok=True)
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    system = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None)
    acl = win32security.ACL()
    flags = win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE
    for principal in (sid, system):
        acl.AddAccessAllowedAceEx(win32security.ACL_REVISION_DS, flags, ntsecuritycon.FILE_ALL_ACCESS, principal)
    win32security.SetNamedSecurityInfo(str(directory), win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, acl, None)
