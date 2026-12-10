"""Verify and stage ZIP assets from the project's GitHub Releases."""
import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from . import __version__
from .config import atomic_write
from .security import protect_directory
from .update_install import (
    APP_EXE, CLI_EXE, STAGE_PREFIX, UPDATER_EXE, InstallPlan, UpdateFailure, extract_bundle,
)


REPO = "ydh2003/portal-relink"
RELEASES = f"https://github.com/{REPO}/releases"
MANIFEST = RELEASES + "/latest/download/update.json"
LATEST_API = f"https://api.github.com/repos/{REPO}/releases/latest"
ARCHIVE = "InternetGuard-Windows-x64.zip"
_CDN = {"release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com"}
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}\Z")
MAX_ARCHIVE_SIZE = 2 * 1024**3


@dataclass(frozen=True)
class ReleaseUpdate:
    version: str
    size: int
    sha256: str

    def __post_init__(self):
        if (not isinstance(self.version, str) or not _VERSION.fullmatch(self.version)
                or type(self.size) is not int or not 0 < self.size <= MAX_ARCHIVE_SIZE
                or not isinstance(self.sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.sha256)):
            raise UpdateFailure("invalid_release")

    @property
    def url(self):
        return f"{RELEASES}/download/v{self.version}/{ARCHIVE}"


def _trusted_download(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None or parsed.port not in (None, 443):
        return False
    return (parsed.hostname == "github.com" and parsed.path.startswith(f"/{REPO}/releases/")
            or parsed.hostname == "api.github.com" and url == LATEST_API
            or parsed.hostname in _CDN)


@asynccontextmanager
async def _release_response(client, url):
    for _ in range(5):
        if not _trusted_download(url):
            raise UpdateFailure("untrusted_release_url")
        async with client.stream("GET", url, follow_redirects=False) as response:
            if response.is_redirect and response.headers.get("location"):
                url = urljoin(url, response.headers["location"])
                continue
            yield response
            return
    raise UpdateFailure("too_many_redirects")


async def _read_release_json(response):
    response.raise_for_status()
    data = bytearray()
    async for chunk in response.aiter_bytes(chunk_size=8192):
        data.extend(chunk)
        if len(data) > 131072:
            raise UpdateFailure("invalid_release")
    return json.loads(data)


def _newer(version, current):
    return tuple(map(int, version.split("."))) > tuple(map(int, current.split(".")))


async def _latest_release(client, current):
    async with _release_response(client, MANIFEST) as response:
        if response.status_code != 404:
            manifest = await _read_release_json(response)
            if not isinstance(manifest, dict) or type(manifest.get("schema")) is not int or manifest["schema"] != 1:
                raise UpdateFailure("invalid_release")
            return ReleaseUpdate(manifest.get("version"), manifest.get("size"), manifest.get("sha256"))

    async with _release_response(client, LATEST_API) as response:
        if response.status_code == 404:
            return None
        release = await _read_release_json(response)
    if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
        raise UpdateFailure("invalid_release")
    tag = release.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v") or not _VERSION.fullmatch(tag[1:]):
        raise UpdateFailure("invalid_release")
    if not _newer(tag[1:], current):
        return None
    asset = next((entry for entry in release.get("assets", ()) if isinstance(entry, dict)
                  and entry.get("name") == ARCHIVE and entry.get("state") == "uploaded"), None)
    if not asset or not isinstance(asset.get("digest"), str) or not asset["digest"].startswith("sha256:"):
        raise UpdateFailure("release_has_no_digest")
    return ReleaseUpdate(tag[1:], asset.get("size"), asset["digest"][7:])


async def check_update(current=__version__, *, transport=None):
    async with asyncio.timeout(15), httpx.AsyncClient(transport=transport, timeout=8) as client:
        release = await _latest_release(client, current)
    if release and _newer(release.version, current):
        return release
    return None


def installed_program():
    if getattr(sys, "frozen", False):
        executable = Path(sys.executable).resolve()
        if executable.name.lower() == APP_EXE.lower() and (executable.parent / UPDATER_EXE).is_file():
            return executable.parent
    return None


async def download_archive(release, destination, progress, *, transport=None):
    digest = hashlib.sha256()
    written = 0
    percent = 0
    async with asyncio.timeout(1800), httpx.AsyncClient(transport=transport, timeout=30) as client:
        async with _release_response(client, release.url) as response:
            response.raise_for_status()
            with destination.open("xb") as stream:
                async for chunk in response.aiter_bytes(chunk_size=256 * 1024):
                    written += len(chunk)
                    if written > release.size:
                        raise UpdateFailure("archive_size_mismatch")
                    stream.write(chunk)
                    digest.update(chunk)
                    amount = written * 100 // release.size
                    if amount > percent:
                        percent = amount
                        progress("download", percent)
    if written != release.size or digest.hexdigest() != release.sha256:
        raise UpdateFailure("archive_digest_mismatch")


def _validate_package(archive, stage, version):
    package = extract_bundle(archive, stage)
    result = subprocess.run(
        [str(package / CLI_EXE), "--version"], cwd=package, capture_output=True,
        timeout=25, text=True, encoding="utf-8", creationflags=subprocess.CREATE_NO_WINDOW,
        env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"},
    )
    if result.returncode != 0 or result.stdout.strip() != version:
        raise UpdateFailure("archive_version_mismatch")


async def prepare_update(release, install, data, progress):
    updates = data / "updates"
    protect_directory(updates)
    job = Path(tempfile.mkdtemp(prefix="job-", dir=updates))
    stage = None
    try:
        stage = Path(tempfile.mkdtemp(prefix=STAGE_PREFIX, dir=install.parent))
        protect_directory(stage)
        plan = InstallPlan(str(install), str(stage), str(data), release.version, os.getpid())
        plan.paths()
        archive = job / ARCHIVE
        await download_archive(release, archive, progress)
        progress("verify", 100)
        # Extraction must finish before the staging directory can be removed.
        verify = asyncio.create_task(asyncio.to_thread(_validate_package, archive, stage, release.version))
        try:
            await asyncio.shield(verify)
        except asyncio.CancelledError:
            await asyncio.gather(verify, return_exceptions=True)
            raise
        archive.unlink()
        helper = job / UPDATER_EXE
        shutil.copy2(install / UPDATER_EXE, helper)
        helper.replace(updates / UPDATER_EXE)
        plan_file = job / "install.json"
        atomic_write(plan_file, json.dumps(asdict(plan)).encode("utf-8"))
        return plan_file
    except BaseException:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
        shutil.rmtree(job, ignore_errors=True)
        raise


def start_updater(plan_file):
    helper = plan_file.parent.parent / UPDATER_EXE
    try:
        subprocess.Popen([str(helper), str(plan_file)], cwd=helper.parent,
                         creationflags=subprocess.CREATE_NO_WINDOW,
                         env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"})
    except OSError:
        discard_plan(plan_file)
        raise


def discard_plan(plan_file):
    plan = InstallPlan.read(plan_file)
    _, stage, data = plan.paths()
    job = plan.job_directory(plan_file, data)
    shutil.rmtree(stage, ignore_errors=True)
    shutil.rmtree(job, ignore_errors=True)
