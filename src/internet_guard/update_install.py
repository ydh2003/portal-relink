"""Stage and replace the packaged Windows program files."""
import json
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZipFile

from .instance import instance_lock, wait_for_exit


APP_EXE = "InternetGuard.exe"
CLI_EXE = "InternetGuard-cli.exe"
UPDATER_EXE = "InternetGuard-Updater.exe"
BUNDLE_ROOT = "InternetGuard"
STAGE_PREFIX = ".portal-relink-update-"
ESSENTIAL = ("_internal", CLI_EXE, UPDATER_EXE, APP_EXE)
MANAGED = ("README.md", "START-HERE.md", "CHANGELOG.md", "LICENSE", "requirements.lock",
           "Install.ps1", "Uninstall.ps1", *ESSENTIAL)
_DEVICE_NAME = re.compile(r"(?i)(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?$")


class UpdateFailure(Exception):
    pass


@dataclass(frozen=True)
class InstallPlan:
    install: str
    stage: str
    data: str
    version: str
    parent_pid: int

    def paths(self):
        install = Path(self.install).resolve(strict=True)
        stage = Path(self.stage).resolve(strict=True)
        data = Path(self.data).resolve(strict=True)
        if stage.parent != install.parent or stage == install or not stage.name.startswith(STAGE_PREFIX):
            raise UpdateFailure("invalid_stage")
        internal = install / "_internal"
        if data.is_relative_to(stage) or data.is_relative_to(internal):
            raise UpdateFailure("data_inside_program_files")
        return install, stage, data

    @classmethod
    def read(cls, plan_file):
        return cls(**json.loads(plan_file.read_text(encoding="utf-8")))

    @staticmethod
    def job_directory(plan_file, data):
        job = plan_file.parent.resolve(strict=True)
        if job.parent != data / "updates" or not job.name.startswith("job-"):
            raise UpdateFailure("invalid_update_job")
        return job


def _safe_part(part):
    return (bool(part) and part not in (".", "..") and not part.endswith((".", " "))
            and not any(ord(c) < 32 or c in '<>:"\\|?*' for c in part)
            and not _DEVICE_NAME.fullmatch(part))


def extract_bundle(archive, stage):
    with ZipFile(archive) as source:
        entries = source.infolist()
        if len(entries) > 50000 or sum(i.file_size for i in entries) > 3 * 1024**3:
            raise UpdateFailure("archive_too_large")
        names = set()
        for entry in entries:
            parts = entry.filename.removesuffix("/").split("/")
            if parts[0] != BUNDLE_ROOT or not all(map(_safe_part, parts)):
                raise UpdateFailure("invalid_archive_path")
            if len(parts) == 1 and not entry.is_dir():
                raise UpdateFailure("invalid_archive_path")
            if len(parts) > 1 and parts[1] not in MANAGED:
                raise UpdateFailure("unexpected_bundle_file")
            if len(parts) > 2 and parts[1] != "_internal":
                raise UpdateFailure("unexpected_bundle_file")
            key = "/".join(parts).casefold()
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if key in names or mode not in (0, stat.S_IFDIR, stat.S_IFREG):
                raise UpdateFailure("invalid_archive_entry")
            names.add(key)
            path = stage.joinpath(*parts)
            if entry.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with source.open(entry) as content, path.open("xb") as output:
                    shutil.copyfileobj(content, output)
    return _bundle_at(stage)


def _bundle_at(stage):
    package = stage / BUNDLE_ROOT
    internal = package / "_internal"
    if not internal.is_dir() or not any(internal.iterdir()) or not all(
        (package / member).is_file() for member in ESSENTIAL[1:]
    ):
        raise UpdateFailure("incomplete_bundle")
    return package


def _reparse(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def replace_bundle(install, stage):
    package = _bundle_at(stage)
    backup = stage / "previous"
    backup.mkdir()
    members = [name for name in MANAGED if (package / name).exists()]
    old = [name for name in members if (install / name).exists() or (install / name).is_symlink()]
    if any(_reparse(install / name) for name in old):
        raise UpdateFailure("linked_program_files")

    saved, installed = [], []
    try:
        # Move the old launcher out first and install the new launcher last.
        for name in reversed(old):
            (install / name).rename(backup / name)
            saved.append(name)
        for name in members:
            (package / name).rename(install / name)
            installed.append(name)
    except OSError:
        try:
            for name in reversed(installed):
                (install / name).rename(package / name)
            for name in reversed(saved):
                (backup / name).rename(install / name)
        except OSError as exc:
            raise UpdateFailure("rollback_failed") from exc
        raise


def apply_update(plan):
    install, stage, data = plan.paths()
    if not (install / APP_EXE).is_file() or not wait_for_exit(plan.parent_pid):
        raise UpdateFailure("app_did_not_exit")
    with instance_lock() as acquired:
        if not acquired:
            raise UpdateFailure("app_reopened")
        replace_bundle(install, stage)
    try:
        subprocess.Popen([str(install / APP_EXE), "run", "--data-dir", str(data), "--show-window"],
                         cwd=install, env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"})
    except OSError as exc:
        raise UpdateFailure("restart_failed") from exc


def worker_main(plan_file):
    import ctypes

    stage = job = None
    try:
        plan_file = Path(plan_file)
        plan = InstallPlan.read(plan_file)
        _, staged_bundle, data = plan.paths()
        job = plan.job_directory(plan_file, data)
        stage = staged_bundle
        apply_update(plan)
        return 0
    except Exception as exc:
        if isinstance(exc, UpdateFailure) and str(exc) == "rollback_failed":
            message = f"更新中断，旧版备份位于：\n{stage / 'previous'}"
            stage = None
        elif isinstance(exc, UpdateFailure) and str(exc) == "restart_failed":
            message = "更新已安装。请双击 InternetGuard.exe 打开新版。"
        else:
            message = "更新未完成。请关闭仍在运行的 Portal Relink，打开程序后重试。"
        ctypes.windll.user32.MessageBoxW(None, message, "Portal Relink", 0x10)
        return 1
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
        if job is not None:
            shutil.rmtree(job, ignore_errors=True)
