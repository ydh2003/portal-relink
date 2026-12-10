import hashlib
import stat
from pathlib import Path
from zipfile import ZipFile, ZipInfo

import httpx
import pytest

from internet_guard import updates
from internet_guard.update_install import APP_EXE, CLI_EXE, UPDATER_EXE, UpdateFailure, extract_bundle, replace_bundle


def release_for(payload=b"verified-package"):
    return updates.ReleaseUpdate("0.2.0", len(payload), hashlib.sha256(payload).hexdigest())


async def test_check_returns_only_newer_stable_release():
    release = release_for()

    def serve(request):
        assert str(request.url) == updates.MANIFEST
        return httpx.Response(200, json={"schema": 1, "version": release.version,
                                         "size": release.size, "sha256": release.sha256})

    transport = httpx.MockTransport(serve)
    assert await updates.check_update("0.1.9", transport=transport) == release
    assert await updates.check_update("0.2.0", transport=transport) is None
    assert await updates.check_update("0.10.0", transport=transport) is None


async def test_legacy_release_without_manifest_can_use_github_asset_digest():
    release = release_for()

    def serve(request):
        if str(request.url) == updates.MANIFEST:
            return httpx.Response(404)
        assert str(request.url) == updates.LATEST_API
        return httpx.Response(200, json={
            "tag_name": "v0.2.0", "draft": False, "prerelease": False,
            "assets": [{"name": updates.ARCHIVE, "state": "uploaded", "size": release.size,
                        "digest": "sha256:" + release.sha256}],
        })

    assert await updates.check_update("0.1.9", transport=httpx.MockTransport(serve)) == release


async def test_update_only_follows_github_download_redirects(tmp_path):
    release = release_for()
    sends = []

    def serve(request):
        sends.append(request.url.host)
        return httpx.Response(302, headers={"location": "https://other.example/package.zip"})

    with pytest.raises(UpdateFailure, match="untrusted_release_url"):
        await updates.download_archive(release, tmp_path / "package.zip", lambda *_: None,
                                       transport=httpx.MockTransport(serve))
    assert sends == ["github.com"]


@pytest.mark.parametrize("valid", [True, False])
async def test_download_checks_size_and_digest(tmp_path, valid):
    release = release_for(b"expected")
    progress = []

    def serve(request):
        if request.url.host == "github.com":
            return httpx.Response(302, headers={"location": "https://release-assets.githubusercontent.com/package"})
        payload = b"expected" if valid else b"change!!"
        return httpx.Response(200, content=payload)

    operation = updates.download_archive(release, tmp_path / "download.zip",
                                         lambda *state: progress.append(state), transport=httpx.MockTransport(serve))
    if valid:
        await operation
        assert (tmp_path / "download.zip").read_bytes() == b"expected"
        assert progress == [("download", 100)]
    else:
        with pytest.raises(UpdateFailure, match="archive_digest_mismatch"):
            await operation


@pytest.mark.parametrize("entry", ["InternetGuard/../config.json", "InternetGuard/_internal/demo.dll:stream",
                                   "InternetGuard/_internal/NUL.dat", "InternetGuard/config.json", "/InternetGuard/README.md"])
def test_bundle_rejects_paths_outside_managed_program_files(tmp_path, entry):
    archive = tmp_path / "download.zip"
    with ZipFile(archive, "w") as output:
        output.writestr(entry, b"invalid")
    with pytest.raises(UpdateFailure):
        extract_bundle(archive, tmp_path / "stage")


def test_bundle_rejects_symlinks(tmp_path):
    archive = tmp_path / "download.zip"
    entry = ZipInfo("InternetGuard/_internal/linked")
    entry.create_system = 3
    entry.external_attr = stat.S_IFLNK << 16
    with ZipFile(archive, "w") as output:
        output.writestr(entry, b"relative_target")
    with pytest.raises(UpdateFailure, match="invalid_archive_entry"):
        extract_bundle(archive, tmp_path / "stage")


@pytest.mark.parametrize("fail", [False, True])
def test_replacement_preserves_settings_and_rolls_back_on_a_locked_file(tmp_path, monkeypatch, fail):
    app = tmp_path / "install"
    app.mkdir()
    for member in (APP_EXE, CLI_EXE, UPDATER_EXE):
        (app / member).write_bytes(b"old")
    (app / "_internal").mkdir()
    (app / "_internal" / "library.dll").write_bytes(b"old library")
    for name in ("config.json", "srun-binding.json", "user-notes.txt"):
        (app / name).write_bytes(b"local data")
    (app / "wired-browser-profile").mkdir()
    (app / "wired-browser-profile" / "state").write_bytes(b"user browser state")
    archive = tmp_path / "download.zip"
    with ZipFile(archive, "w") as bundle:
        for member in (APP_EXE, CLI_EXE, UPDATER_EXE):
            bundle.writestr("InternetGuard/" + member, b"new")
        bundle.writestr("InternetGuard/_internal/library.dll", b"new library")
    stage = tmp_path / "stage"
    package = extract_bundle(archive, stage)

    if fail:
        original = Path.rename

        def blocked(path, target):
            if path == package / CLI_EXE:
                raise PermissionError("simulated Windows lock")
            return original(path, target)

        monkeypatch.setattr(Path, "rename", blocked)
        with pytest.raises(PermissionError):
            replace_bundle(app, stage)
    else:
        replace_bundle(app, stage)

    expected = b"old" if fail else b"new"
    for member in (APP_EXE, CLI_EXE, UPDATER_EXE):
        assert (app / member).read_bytes() == expected
    assert (app / "_internal" / "library.dll").read_bytes() == expected + b" library"
    for name in ("config.json", "srun-binding.json", "user-notes.txt"):
        assert (app / name).read_bytes() == b"local data"
    assert (app / "wired-browser-profile" / "state").read_bytes() == b"user browser state"
