import argparse
import asyncio
import ctypes
import dataclasses
import json
import sys
import time
from pathlib import Path

from . import __version__

from .config import atomic_write, default_data_dir
from .instance import instance_lock


def diagnostics(profiles):
    from .clash import ClashClient
    from .network import WindowsNetwork
    from .profiles import profile_network
    from .system_proxy import WinInetProxy
    network = WindowsNetwork()
    config = profiles.config
    snapshot = profile_network(profiles.access, config, network).snapshot(config)
    clash = ClashClient(config.clash_config_path).read()
    try:
        proxy = WinInetProxy().read()
        proxy_status = {"active": proxy.active, "flags": proxy.flags}
    except Exception:
        proxy_status = {"error": "proxy_read_unavailable"}
    return {"version": __version__, "auto_auth_enabled": config.enabled,
            "access": profiles.access, "authentication": profiles.authentication,
            "saved_networks": len(profiles.saved), "prechecked": config.prechecked,
            "page_verified": config.page_verified, "probes_verified": config.probes_verified,
            "network": dataclasses.asdict(snapshot), "ethernet": dataclasses.asdict(network.ethernet()),
            "system_proxy": proxy_status,
            "clash": {"available": clash.available, "tun_enabled": clash.tun_enabled, "mode": clash.mode,
                      "instance_verified": bool(clash.identity)},
            "proxy_environment_present": [k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
                                          if __import__("os").environ.get(k)],
            "model_dependency": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline Windows network guardian")
    parser.add_argument("command", choices=("run", "diagnose", "inspect", "inspect-srun", "srun-setup",
                                           "srun-watch", "smoke"),
                        nargs="?", default="run")
    parser.add_argument("--data-dir", type=Path, default=default_data_dir())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--srun-portal", metavar="URL", help="Explicit wired SRun portal URL")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--show-window", action="store_true")
    args = parser.parse_args(argv)
    if args.srun_portal is not None and args.command not in ("diagnose", "inspect-srun", "srun-setup"):
        parser.error("--srun-portal requires diagnose, inspect-srun or srun-setup")
    if args.command in ("inspect-srun", "srun-setup") and not args.srun_portal:
        parser.error(f"{args.command} requires --srun-portal")
    if sys.platform != "win32":
        parser.error("Windows is required")
    try:
        if args.command in ("run", "srun-setup", "srun-watch"):
            # Different --data-dir values must not permit competing transactions
            # against the same current-user proxy settings.
            with instance_lock() as acquired:
                if not acquired:
                    ctypes.windll.user32.MessageBoxW(None, "Internet Guard 已经在运行。请从托盘退出旧程序后再启动。", "Internet Guard", 0x40)
                    return 0
                if args.command == "srun-setup":
                    from .srun_guard import configure
                    return configure(args.data_dir, args.srun_portal)
                if args.command == "srun-watch":
                    from .srun_guard import watch
                    return watch(args.data_dir)
                from .app import DesktopApp
                DesktopApp(args.data_dir, show_window=args.show_window).run()
            return 0
        if args.command == "inspect-srun":
            from .reports import ReportStore, make_srun_report
            from .srun import capture_page
            evidence = asyncio.run(capture_page(args.srun_portal))
            if args.output:
                result = make_srun_report(evidence)
                atomic_write(args.output, json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"))
                path = args.output.resolve()
            else:
                path = ReportStore(args.data_dir / "reports").save_srun(evidence)
            print(f"Status: {evidence.status.value}\nReport: {path}")
            return 0
        if args.command in ("diagnose", "inspect"):
            from .profiles import ProfileStore
            profiles = ProfileStore(args.data_dir).load_profiles()
        if args.command == "diagnose":
            result = diagnostics(profiles)
            if args.srun_portal is not None:
                from .srun import inspect_session
                result["srun"] = {"status": asyncio.run(inspect_session(args.srun_portal))}
        elif args.command == "inspect":
            from .entry import inspect_current_login
            from .network import WindowsNetwork
            from .profiles import profile_components
            from .reports import ReportStore
            from .security import protect_directory
            from .srun import capture_page
            protect_directory(args.data_dir)
            config = profiles.config
            network, probes, browser = profile_components(profiles.access, config, WindowsNetwork(), args.data_dir)
            async def inspect():
                async with asyncio.timeout(60):
                    if profiles.authentication == "srun":
                        return await capture_page(config.entry_url, network, binding=config)
                    return await inspect_current_login(config, network, probes, browser)
            started = time.monotonic()
            evidence, outcome = None, None
            try:
                evidence = asyncio.run(inspect())
            except TimeoutError:
                outcome = "timeout"
            except Exception:
                outcome = "inspection_error"
            reports = ReportStore(args.data_dir / "reports")
            duration = time.monotonic() - started
            if profiles.authentication == "srun" and evidence is not None:
                report_path = reports.save_srun(evidence, duration=duration)
            else:
                report_path = reports.save(evidence, outcome=outcome, duration=duration)
            result = json.loads(report_path.read_text(encoding="utf-8"))
        else:
            from .smoke import smoke
            result = asyncio.run(smoke(args.data_dir))
        encoded = json.dumps(result, ensure_ascii=False, indent=2)
        if args.output:
            atomic_write(args.output, encoded.encode("utf-8"))
        elif sys.stdout:
            print(encoded)
        return 0 if result.get("ok", True) else 1
    except Exception as exc:
        # No raw exception message: it may contain credential-bearing URLs.
        code = "startup_failed_" + type(exc).__name__
        if args.output:
            atomic_write(args.output, json.dumps({"error": code}).encode())
        elif sys.stderr:
            print(code, file=sys.stderr)
        else:
            import tkinter.messagebox
            tkinter.messagebox.showerror("Internet Guard", code + "。请使用诊断命令检查。")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
