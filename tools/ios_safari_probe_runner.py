#!/usr/bin/env python3
"""Run the real iOS Simulator Safari mobile probe with bounded recovery.

The evidence still comes from tools/mobile_browser_compatibility_probe.py and
the real Mobile Safari process. This wrapper only makes CoreSimulator/openurl
startup deterministic enough for CI: every simctl operation is bounded and a
failed simulator is fully recycled before trying another available iPhone.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import tempfile
from typing import Sequence


ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "tools" / "mobile_browser_compatibility_probe.py"
SAFARI_BUNDLE_ID = "com.apple.mobilesafari"


def run(
    args: Sequence[str],
    *,
    timeout: int,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )


def restart_coresimulator_control_plane() -> None:
    best_effort(["killall", "-9", "Simulator"], timeout=5)
    best_effort(
        ["killall", "-9", "com.apple.CoreSimulator.CoreSimulatorService"],
        timeout=5,
    )
    time.sleep(3)


def available_iphones() -> list[tuple[tuple[int, int], str, str]]:
    result: subprocess.CompletedProcess[str] | None = None
    failures: list[str] = []
    for attempt in range(1, 4):
        try:
            candidate = run(
                ["xcrun", "simctl", "list", "devices", "available", "-j"],
                timeout=120,
                check=False,
            )
            if candidate.returncode == 0:
                result = candidate
                break
            failures.append(
                f"attempt {attempt}: rc={candidate.returncode} "
                f"output={candidate.stdout[-2000:]!r}"
            )
        except subprocess.TimeoutExpired:
            failures.append(f"attempt {attempt}: simctl list timed out after 120s")

        print(
            f"CoreSimulator discovery failed; recycling control plane: "
            f"{failures[-1]}",
            flush=True,
        )
        restart_coresimulator_control_plane()

    if result is None:
        raise RuntimeError(
            "could not enumerate available iPhone simulators after recovery: "
            + " | ".join(failures)
        )

    data = json.loads(result.stdout)
    candidates: list[tuple[tuple[int, int], str, str]] = []
    for runtime, devices in data.get("devices", {}).items():
        if ".iOS-" not in runtime:
            continue
        match = re.search(r"iOS-(\d+)(?:-(\d+))?", runtime)
        version = (
            (int(match.group(1)), int(match.group(2) or 0))
            if match
            else (0, 0)
        )
        for device in devices:
            name = str(device.get("name", ""))
            udid = str(device.get("udid", ""))
            if device.get("isAvailable") and name.startswith("iPhone") and udid:
                candidates.append((version, name, udid))
    # Prefer lighter iPhone simulators: large newest devices can exhaust
    # hosted macOS runner memory before Safari receives its first navigation.
    candidates.sort(key=lambda item: (-item[0][0], -item[0][1], 0 if "SE" in item[1] else 1, item[1]))
    return candidates


def stop_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


def best_effort(args: Sequence[str], *, timeout: int) -> None:
    try:
        result = run(args, timeout=timeout, check=False)
        if result.returncode != 0:
            print(
                f"best-effort command rc={result.returncode}: "
                f"{' '.join(args)}: {result.stdout[-1000:]!r}",
                flush=True,
            )
    except subprocess.TimeoutExpired:
        print(
            f"best-effort command timed out after {timeout}s: {' '.join(args)}",
            flush=True,
        )


def simulator_cleanup(udid: str) -> None:
    best_effort(
        ["xcrun", "simctl", "terminate", udid, SAFARI_BUNDLE_ID],
        timeout=8,
    )
    best_effort(["xcrun", "simctl", "shutdown", udid], timeout=20)


def verify_simulators_shutdown() -> None:
    """Before desktop WebDriver, require observed idle simulator state."""
    for recovery in range(2):
        if recovery:
            # On the disposable macOS runner the simulator control service may
            # remain wedged after a successful iOS probe. Recover its existing
            # owner once, then require exactly the same observed Shutdown proof.
            restart_coresimulator_control_plane()
        best_effort(["xcrun", "simctl", "shutdown", "all"], timeout=20)
        for attempt in range(3):
            try:
                result = run(["xcrun", "simctl", "list", "devices", "-j"], timeout=15)
                devices = json.loads(result.stdout)["devices"]
                if isinstance(devices, dict) and devices and all(
                    isinstance(group, list) for group in devices.values()
                ):
                    rows = [device for group in devices.values() for device in group]
                    if rows and all(
                        isinstance(device, dict) and device.get("state") == "Shutdown"
                        for device in rows
                    ):
                        print("All simulator devices verified Shutdown before desktop Safari")
                        return
            except (subprocess.SubprocessError, ValueError, TypeError, KeyError):
                pass
            if attempt < 2:
                time.sleep(2)
    raise RuntimeError("CoreSimulator shutdown not verified; desktop Safari cannot start")


def recover_coresimulator() -> None:
    best_effort(["xcrun", "simctl", "shutdown", "all"], timeout=20)
    restart_coresimulator_control_plane()
    # Force CoreSimulator.framework to relaunch and prove the control plane is responsive.
    available_iphones()


def simulator_state(udid: str, *, timeout: int = 20) -> str:
    """Read the exact selected device, never infer readiness from another iPhone."""
    result = run(
        ["xcrun", "simctl", "list", "devices", "available", "-j"],
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"simctl device state failed: {result.stdout[-1000:]}")
    data = json.loads(result.stdout)
    for devices in data.get("devices", {}).values():
        for device in devices:
            if device.get("udid") == udid and device.get("isAvailable"):
                return str(device.get("state", "unknown"))
    raise RuntimeError(f"selected iPhone is no longer available: {udid}")


def boot_simulator(udid: str) -> None:
    """Boot the selected OS; real Safari evidence, not setup UI, proves readiness."""
    boot = run(["xcrun", "simctl", "boot", udid], timeout=60, check=False)
    if boot.returncode != 0:
        raise RuntimeError(f"simctl boot failed: {boot.stdout[-2000:]}")
    # bootstatus -b waits for first-run setup, which can monopolize the Intel
    # runner even after the guest is running. Observe the selected device
    # instead; only the real Safari probe can certify browser readiness.
    deadline = time.monotonic() + 300
    state = "unknown"
    while time.monotonic() < deadline:
        remaining = max(1, int(deadline - time.monotonic()))
        try:
            state = simulator_state(udid, timeout=min(120, remaining))
        except subprocess.TimeoutExpired:
            print("simctl state query timed out; waiting for selected guest", flush=True)
            continue
        if state == "Booted":
            break
        if state not in ("Booting", "Shutdown"):
            raise RuntimeError(f"unexpected simulator state: {state}")
        time.sleep(min(5, max(0, deadline - time.monotonic())))
    else:
        raise RuntimeError(f"simulator did not reach Booted: {state}")
    print(f"Simulator boot confirmed on {udid}; awaiting real Safari evidence", flush=True)


def wait_for_probe(
    process: subprocess.Popen[str],
    output: Path,
    seconds: int,
) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if output.is_file() and output.stat().st_size > 0:
            return True
        code = process.poll()
        if code is not None:
            if code != 0:
                raise RuntimeError(f"mobile probe exited early with code {code}")
            return output.is_file() and output.stat().st_size > 0
        time.sleep(1)
    return False


def validated_safari_evidence(output: Path) -> bool:
    """Accept only a completed, passing real Safari probe envelope."""
    try:
        payload = json.loads(output.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    probe = payload.get("probe") if isinstance(payload, dict) else None
    return (
        isinstance(probe, dict)
        and payload.get("schema") == "ucr.mobile-browser-compatibility.v1"
        and payload.get("browser_requested") == "ios-safari"
        and payload.get("evidence_kind") == "real-ios-simulator-safari-self-probe"
        and payload.get("passed") is True
        and probe.get("passed") is True
        and probe.get("browser_requested") == "ios-safari"
        and probe.get("failures") == []
        and probe.get("checks", {}).get("browserIdentity") is True
        and probe.get("endpoint_wasm_execution", {}).get("ok") is True
        and probe.get("endpoint_state_persistence", {}).get("ok") is True
    )


def wait_for_listener(
    process: subprocess.Popen[str], port: int, *, armed: bool = False,
) -> None:
    """Prove the actual HTTP service is answering, not just an open socket."""
    import http.client

    expected = b"ucr-mobile-probe-ready:armed" if armed else b"ucr-mobile-probe-ready"
    deadline = time.monotonic() + 60
    last_error = "no HTTP response"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"mobile probe terminated before HTTP readiness: {process.returncode}")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/__mobile_probe_ready")
            response = conn.getresponse()
            if response.status == 200 and response.read(64) == expected:
                return
            last_error = f"HTTP {response.status}: unexpected readiness response"
        except (OSError, http.client.HTTPException) as error:
            last_error = str(error)
        finally:
            conn.close()
        time.sleep(0.5)
    raise RuntimeError("mobile probe HTTP listener did not become ready: " + last_error)


def probe_device(
    *,
    udid: str,
    name: str,
    output: Path,
    port: int,
    probe_timeout: int,
    openurl_timeout: int,
    open_attempts: int,
) -> bool:
    output.unlink(missing_ok=True)
    # Establish the canonical HTTP collector before CoreSimulator consumes
    # runner resources. Its evidence deadline is dormant until explicitly armed.
    command = [
        sys.executable,
        str(PROBE),
        "--browser",
        "ios-safari",
        "--port",
        str(port),
        "--timeout-seconds",
        str(probe_timeout + open_attempts * (openurl_timeout + 45) + 120),
        "--arm-on-stdin",
        "--output",
        str(output),
    ]
    log = tempfile.TemporaryFile(mode="w+t", encoding="utf-8")
    try:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            text=True,
            stdin=subprocess.PIPE,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    except BaseException:
        log.close()
        raise
    boot_started = False
    try:
        wait_for_listener(process, port)
        boot_started = True
        boot_simulator(udid)
        if process.poll() is not None or process.stdin is None:
            raise RuntimeError("mobile probe exited during simulator boot")
        process.stdin.write("ARM\n")
        process.stdin.flush()
        process.stdin.close()
        wait_for_listener(process, port, armed=True)
        url = f"http://127.0.0.1:{port}/client.html?ucr_mobile_probe=ios-safari"
        # CoreSimulator's openurl return value is not proof that WebKit has
        # executed the page. Treat Safari's authenticated self-probe envelope
        # as the completion event, not a 25-second simctl navigation window.
        # A healthy slow iOS boot must not be repeatedly killed mid-probe.
        for attempt in range(1, open_attempts + 1):
            if output.is_file():
                return validated_safari_evidence(output)
            if process.poll() is not None:
                raise RuntimeError(f"mobile probe exited before navigation: {process.returncode}")
            navigation_accepted = False
            try:
                opened = run(
                    ["xcrun", "simctl", "openurl", udid, url],
                    timeout=openurl_timeout,
                    check=False,
                )
                navigation_accepted = opened.returncode == 0
                print(
                    f"Safari openurl attempt {attempt}/{open_attempts} "
                    f"on {name} ({udid}): rc={opened.returncode} "
                    f"output={opened.stdout[-1000:]!r}",
                    flush=True,
                )
            except subprocess.TimeoutExpired:
                print(
                    f"Safari openurl attempt {attempt}/{open_attempts} "
                    f"timed out after {openurl_timeout}s on {name} ({udid})",
                    flush=True,
                )

            # Each accepted dispatch gets the full evidence budget. A timeout
            # may also have dispatched navigation, so allow a bounded grace
            # period before retrying. Never reopen an accepted navigation.
            evidence_window = probe_timeout if navigation_accepted else 45
            if wait_for_probe(process, output, evidence_window):
                if not validated_safari_evidence(output):
                    raise RuntimeError("Safari returned invalid or failed evidence")
                return True
            if navigation_accepted:
                raise RuntimeError(
                    f"Safari accepted navigation on {name} but produced no evidence "
                    f"within {probe_timeout}s"
                )
        raise RuntimeError(f"Safari navigation exhausted {open_attempts} attempts on {name}")
    finally:
        try:
            try:
                if process.stdin is not None and not process.stdin.closed:
                    process.stdin.close()
            finally:
                if process.poll() is None:
                    stop_process(process)
        finally:
            try:
                log.seek(0)
                print(log.read(), end="", flush=True)
            finally:
                log.close()
                if boot_started:
                    simulator_cleanup(udid)


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify-shutdown", action="store_true")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--probe-timeout-seconds", type=int, default=210)
    parser.add_argument("--openurl-timeout-seconds", type=int, default=90)
    parser.add_argument("--open-attempts", type=int, default=4)
    parser.add_argument("--max-simulators", type=int, default=2)
    args = parser.parse_args()

    if args.verify_shutdown:
        verify_simulators_shutdown()
        return 0

    candidates = available_iphones()
    if not candidates:
        raise RuntimeError("no available iPhone simulators")

    selected = candidates[: max(1, args.max_simulators)]
    if len(selected) == 1 and args.max_simulators > 1:
        selected.append(selected[0])

    failures: list[str] = []
    for index, (_version, name, udid) in enumerate(selected, start=1):
        print(
            f"iOS Safari simulator attempt {index}/{len(selected)}: "
            f"{name} ({udid})",
            flush=True,
        )
        try:
            if index > 1:
                recover_coresimulator()
                simulator_cleanup(udid)
                try:
                    erased = run(
                        ["xcrun", "simctl", "erase", udid],
                        timeout=120,
                        check=False,
                    )
                    print(
                        f"Simulator recycle erase rc={erased.returncode}: "
                        f"{erased.stdout[-1000:]!r}",
                        flush=True,
                    )
                except subprocess.TimeoutExpired:
                    print(
                        f"Simulator erase timed out for {name} ({udid}); "
                        "continuing with a cold boot",
                        flush=True,
                    )
            if probe_device(
                udid=udid,
                name=name,
                output=args.output,
                port=args.port,
                probe_timeout=args.probe_timeout_seconds,
                openurl_timeout=args.openurl_timeout_seconds,
                open_attempts=args.open_attempts,
            ):
                return 0
        except Exception as error:
            failures.append(f"{name} ({udid}): {error}")
            print(f"iOS Safari attempt failed: {failures[-1]}", flush=True)

    raise RuntimeError(
        "iOS Safari simulator evidence failed after bounded recovery: "
        + " | ".join(failures or ["no evidence produced"])
    )


if __name__ == "__main__":
    raise SystemExit(main())
