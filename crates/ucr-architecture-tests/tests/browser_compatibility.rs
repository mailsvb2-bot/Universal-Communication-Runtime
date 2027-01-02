use std::{fs, path::PathBuf};

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    fs::read_to_string(workspace().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn assert_browser_workflow(workflow: &str) {
    for browser in ["chrome", "edge", "firefox"] {
        assert!(
            workflow.contains(&format!("browser: {browser}")),
            "missing desktop browser matrix row {browser}"
        );
    }
    assert!(
        workflow.contains("runner: [macos-15-intel]")
            && !workflow.contains("continue-on-error: true")
            && workflow.matches("macos-15-intel]").count() == 1,
        "real Safari must use one Intel lease without ignored failures",
    );
    assert!(
        workflow.contains("fail-fast: false")
            && workflow.contains("needs: [ios-safari-attempts, desktop-safari]")
            && workflow.contains("if: always()"),
        "macOS Safari must preserve a mandatory fail-closed evidence gate",
    );
    let (build, consumers) = workflow
        .split_once("  desktop-browser-smoke:\n")
        .expect("one bundle owner and desktop matrix");
    assert!(build.contains("  browser-media-bundle:\n"));
    assert!(build.contains("sha256sum -c SHA256SUMS"));
    assert!(build.contains("name: ucr-browser-media-${{ github.sha }}"));
    assert_eq!(
        workflow.matches("cargo install wasm-bindgen-cli").count(),
        1
    );
    assert_eq!(workflow.matches("cargo build").count(), 1);
    let (linux, safari_jobs) = consumers
        .split_once("  ios-safari-attempts:\n")
        .expect("actual simulator and desktop worker");
    assert_eq!(linux.matches("needs: browser-media-bundle").count(), 3);
    assert_eq!(linux.matches("sha256sum -c SHA256SUMS").count(), 3);
    assert_safari_worker_and_evidence_gates(safari_jobs);
    for invariant in [
        "ubuntu-24.04",
        "macos-15-intel",
        "safaridriver --enable",
        "browser_compatibility_probe.py",
        "wasm-bindgen-cli --version 0.2.128 --locked",
        "--manifest-path crates/ucr-endpoint-wasm/Cargo.toml",
        "--target web",
        "--out-name ucr_endpoint_wasm",
        "upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
        "name: mobile-android-chrome",
        "google_apis_playstore;x86_64",
        "pm path com.android.chrome",
        "adb reverse tcp:8765 tcp:8765",
        "android_chrome_probe_runner.py",
        "--navigation-attempts 4",
        "--evidence-wait-seconds 40",
        "name: mobile-ios-safari",
        "Probe real Desktop Safari",
        "Require real Desktop Safari WebDriver evidence",
        "ios-safari-attempts",
        "DEVELOPER_DIR: /Applications/Xcode_16.4.app/Contents/Developer",
        "Verify pinned Xcode",
        "download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
        "ios_safari_probe_runner.py",
        "android_chrome_probe_runner.py",
    ] {
        assert!(
            workflow.contains(invariant),
            "missing browser workflow invariant {invariant}"
        );
    }
}

fn assert_safari_worker_and_evidence_gates(safari_jobs: &str) {
    let (mac, gates) = safari_jobs
        .split_once("  desktop-safari:\n")
        .expect("independent desktop evidence gate");
    assert!(mac.contains("needs: browser-media-bundle"));
    assert!(mac.contains("name: ucr-browser-media-${{ github.sha }}"));
    assert!(mac.contains("shasum -a 256 -c SHA256SUMS"));
    assert!(!mac.contains("cargo build"));
    assert!(!mac.contains("cargo install"));
    let ios = mac
        .find("ios_safari_probe_runner.py")
        .expect("real mobile probe");
    let cleanup = mac.find("--verify-shutdown").expect("verified shutdown");
    let desktop = mac
        .find("safaridriver --enable")
        .expect("real desktop WebDriver");
    assert!(ios < cleanup && cleanup < desktop);
    assert!(mac.contains("--max-simulators 2"));
    assert!(mac.contains("steps.ios_probe.outcome == 'success'"));
    assert!(mac.contains("steps.safari_checksums.outcome == 'success'"));
    assert!(mac.contains("steps.simulator_cleanup.outcome == 'success'"));
    assert!(mac.contains("steps.desktop_probe.outcome == 'success'"));
    assert!(mac.contains("Probe real Desktop Safari"));
    let (desktop_gate, ios_gate) = gates
        .split_once("  ios-safari:\n")
        .expect("mandatory aggregate evidence gate");
    assert!(desktop_gate.contains("needs: ios-safari-attempts"));
    for gate in [desktop_gate, ios_gate] {
        assert!(gate.contains("runs-on: ubuntu-24.04"));
        assert!(gate.contains("if: always()"));
        assert!(gate.contains("require_safari_evidence desktop"));
        assert!(gate.contains(
            "name: ucr-browser-compatibility-safari-attempt-macos-15-intel-${{ github.sha }}"
        ));
    }
    assert!(ios_gate.contains("require_safari_evidence ios"));
    assert!(ios_gate.contains(
        "name: ucr-browser-compatibility-ios-safari-attempt-macos-15-intel-${{ github.sha }}"
    ));
}

fn assert_desktop_probe(probe: &str) {
    for invariant in [
        "real-desktop-browser-webdriver-smoke",
        "rtcPeerConnection",
        "restartIceFunction",
        "applyMediaPolicyFunction",
        "getUserMedia",
        "getDisplayMedia",
        "cryptoSubtle",
        "secureContext",
        "endpointWasmLoader",
        "endpointWasmExecution",
        "keyPackageBytes",
        "preJoinEpochRejected",
    ] {
        assert!(
            probe.contains(invariant),
            "missing browser probe invariant {invariant}"
        );
    }
}

fn assert_mobile_probe(host_probe: &str, browser_probe: &str) {
    for invariant in [
        "android-chrome",
        "ios-safari",
        "real-android-emulator-chrome-self-probe",
        "real-ios-simulator-safari-self-probe",
        "desktop_user_agent_emulation",
    ] {
        assert!(
            host_probe.contains(invariant),
            "missing mobile host probe invariant {invariant}"
        );
    }
    for invariant in [
        "ucr.mobile-browser-probe.v1",
        "browserIdentityMatches",
        "endpointWasmExecution",
        "endpointStatePersistence",
        "touchCapable",
    ] {
        assert!(
            browser_probe.contains(invariant),
            "missing mobile browser self-probe invariant {invariant}"
        );
    }
}

fn assert_endpoint_mls_binding(client: &str, realtime: &str, universal: &str) {
    for invariant in [
        "ENDPOINT_WASM_CONTRACT_VERSION=\"ucr.endpoint-wasm.v1\"",
        "mobile-browser-probe.js",
        "import(ENDPOINT_WASM_MODULE_URL)",
        "module.endpoint_wasm_contract_version()",
        "typeof module.EndpointMlsState!==\"function\"",
        "/v1/realtime/mls-context",
        "/v1/realtime/mls-key-package",
        "endpoint_state_mode",
        "legacy_server_owned",
        "Endpoint-owned MLS state is already admitted but its sealed local snapshot is missing",
        "state.join_from_welcome(",
        "module.EndpointMlsState.restore(",
        "endpointApplyBootstrapCommits(restored,bootstrap,index)",
    ] {
        assert!(
            client.contains(invariant),
            "missing reference client invariant {invariant}"
        );
    }
    for invariant in [
        "register_endpoint_mls_key_package",
        "mls_admission_context",
        "with_mls_admission_store",
        "RealtimeMlsEndpointStateMode::Register",
        "RealtimeMlsEndpointStateMode::Restore",
        "RealtimeMlsEndpointStateMode::LegacyServerOwned",
    ] {
        assert!(
            realtime.contains(invariant),
            "missing realtime MLS invariant {invariant}"
        );
    }
    assert!(
        !universal.contains("create_mls_device_key_package(&owner.scope, &participant.device_id)"),
        "Universal Conference must not create participant MLS KeyPackages server-side"
    );
}

fn assert_ios_probe_lifecycle(ios_safari_runner: &str, mobile_probe: &str) {
    for invariant in [
        "xcrun",
        "simctl",
        "openurl",
        "timeout=openurl_timeout",
        "evidence_window = probe_timeout if navigation_accepted else 45",
        "wait_for_probe(process, output, evidence_window)",
        "Safari accepted navigation",
        "tempfile.TemporaryFile",
        "mobile_browser_compatibility_probe.py",
        "com.apple.mobilesafari",
        "simulator_state(udid, timeout=min(120, remaining))",
        "state == \"Booted\"",
        "simulator did not reach Booted",
        "shutdown",
        "erase",
        "com.apple.CoreSimulator.CoreSimulatorService",
        "restart_coresimulator_control_plane",
        "CoreSimulator discovery failed; recycling control plane",
        "simctl list timed out after 120s",
        "timeout=120",
        "deadline = time.monotonic() + 300",
        "could not enumerate available iPhone simulators after recovery",
        "best_effort",
        "max-simulators",
    ] {
        assert!(
            ios_safari_runner.contains(invariant),
            "missing iOS Safari recovery invariant {invariant}"
        );
    }
    let device_probe = ios_safari_runner
        .split_once("def probe_device(")
        .expect("canonical iOS device probe")
        .1;
    let boot = device_probe.find("boot_simulator(udid)").expect("boot");
    let listener = device_probe.find("subprocess.Popen(").expect("listener");
    let ready = device_probe
        .find("wait_for_listener(process, port)")
        .expect("HTTP readiness");
    let arm = device_probe
        .find("process.stdin.write")
        .expect("explicit evidence arm");
    let armed = device_probe
        .find("wait_for_listener(process, port, armed=True)")
        .expect("arm acknowledgement");
    let navigation = device_probe
        .find("simctl\", \"openurl")
        .expect("Safari navigation");
    assert!(
        listener < ready && ready < boot && boot < arm && arm < armed && armed < navigation,
        "collector readiness, simulator boot, evidence arm and navigation must be ordered"
    );
    assert!(mobile_probe.contains("--arm-on-stdin"));
    assert!(mobile_probe.contains("accepted = server.armed and server.result_payload is None"));
    assert!(mobile_probe.contains("server.result_lock"));
    assert!(mobile_probe.contains("temporary.replace(args.output)"));
    assert!(mobile_probe.contains("super().log_message(_format, *_args)"));
}

#[test]
fn browser_compatibility_matrix_runs_real_desktop_and_simulator_backed_mobile_browsers() {
    let workflow = read(".github/workflows/browser-compatibility.yml");
    let probe = read("tools/browser_compatibility_probe.py");
    let mobile_probe = read("tools/mobile_browser_compatibility_probe.py");
    let ios_safari_runner = read("tools/ios_safari_probe_runner.py");
    let android_first_run = read("tools/android_chrome_first_run.py");
    let android_probe_runner = read("tools/android_chrome_probe_runner.py");
    let mobile_probe_js = read("crates/ucr-realtime-web/static/mobile-browser-probe.js");
    let client = browser::CLIENT;
    let realtime = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let universal = read("crates/ucr-api-grpc/src/universal_conference_service.rs");
    let spec = read("spec/browser-compatibility.md");

    assert_browser_workflow(&workflow);
    let evidence_gate = read("tools/require_safari_evidence.py");
    for proof in [
        "real-desktop-browser-webdriver-smoke",
        "no successful REAL Desktop Safari WebDriver evidence",
        "no successful real iOS Safari simulator evidence",
        "validated_safari_evidence(path)",
        "files == [path]",
        "data.get(\"passed\") is True",
        "data.get(\"failures\") == []",
    ] {
        assert!(
            evidence_gate.contains(proof),
            "missing mandatory Safari proof: {proof}"
        );
    }
    assert!(ios_safari_runner.contains("device.get(\"state\") == \"Shutdown\""));
    assert!(ios_safari_runner.contains("probe.get(\"passed\") is True"));
    assert_desktop_probe(&probe);
    assert_mobile_probe(&mobile_probe, &mobile_probe_js);
    assert_ios_probe_lifecycle(&ios_safari_runner, &mobile_probe);
    assert!(workflow.contains("python3 -m unittest tools.test_ios_safari_probe_runner"));
    for invariant in [
        "FirstRunActivity",
        "uiautomator",
        "Use without an account",
        "Accept & continue",
        "com.android.chrome",
    ] {
        assert!(
            android_first_run.contains(invariant),
            "missing Android Chrome first-run invariant {invariant}"
        );
    }
    for invariant in [
        "mobile_browser_compatibility_probe.py",
        "android_chrome_first_run.py",
        "adb",
        "reverse",
        "navigation_attempts",
        "evidence_wait_seconds",
        "Android Chrome produced no mobile browser evidence",
        "navigation recovery.",
        "FirstRunActivity",
        "ChromeTabbedActivity",
    ] {
        assert!(
            android_probe_runner.contains(invariant),
            "missing Android Chrome recovery invariant {invariant}"
        );
    }
    assert!(
        !workflow.contains("skip_first_run_experience"),
        "mobile evidence must not rely on the removed Chrome FRE shortcut"
    );
    assert_endpoint_mls_binding(client, &realtime, &universal);

    assert!(spec.contains("Android Chrome"));
    assert!(spec.contains("iOS Safari"));
    assert!(spec.contains("simulator/emulator-backed mobile browsers"));
    assert!(spec.contains("**not** accepted as production evidence"));
    assert!(spec.contains("does not by itself prove TURN reachability"));
}

#[test]
fn ci_runner_bootstrap_prefers_preinstalled_tools_and_bounds_apt_network_calls() {
    let workflows = [
        read(".github/workflows/ci.yml"),
        read(".github/workflows/conformance.yml"),
        read(".github/workflows/phase44-supply-chain.yml"),
        read(".github/workflows/phase45-production-hardening.yml"),
        read(".github/workflows/production-release-linux.yml"),
    ];
    let combined = workflows.join("\n");
    let apt_installer = read("tools/ci_install_apt_packages.sh");

    for invariant in [
        "command -v cmake",
        "command -v cc",
        "command -v c++",
        "command -v make",
        "command -v protoc",
        "bash tools/ci_install_apt_packages.sh cmake build-essential",
        "bash tools/ci_install_apt_packages.sh protobuf-compiler",
    ] {
        assert!(
            combined.contains(invariant),
            "missing CI bootstrap invariant {invariant}"
        );
    }

    assert!(
        !combined
            .contains("sudo apt-get update -qq && sudo apt-get install -y --no-install-recommends"),
        "CI workflows must not depend on an unbounded apt update/install chain"
    );

    // APT must remain bounded AND recover from the hosted runner's
    // transient mirror+file 503 without disabling Ubuntu archive signatures.
    for invariant in [
        "Acquire::Retries=1",
        "Acquire::http::Timeout=15",
        "Acquire::https::Timeout=15",
        "timeout 75s",
        "timeout 110s",
        "official Ubuntu APT fallback attempt",
        "Dir::Etc::sourcelist=",
        "Dir::Etc::sourceparts=-",
        "signed-by=$keyring",
        "ubuntu-archive-keyring.gpg",
        "https://archive.ubuntu.com/ubuntu",
        "https://security.ubuntu.com/ubuntu",
        "apt install failed on runner and official signed Ubuntu sources",
    ] {
        assert!(
            apt_installer.contains(invariant),
            "missing bounded and signed APT fallback invariant {invariant}"
        );
    }
}

#[path = "support/browser.rs"]
mod browser;

#[test]
fn webcodecs_is_a_pinned_first_party_script_before_session_start() {
    let gateway = read("crates/ucr-realtime-web/src/main.rs");
    let page = read("crates/ucr-realtime-web/static/client.html");
    assert!(gateway.contains(r#"include_str!("../static/webcodecs_pipeline.js")"#));
    assert!(gateway.contains(r#""/webcodecs_pipeline.js" => client_script_response("#));
    let (scripts, _) = page
        .split_once(r#"<script src="./webrtc_session.js""#)
        .expect("deferred session owner");
    assert!(scripts.contains(r#"<script src="./webcodecs_pipeline.js" defer integrity="sha256-"#));
}

#[test]
fn transport_leg_owner_is_pinned_before_session_and_has_no_competing_call_state() {
    let gateway = read("crates/ucr-realtime-web/src/main.rs");
    let page = read("crates/ucr-realtime-web/static/client.html");
    assert!(gateway.contains(r#"include_str!("../static/transport_leg_owner.js")"#));
    assert!(gateway.contains(r#""/transport_leg_owner.js" => client_script_response("#));
    let (scripts, _) = page
        .split_once(r#"<script src="./webrtc_session.js""#)
        .expect("deferred session owner");
    assert!(scripts.contains(r#"<script src="./transport_leg_owner.js" defer integrity="sha256-"#));
    let owner = read("crates/ucr-realtime-web/static/transport_leg_owner.js");
    assert!(!owner.contains("new RTCPeerConnection"));
    assert!(!owner.contains("fetch("));
}

#[test]
fn standby_transport_is_integrity_pinned_and_opt_in_at_existing_recovery_boundary() {
    let gateway = read("crates/ucr-realtime-web/src/main.rs");
    let page = read("crates/ucr-realtime-web/static/client.html");
    assert!(gateway.contains(r#"include_str!("../static/standby_transport.js")"#));
    assert!(gateway.contains(r#""/standby_transport.js" => client_script_response("#));
    let (scripts, _) = page
        .split_once(r#"<script src="./webrtc_session.js""#)
        .expect("deferred session owner");
    assert!(scripts.contains(r#"<script src="./standby_transport.js" defer integrity="sha256-"#));
    let standby = read("crates/ucr-realtime-web/static/standby_transport.js");
    assert!(standby.contains("window.ucrStandbyTransportEnabled!==true"));
    assert!(standby.contains("lease.promoteStandby(state,attempt,offer.offer_id)"));
    assert!(standby.contains(r#"await rpc("promote").then(ack)"#));
    assert!(!standby.contains("getUserMedia("));
    assert!(standby.contains("if(transceiver.sender.track)throw Error"));
}
