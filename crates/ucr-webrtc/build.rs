fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_FIELD_TRACE");
    if std::env::var_os("CARGO_FEATURE_FIELD_TRACE").is_none() {
        return;
    }
    let root = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&root)
            .args(args)
            .output()
            .expect("field-trace needs Git");
        assert!(
            out.status.success(),
            "field-trace Git source identity unavailable"
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let head = git(&["rev-parse", "HEAD"]);
    println!("cargo:rustc-env=UCR_FIELD_TRACE_GIT_HEAD={head}");
    println!(
        "cargo:rerun-if-changed={}",
        git(&["rev-parse", "--path-format=absolute", "--git-path", "HEAD"])
    );
    let out = std::process::Command::new("git")
        .current_dir(&root)
        .args(["symbolic-ref", "-q", "HEAD"])
        .output()
        .unwrap();
    if out.status.success() {
        let name = String::from_utf8(out.stdout).unwrap();
        println!(
            "cargo:rerun-if-changed={}",
            git(&[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                name.trim()
            ])
        );
    }
    let mut manifest = String::new();
    for file in [
        "src/field_trace.rs",
        "src/rtp_forward/mod.rs",
        "src/rtp_forward/feedback.rs",
        "src/rtp_forward/history.rs",
        "src/rtp_forward/twcc.rs",
        "src/e2ee_bridge.rs",
    ] {
        println!("cargo:rerun-if-changed={file}");
        let hash = git(&["hash-object", "--no-filters", file]);
        manifest.push_str(file);
        manifest.push('=');
        manifest.push_str(&hash);
        manifest.push(';');
    }
    println!("cargo:rustc-env=UCR_FIELD_TRACE_SOURCE_BLOBS={manifest}");
}
