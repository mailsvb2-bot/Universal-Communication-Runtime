fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_FIELD_TRACE");
    if std::env::var_os("CARGO_FEATURE_FIELD_TRACE").is_none() {
        return;
    }
    let root = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"),
    );
    let generator = root.join("../../tools/field_trace/generate.mjs");
    let static_dir = root.join("static");
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("output directory"))
        .join("field-trace");
    println!("cargo:rerun-if-changed={}", generator.display());
    println!(
        "cargo:rerun-if-changed={}",
        root.join("../../tools/field_trace/sidecar.js").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        root.join("../../tools/field_trace/schema.json").display()
    );
    println!("cargo:rerun-if-changed={}", static_dir.display());
    println!("cargo:rerun-if-env-changed=UCR_FIELD_TRACE_SOURCE_SHA");
    println!("cargo:rerun-if-env-changed=UCR_FIELD_TRACE_NATIVE_ESBUILD");
    if std::env::var_os("UCR_FIELD_TRACE_NATIVE_ESBUILD").is_some() {
        for file in [
            "../../tools/field_trace/build_native_sdk.mjs",
            "../../tools/field_trace/instrument_native_frame.mjs",
            "../../sdk/typescript/src",
        ] {
            println!("cargo:rerun-if-changed={}", root.join(file).display());
        }
    }
    // A changed Git identity must regenerate the trace map even when the
    // static source bytes have not changed (e.g. a documentation-only commit).
    let git_path = |name: &str| {
        let output = std::process::Command::new("git")
            .current_dir(&root)
            .args(["rev-parse", "--path-format=absolute", "--git-path", name])
            .output()
            .expect("field-trace needs an exact Git checkout");
        assert!(
            output.status.success(),
            "cannot resolve field-trace Git identity"
        );
        String::from_utf8(output.stdout)
            .expect("Git path UTF-8")
            .trim()
            .to_owned()
    };
    println!("cargo:rerun-if-changed={}", git_path("HEAD"));
    let reference = std::process::Command::new("git")
        .current_dir(&root)
        .args(["symbolic-ref", "-q", "HEAD"])
        .output()
        .expect("field-trace Git reference");
    if reference.status.success() {
        let name = String::from_utf8(reference.stdout).expect("Git ref UTF-8");
        println!("cargo:rerun-if-changed={}", git_path(name.trim()));
        println!("cargo:rerun-if-changed={}", git_path("packed-refs"));
    }
    let result = std::process::Command::new("node")
        .arg(generator)
        .arg(static_dir)
        .arg(output)
        .status()
        .expect("field-trace is test-only and needs Node.js");
    assert!(
        result.success(),
        "field-trace source instrumentation failed"
    );
}
