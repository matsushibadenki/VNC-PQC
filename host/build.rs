fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=native/macos.m");
        let cache = std::env::var("OUT_DIR").expect("Cargo output directory");
        cc::Build::new()
            .file("native/macos.m")
            .flags(["-fobjc-arc", "-fmodules", "-mmacosx-version-min=14.0"])
            .flag(format!("-fmodules-cache-path={cache}/module-cache"))
            .compile("vnc_capture");
        for framework in ["Foundation", "ScreenCaptureKit", "CoreGraphics"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
}
