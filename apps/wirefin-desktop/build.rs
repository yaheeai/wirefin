use std::process::Command;

fn run_cmd(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn main() {
    println!("cargo:rerun-if-changed=wirefin.rc");
    println!("cargo:rerun-if-changed=../../assets/brand/wirefin.ico");
    println!("cargo:rerun-if-changed=../../.git/HEAD");

    let git_sha =
        run_cmd("git", &["rev-parse", "--short=7", "HEAD"]).unwrap_or_else(|| "release".into());
    let build_date =
        run_cmd("git", &["show", "-s", "--format=%cs", "HEAD"]).unwrap_or_else(|| "2026".into());
    let rustc_bin = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let rustc_ver = run_cmd(&rustc_bin, &["--version"])
        .map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                format!("{} {}", parts[0], parts[1])
            } else {
                line
            }
        })
        .unwrap_or_else(|| "rustc".into());

    println!("cargo:rustc-env=WIREFIN_GIT_SHA={git_sha}");
    println!("cargo:rustc-env=WIREFIN_BUILD_DATE={build_date}");
    println!("cargo:rustc-env=WIREFIN_RUSTC_VERSION={rustc_ver}");

    #[cfg(target_os = "windows")]
    {
        embed_resource::compile("wirefin.rc", embed_resource::NONE)
            .manifest_optional()
            .expect("failed to compile Windows icon resource wirefin.rc");
    }
}
