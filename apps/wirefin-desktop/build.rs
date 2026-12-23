fn main() {
    println!("cargo:rerun-if-changed=wirefin.rc");
    println!("cargo:rerun-if-changed=../../assets/brand/wirefin.ico");

    #[cfg(target_os = "windows")]
    {
        embed_resource::compile("wirefin.rc", embed_resource::NONE)
            .manifest_optional()
            .expect("failed to compile Windows icon resource wirefin.rc");
    }
}
