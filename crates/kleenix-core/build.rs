fn main() {
    // Bake only public Supabase URL & publishable/anon key into kleenix-core at build time
    // so installed .deb binaries work from any working directory with no .env file.
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let env_path = std::path::Path::new(&manifest_dir).join("../../.env");
    if let Ok(content) = std::fs::read_to_string(&env_path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                if (key == "SUPABASE_URL" || key == "SUPABASE_ANON_KEY") && !val.is_empty() {
                    println!("cargo:rustc-env=KLEENIX_{key}={val}");
                }
            }
        }
    }
    println!("cargo:rerun-if-changed=../../.env");
}
