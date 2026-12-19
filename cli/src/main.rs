mod browser;

use anyhow::Result;
use vnc_core::identity;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, role, directory]
            if command == "init" && matches!(role.as_str(), "viewer" | "host") =>
        {
            identity::create(directory.as_ref(), role == "host")?;
            println!("Created {role} identity in {directory}.");
            Ok(())
        }
        [command, directory, certificate, public_key] if command == "browser" => {
            browser::run(
                directory.as_ref(),
                certificate.as_ref(),
                public_key.as_ref(),
            )
            .await
        }
        _ => anyhow::bail!(
            "Usage: vnc-pqc init <host|viewer> IDENTITY_DIR\n       vnc-pqc browser IDENTITY_DIR HOST_CERTIFICATE HOST_PUBLIC_KEY"
        ),
    }
}
