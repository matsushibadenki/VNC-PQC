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
        [command, directory] if command == "signal-init" => {
            vnc_rtc::create_tokens(directory.as_ref())?;
            println!("Created separate host and viewer signaling tokens.");
            Ok(())
        }
        [command, directory] if command == "signal" => {
            vnc_rtc::serve(directory.as_ref(), "127.0.0.1:8562".parse()?).await
        }
        [command, directory, address] if command == "signal" => {
            vnc_rtc::serve(directory.as_ref(), address.parse()?).await
        }
        [command, directory, certificate, public_key, rest @ ..] if command == "browser" => {
            let endpoint = match rest {
                [] => None,
                [flag, path] if flag == "--internet" => {
                    Some(vnc_rtc::Endpoint::load(path.as_ref())?)
                }
                _ => anyhow::bail!("expected --internet CONFIG"),
            };
            browser::run(
                directory.as_ref(),
                certificate.as_ref(),
                public_key.as_ref(),
                endpoint,
            )
            .await
        }
        _ => anyhow::bail!(
            "Usage: vnc-pqc init <host|viewer> IDENTITY_DIR\n       vnc-pqc signal-init TOKEN_DIR\n       vnc-pqc signal TOKEN_DIR [LOOPBACK_ADDRESS]\n       vnc-pqc browser IDENTITY_DIR HOST_CERTIFICATE HOST_PUBLIC_KEY [--internet CONFIG]"
        ),
    }
}
