use anyhow::{Context, Result, ensure};
use pqc_kit::Signer;
use std::{fs, io::Write, path::Path};
use zeroize::Zeroizing;

pub const PUBLIC_KEY: &str = "identity.pub";
pub const TLS_CERT: &str = "tls.pem";
pub const TLS_KEY: &str = "tls.key";
pub(crate) const TLS_NAME: &str = "vnc-pqc.internal";
const SECRET: &str = "identity.key";

pub fn create(directory: &Path, host: bool) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(directory)
        .context("create a new identity directory")?;
    let signer = Signer::generate()?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(directory.join(SECRET))?
        .write_all(&signer.export_seed()[..])?;
    fs::write(directory.join(PUBLIC_KEY), signer.public_key())?;

    if host {
        let status = std::process::Command::new("openssl")
            .current_dir(directory.canonicalize()?)
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-noenc",
                "-keyout",
                TLS_KEY,
                "-out",
                TLS_CERT,
                "-days",
                "365",
                "-subj",
                "/CN=vnc-pqc.internal",
                "-addext",
                "subjectAltName=DNS:vnc-pqc.internal",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ])
            .status()
            .context("run OpenSSL 3 or later to generate the host certificate")?;
        ensure!(status.success(), "host certificate generation failed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.join(TLS_KEY), fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

pub fn load_signer(directory: &Path) -> Result<Signer> {
    let seed = Zeroizing::new(fs::read(directory.join(SECRET)).context("read device identity")?);
    Ok(Signer::from_seed(&seed)?)
}

pub fn load_public(path: &Path) -> Result<Vec<u8>> {
    let key = fs::read(path).context("read paired device public key")?;
    pqc_kit::signer_key_id(&key)?;
    Ok(key)
}
