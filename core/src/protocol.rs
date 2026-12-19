use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const APPROVED: u8 = 1;
pub const CLOSED: u8 = 2;
pub const INPUT: u8 = 3;
pub const PING: u8 = 4;
pub const FRAME: u8 = 16;
pub const DENIED: u8 = 17;
pub const SFRAME: u8 = 18;
pub const FRAME_LIMIT: usize = 20 * 1024 * 1024;
pub const WIRE_LIMIT: usize = FRAME_LIMIT + 40;
pub const INPUT_LIMIT: usize = 1024;
pub const COORD_MAX: u16 = 10_000;
pub const HEARTBEAT: Duration = Duration::from_secs(5);
pub const PEER_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Mode {
    View = 1,
    Control = 2,
}

impl TryFrom<u8> for Mode {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::View),
            2 => Ok(Self::Control),
            _ => anyhow::bail!("unknown session mode"),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Move {
        x: u16,
        y: u16,
    },
    Button {
        x: u16,
        y: u16,
        button: u8,
        down: bool,
    },
    Scroll {
        x: u16,
        y: u16,
        dx: i16,
        dy: i16,
    },
    Key {
        code: String,
        down: bool,
    },
    Release,
}

impl Input {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut packet = vec![INPUT];
        serde_json::to_writer(&mut packet, self)?;
        Ok(packet)
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Move { x, y } => point(*x, *y),
            Self::Button { x, y, button, .. } => {
                ensure!(*button <= 2, "invalid button");
                point(*x, *y)
            }
            Self::Scroll { x, y, dx, dy } => {
                ensure!(
                    dx.unsigned_abs() <= 120 && dy.unsigned_abs() <= 120,
                    "invalid scroll"
                );
                point(*x, *y)
            }
            Self::Key { code, .. } => {
                ensure!(
                    !code.is_empty()
                        && code.len() <= 32
                        && code.bytes().all(|c| c.is_ascii_alphanumeric()),
                    "invalid key code"
                );
                Ok(())
            }
            Self::Release => Ok(()),
        }
    }
}

fn point(x: u16, y: u16) -> Result<()> {
    ensure!(x <= COORD_MAX && y <= COORD_MAX, "invalid coordinates");
    Ok(())
}

pub async fn read_packet(reader: &mut (impl AsyncRead + Unpin), limit: usize) -> Result<Vec<u8>> {
    let len = reader.read_u32().await? as usize;
    ensure!(len > 0 && len <= limit, "invalid packet size");
    let mut packet = vec![0; len];
    reader.read_exact(&mut packet).await?;
    Ok(packet)
}

pub async fn write_packet(writer: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> Result<()> {
    ensure!(
        !packet.is_empty() && packet.len() <= WIRE_LIMIT,
        "invalid packet size"
    );
    writer.write_u32(packet.len() as u32).await?;
    writer.write_all(packet).await?;
    writer.flush().await?;
    Ok(())
}
