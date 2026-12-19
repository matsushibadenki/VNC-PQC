use crate::protocol::{FRAME, FRAME_LIMIT};
use anyhow::{Context, Result, ensure};
use std::io::{Cursor, Read};

const TILE: usize = 128;
pub const MAX_SIDE: usize = 2048;

#[derive(Clone)]
pub struct Pixels {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

impl Pixels {
    pub fn new(width: usize, height: usize, rgba: Vec<u8>) -> Result<Self> {
        size(width, height)?;
        ensure!(rgba.len() == width * height * 4, "invalid pixel buffer");
        Ok(Self {
            width,
            height,
            rgba,
        })
    }
}

fn size(width: usize, height: usize) -> Result<()> {
    ensure!(
        (1..=MAX_SIDE).contains(&width) && (1..=MAX_SIDE).contains(&height),
        "invalid frame dimensions"
    );
    Ok(())
}

#[derive(Default)]
pub struct Encoder {
    previous: Option<Pixels>,
}

impl Encoder {
    pub fn update(&mut self, pixels: Pixels) -> Result<Option<Vec<u8>>> {
        let Pixels {
            width,
            height,
            rgba,
        } = &pixels;
        size(*width, *height)?;
        ensure!(rgba.len() == width * height * 4, "invalid pixel buffer");
        let prior = self
            .previous
            .as_ref()
            .filter(|p| p.width == *width && p.height == *height);
        let mut packet = vec![FRAME];
        packet.extend_from_slice(&(*width as u16).to_be_bytes());
        packet.extend_from_slice(&(*height as u16).to_be_bytes());
        packet.extend_from_slice(&[u8::from(prior.is_none()), 0, 0]);

        let mut count = 0u16;
        let mut tile = Vec::with_capacity(TILE * TILE * 4);
        for y in (0..*height).step_by(TILE) {
            for x in (0..*width).step_by(TILE) {
                let (w, h) = ((*width - x).min(TILE), (*height - y).min(TILE));
                let rows = (y..y + h).map(|row| {
                    let start = (row * width + x) * 4;
                    start..start + w * 4
                });
                if prior
                    .is_some_and(|p| rows.clone().all(|span| rgba[span.clone()] == p.rgba[span]))
                {
                    continue;
                }
                tile.clear();
                for span in rows {
                    tile.extend_from_slice(&rgba[span]);
                }
                let mut png = Vec::new();
                let mut encoder = png::Encoder::new(&mut png, w as u32, h as u32);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                encoder.set_compression(png::Compression::Fast);
                encoder.write_header()?.write_image_data(&tile)?;

                packet.extend_from_slice(&(x as u16).to_be_bytes());
                packet.extend_from_slice(&(y as u16).to_be_bytes());
                packet.extend_from_slice(&(png.len() as u32).to_be_bytes());
                packet.extend_from_slice(&png);
                count += 1;
            }
        }
        if count == 0 {
            return Ok(None);
        }
        ensure!(packet.len() <= FRAME_LIMIT, "frame exceeds packet limit");
        packet[6..8].copy_from_slice(&count.to_be_bytes());
        self.previous = Some(pixels);
        Ok(Some(packet))
    }
}

#[derive(Default)]
pub struct Document {
    pixels: Option<Pixels>,
}

impl Document {
    pub fn pixels(&self) -> Option<&Pixels> {
        self.pixels.as_ref()
    }

    pub fn apply(&mut self, packet: &[u8]) -> Result<()> {
        ensure!(
            packet.first() == Some(&FRAME) && packet.len() <= FRAME_LIMIT,
            "invalid frame packet"
        );
        let mut body = Cursor::new(&packet[1..]);
        let width = u16_at(&mut body)?;
        let height = u16_at(&mut body)?;
        size(width, height)?;
        let [reset] = bytes_at(&mut body)?;
        let count = u16_at(&mut body)?;
        let max = width.div_ceil(TILE) * height.div_ceil(TILE);
        ensure!((1..=max).contains(&count), "invalid tile count");
        let mut reset_pixels = None;
        let pixels = match reset {
            1 if count == max => {
                reset_pixels.insert(Pixels::new(width, height, vec![0; width * height * 4])?)
            }
            0 => self
                .pixels
                .as_mut()
                .filter(|p| p.width == width && p.height == height)
                .context("missing frame base")?,
            _ => anyhow::bail!("invalid frame reset"),
        };

        let mut last = None;
        for _ in 0..count {
            let x = u16_at(&mut body)?;
            let y = u16_at(&mut body)?;
            let length = u32::from_be_bytes(bytes_at(&mut body)?) as usize;
            ensure!(
                x < width && y < height && x.is_multiple_of(TILE) && y.is_multiple_of(TILE),
                "invalid tile position"
            );
            ensure!(
                last.is_none_or(|previous| (y, x) > previous),
                "tiles out of order"
            );
            last = Some((y, x));
            let start = body.position() as usize;
            let end = start.checked_add(length).context("invalid tile size")?;
            let data = body.get_ref().get(start..end).context("truncated tile")?;
            body.set_position(end as u64);
            let (w, h) = ((width - x).min(TILE), (height - y).min(TILE));

            let mut decoder = png::Decoder::new(Cursor::new(data));
            decoder.set_limits(png::Limits { bytes: 512 * 1024 });
            let mut reader = decoder.read_info()?;
            let info = reader.info();
            ensure!(
                info.width == w as u32
                    && info.height == h as u32
                    && info.color_type == png::ColorType::Rgba
                    && info.bit_depth == png::BitDepth::Eight
                    && info.animation_control.is_none(),
                "invalid tile format"
            );
            let mut tile = vec![0; w * h * 4];
            reader.next_frame(&mut tile)?;
            reader.finish()?;
            for (row, source) in tile.chunks_exact(w * 4).enumerate() {
                let offset = ((y + row) * width + x) * 4;
                pixels.rgba[offset..offset + w * 4].copy_from_slice(source);
            }
        }
        ensure!(
            body.position() as usize == packet.len() - 1,
            "trailing frame bytes"
        );
        if reset_pixels.is_some() {
            self.pixels = reset_pixels;
        }
        Ok(())
    }
}

fn bytes_at<const N: usize>(packet: &mut Cursor<&[u8]>) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    packet.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn u16_at(packet: &mut Cursor<&[u8]>) -> Result<usize> {
    Ok(u16::from_be_bytes(bytes_at(packet)?) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_delta_and_idle_are_consistent() -> Result<()> {
        let mut encoder = Encoder::default();
        let mut document = Document::default();
        let mut pixels = Pixels::new(130, 129, vec![100; 130 * 129 * 4])?;
        let reset = encoder.update(pixels.clone())?.unwrap();
        document.apply(&reset)?;
        assert_eq!(document.pixels().unwrap().rgba, pixels.rgba);
        assert!(encoder.update(pixels.clone())?.is_none());
        pixels.rgba[130 * 128 * 4] = 42;
        let delta = encoder.update(pixels.clone())?.unwrap();
        assert!(Document::default().apply(&delta).is_err());
        document.apply(&delta)?;
        assert_eq!(document.pixels().unwrap().rgba, pixels.rgba);
        assert!(document.apply(&delta[..delta.len() - 1]).is_err());
        Ok(())
    }
}
