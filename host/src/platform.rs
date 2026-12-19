use anyhow::Result;
use vnc_core::{frame::Pixels, protocol::Input};

#[derive(Clone, Copy)]
pub enum Capture {
    Synthetic,
    #[cfg(target_os = "macos")]
    Desktop(u32),
}

impl Capture {
    pub fn from_flag(synthetic: bool) -> Result<Self> {
        if synthetic {
            return Ok(Self::Synthetic);
        }
        #[cfg(target_os = "macos")]
        {
            anyhow::ensure!(
                unsafe { mac::vnc_screen_allowed() },
                "Screen Recording permission is required. Run vnc-host permissions and relaunch."
            );
            Ok(Self::Desktop(unsafe { mac::vnc_display() }))
        }
        #[cfg(not(target_os = "macos"))]
        anyhow::bail!("live capture requires macOS 14 or later");
    }

    pub fn pixels(self, tick: usize) -> Result<Pixels> {
        match self {
            Self::Synthetic => {
                let (width, height) = (640, 360);
                let mut rgba = vec![0; width * height * 4];
                let offset = tick % 60 * 8;
                for (index, pixel) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                    let (x, y) = (index % width, index / width);
                    let moving = (offset..offset + 80).contains(&x) && (140..220).contains(&y);
                    let color = if moving {
                        [173, 157, 255]
                    } else {
                        [26, (30 + y / 5) as u8, (55 + x / 9) as u8]
                    };
                    pixel.copy_from_slice(&[color[0], color[1], color[2], 255]);
                }
                Pixels::new(width, height, rgba)
            }
            #[cfg(target_os = "macos")]
            Self::Desktop(display) => mac::pixels(display),
        }
    }

    pub fn input(self) -> Result<Controls> {
        match self {
            Self::Synthetic => Ok(Controls::Synthetic),
            #[cfg(target_os = "macos")]
            Self::Desktop(display) => mac::Controls::new(display).map(Controls::Desktop),
        }
    }
}

pub enum Controls {
    Synthetic,
    #[cfg(target_os = "macos")]
    Desktop(mac::Controls),
}

impl Controls {
    pub fn apply(&mut self, event: Input) -> Result<()> {
        match self {
            Self::Synthetic => {
                drop(event);
                Ok(())
            }
            #[cfg(target_os = "macos")]
            Self::Desktop(controls) => controls.apply(event),
        }
    }
}

pub fn permissions() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let screen = unsafe { mac::vnc_request_screen() };
        let input = unsafe { mac::vnc_request_input() };
        println!("Screen Recording: {screen}; input posting: {input}");
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    anyhow::bail!("desktop permissions are available on macOS")
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::{
        collections::BTreeSet,
        time::{Duration, Instant},
    };
    use vnc_core::frame::MAX_SIDE;

    unsafe extern "C" {
        pub fn vnc_request_screen() -> bool;
        pub fn vnc_screen_allowed() -> bool;
        pub fn vnc_input_allowed() -> bool;
        pub fn vnc_request_input() -> bool;
        pub fn vnc_display() -> u32;
        fn vnc_dimensions(display: u32, width: *mut usize, height: *mut usize);
        fn vnc_capture(display: u32, width: usize, height: usize, rgba: *mut u8) -> bool;
        fn vnc_mouse(display: u32, x: u16, y: u16, button: u8, action: u8, flags: u64, clicks: i64);
        fn vnc_wheel(display: u32, x: u16, y: u16, dx: i16, dy: i16, flags: u64);
        fn vnc_key(key: u16, down: bool, flags: u64, modifier: bool);
    }

    pub fn pixels(display: u32) -> Result<Pixels> {
        let (mut width, mut height) = (0usize, 0usize);
        // The native function writes both dimensions through valid pointers.
        unsafe { vnc_dimensions(display, &mut width, &mut height) };
        let max = width.max(height);
        anyhow::ensure!(width > 0 && height > 0, "display unavailable");
        if max > MAX_SIDE {
            width = (width * MAX_SIDE / max).max(1);
            height = (height * MAX_SIDE / max).max(1);
        }
        let mut rgba = vec![0; width * height * 4];
        // Capture writes exactly four bytes per pixel into this allocation.
        let ok = unsafe { vnc_capture(display, width, height, rgba.as_mut_ptr()) };
        anyhow::ensure!(ok, "screen capture failed or permission was revoked");
        Pixels::new(width, height, rgba)
    }

    pub struct Controls {
        display: u32,
        keys: BTreeSet<u16>,
        buttons: [bool; 3],
        point: (u16, u16),
        click: Option<(Instant, u8, u16, u16, i64)>,
    }

    impl Controls {
        pub fn new(display: u32) -> Result<Self> {
            anyhow::ensure!(
                unsafe { vnc_input_allowed() },
                "Accessibility permission is required for control"
            );
            Ok(Self {
                display,
                keys: BTreeSet::new(),
                buttons: [false; 3],
                point: (0, 0),
                click: None,
            })
        }

        fn flags(&self) -> u64 {
            self.keys
                .iter()
                .fold(0, |flags, code| flags | modifier(*code))
        }

        fn mouse(&self, button: u8, action: u8, clicks: i64) {
            let (x, y) = self.point;
            unsafe { vnc_mouse(self.display, x, y, button, action, self.flags(), clicks) };
        }

        pub fn apply(&mut self, event: Input) -> Result<()> {
            anyhow::ensure!(
                unsafe { vnc_input_allowed() && vnc_display() == self.display },
                "input permission or display changed"
            );
            match event {
                Input::Move { x, y } => {
                    self.point = (x, y);
                    match self.buttons.iter().position(|pressed| *pressed) {
                        Some(button) => self.mouse(button as u8, 3, 0),
                        None => self.mouse(0, 0, 0),
                    }
                }
                Input::Button { x, y, button, down } => {
                    self.point = (x, y);
                    let button = match button {
                        1 => 2,
                        2 => 1,
                        _ => 0,
                    };
                    if self.buttons[button as usize] == down {
                        return Ok(());
                    }
                    self.buttons[button as usize] = down;
                    if down {
                        let count = self
                            .click
                            .filter(|(at, last, px, py, _)| {
                                at.elapsed() < Duration::from_millis(500)
                                    && *last == button
                                    && px.abs_diff(x) < 40
                                    && py.abs_diff(y) < 40
                            })
                            .map_or(1, |(_, _, _, _, count)| (count + 1).min(3));
                        self.click = Some((Instant::now(), button, x, y, count));
                    }
                    self.mouse(
                        button,
                        if down { 1 } else { 2 },
                        self.click.map_or(1, |entry| entry.4),
                    );
                }
                Input::Scroll { x, y, dx, dy } => {
                    self.point = (x, y);
                    unsafe { vnc_wheel(self.display, x, y, dx, dy, self.flags()) };
                }
                Input::Key { code, down } => {
                    if let Some(key) = key_code(&code) {
                        let changed = if down {
                            self.keys.insert(key)
                        } else {
                            self.keys.remove(&key)
                        };
                        if changed || (down && modifier(key) == 0) {
                            unsafe { vnc_key(key, down, self.flags(), modifier(key) != 0) };
                        }
                    }
                }
                Input::Release => self.release(),
            }
            Ok(())
        }

        fn release(&mut self) {
            for key in std::mem::take(&mut self.keys) {
                unsafe { vnc_key(key, false, 0, modifier(key) != 0) };
            }
            for (index, pressed) in std::mem::take(&mut self.buttons).into_iter().enumerate() {
                if pressed {
                    self.mouse(index as u8, 2, 1);
                }
            }
            self.click = None;
        }
    }

    impl Drop for Controls {
        fn drop(&mut self) {
            self.release();
        }
    }

    fn modifier(code: u16) -> u64 {
        match code {
            55 | 54 => 1 << 20,
            56 | 60 => 1 << 17,
            58 | 61 => 1 << 19,
            59 | 62 => 1 << 18,
            _ => 0,
        }
    }

    fn key_code(code: &str) -> Option<u16> {
        // Browser KeyboardEvent.code uses physical key positions.
        Some(match code {
            "KeyA" => 0,
            "KeyS" => 1,
            "KeyD" => 2,
            "KeyF" => 3,
            "KeyH" => 4,
            "KeyG" => 5,
            "KeyZ" => 6,
            "KeyX" => 7,
            "KeyC" => 8,
            "KeyV" => 9,
            "KeyB" => 11,
            "KeyQ" => 12,
            "KeyW" => 13,
            "KeyE" => 14,
            "KeyR" => 15,
            "KeyY" => 16,
            "KeyT" => 17,
            "Digit1" => 18,
            "Digit2" => 19,
            "Digit3" => 20,
            "Digit4" => 21,
            "Digit6" => 22,
            "Digit5" => 23,
            "Equal" => 24,
            "Digit9" => 25,
            "Digit7" => 26,
            "Minus" => 27,
            "Digit8" => 28,
            "Digit0" => 29,
            "BracketRight" => 30,
            "KeyO" => 31,
            "KeyU" => 32,
            "BracketLeft" => 33,
            "KeyI" => 34,
            "KeyP" => 35,
            "Enter" => 36,
            "KeyL" => 37,
            "KeyJ" => 38,
            "Quote" => 39,
            "KeyK" => 40,
            "Semicolon" => 41,
            "Backslash" => 42,
            "Comma" => 43,
            "Slash" => 44,
            "KeyN" => 45,
            "KeyM" => 46,
            "Period" => 47,
            "Tab" => 48,
            "Space" => 49,
            "Backquote" => 50,
            "Backspace" => 51,
            "Escape" => 53,
            "MetaRight" => 54,
            "MetaLeft" => 55,
            "ShiftLeft" => 56,
            "AltLeft" => 58,
            "ControlLeft" => 59,
            "ShiftRight" => 60,
            "AltRight" => 61,
            "ControlRight" => 62,
            "NumpadEnter" => 76,
            "F5" => 96,
            "F6" => 97,
            "F7" => 98,
            "F3" => 99,
            "F8" => 100,
            "F9" => 101,
            "F11" => 103,
            "F10" => 109,
            "F12" => 111,
            "Home" => 115,
            "PageUp" => 116,
            "Delete" => 117,
            "F4" => 118,
            "End" => 119,
            "F2" => 120,
            "PageDown" => 121,
            "F1" => 122,
            "ArrowLeft" => 123,
            "ArrowRight" => 124,
            "ArrowDown" => 125,
            "ArrowUp" => 126,
            _ => return None,
        })
    }
}
