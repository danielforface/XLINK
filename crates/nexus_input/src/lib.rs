use anyhow::{anyhow, Result};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;
use windows::core::{Error as WindowsError, PCWSTR};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_MOVE, MOUSEEVENTF_VIRTUALDESK,
    MOUSEINPUT, VIRTUAL_KEY, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, MessageBoxW, IDNO, IDYES, MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST,
    MB_YESNO, SM_CXSCREEN, SM_CYSCREEN,
};

pub const WINDOWS_ABSOLUTE_MAX: i32 = 65_535;
const SESSION_INACTIVE: u8 = 0;
const SESSION_PENDING: u8 = 1;
const SESSION_ACTIVE: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Inactive,
    PendingConsent,
    Active,
}

#[derive(Debug, Clone)]
pub struct MousePreview {
    pub absolute_x: i32,
    pub absolute_y: i32,
    pub desktop_x: i32,
    pub desktop_y: i32,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct KeyboardPreview {
    pub virtual_key: Option<u16>,
    pub scan_code: Option<u16>,
    pub pressed: bool,
    pub flags: u32,
}

#[derive(Debug)]
pub struct InputController {
    desktop_width: i32,
    desktop_height: i32,
    state: AtomicU8,
    pressed_keys: Mutex<HashSet<u16>>,
    pressed_buttons: Mutex<HashSet<u8>>,
}

impl InputController {
    pub fn new() -> Result<Self> {
        let (desktop_width, desktop_height) = desktop_dimensions()
            .ok_or_else(|| anyhow!("failed to query desktop dimensions"))?;

        Ok(Self {
            desktop_width,
            desktop_height,
            state: AtomicU8::new(SESSION_INACTIVE),
            pressed_keys: Mutex::new(HashSet::new()),
            pressed_buttons: Mutex::new(HashSet::new()),
        })
    }

    pub fn set_state(&self, state: SessionState) {
        self.state.store(state_to_u8(state), Ordering::Release);
        if state != SessionState::Active {
            self.release_held_keys();
            self.release_held_buttons();
        }
    }

    pub fn release_all(&self) {
        self.release_held_keys();
        self.release_held_buttons();
    }

    fn release_held_keys(&self) {
        if let Ok(mut keys) = self.pressed_keys.lock() {
            for key in keys.drain() {
                let input = INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(key),
                            wScan: 0,
                            dwFlags: KEYEVENTF_KEYUP,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                let _ = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
            }
        }
    }

    fn release_held_buttons(&self) {
        if let Ok(mut buttons) = self.pressed_buttons.lock() {
            for button in buttons.drain() {
                let flags = match button {
                    0 => MOUSEEVENTF_LEFTUP,
                    1 => MOUSEEVENTF_RIGHTUP,
                    2 => MOUSEEVENTF_MIDDLEUP,
                    _ => continue,
                };
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0, dy: 0, mouseData: 0,
                            dwFlags: flags, time: 0, dwExtraInfo: 0,
                        },
                    },
                };
                let _ = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
            }
        }
    }

    pub fn state(&self) -> SessionState {
        u8_to_state(self.state.load(Ordering::Acquire))
    }

    pub fn preview_mouse_move(&self, normalized_x: f32, normalized_y: f32) -> Result<MousePreview> {
        self.ensure_active()?;

        build_mouse_preview(normalized_x, normalized_y, self.desktop_width, self.desktop_height)
    }

    pub fn inject_mouse_move(&self, normalized_x: f32, normalized_y: f32) -> Result<MousePreview> {
        self.ensure_active()?;

        let preview = build_mouse_preview(normalized_x, normalized_y, self.desktop_width, self.desktop_height)?;
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: preview.absolute_x,
                    dy: preview.absolute_y,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };

        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        if sent != 1 {
            let error = WindowsError::from_win32();
            return Err(anyhow!(
                "SendInput mouse move failed: sent {sent}/1, code {:?}, message {}",
                error.code(),
                error.message()
            ));
        }

        Ok(preview)
    }

    /// Inject button transitions only while the on-screen approved session is active.
    /// button: 0 = left, 1 = right, 2 = middle.
    pub fn inject_mouse_button(&self, button: u8, pressed: bool) -> Result<()> {
        self.ensure_active()?;
        let flags = match (button, pressed) {
            (0, true) => MOUSEEVENTF_LEFTDOWN,
            (0, false) => MOUSEEVENTF_LEFTUP,
            (1, true) => MOUSEEVENTF_RIGHTDOWN,
            (1, false) => MOUSEEVENTF_RIGHTUP,
            (2, true) => MOUSEEVENTF_MIDDLEDOWN,
            (2, false) => MOUSEEVENTF_MIDDLEUP,
            _ => return Err(anyhow!("unsupported remote mouse button {button}")),
        };
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        if sent != 1 {
            return Err(anyhow!("SendInput mouse button failed: {}", WindowsError::from_win32()));
        }
        if let Ok(mut buttons) = self.pressed_buttons.lock() {
            if pressed {
                buttons.insert(button);
            } else {
                buttons.remove(&button);
            }
        }
        Ok(())
    }

    pub fn preview_virtual_key_event(
        &self,
        virtual_key: u16,
        pressed: bool,
    ) -> Result<KeyboardPreview> {
        self.ensure_active()?;

        if virtual_key == 0 {
            return Err(anyhow!("virtual key must be non-zero"));
        }

        let flags = if pressed { 0 } else { KEYEVENTF_KEYUP.0 };
        Ok(KeyboardPreview {
            virtual_key: Some(virtual_key),
            scan_code: None,
            pressed,
            flags,
        })
    }

    pub fn inject_virtual_key_event(&self, virtual_key: u16, pressed: bool) -> Result<KeyboardPreview> {
        self.ensure_active()?;
        let preview = self.preview_virtual_key_event(virtual_key, pressed)?;

        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(virtual_key),
                    wScan: 0,
                    dwFlags: if pressed { Default::default() } else { KEYEVENTF_KEYUP },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };

        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        if sent != 1 {
            let error = WindowsError::from_win32();
            return Err(anyhow!(
                "SendInput virtual-key event failed: sent {sent}/1, code {:?}, message {}",
                error.code(),
                error.message()
            ));
        }

        if let Ok(mut keys) = self.pressed_keys.lock() {
            if pressed {
                keys.insert(virtual_key);
            } else {
                keys.remove(&virtual_key);
            }
        }
        Ok(preview)
    }

    pub fn preview_scan_code_event(&self, scan_code: u16, pressed: bool) -> Result<KeyboardPreview> {
        self.ensure_active()?;

        if scan_code == 0 {
            return Err(anyhow!("scan code must be non-zero"));
        }

        let mut flags = KEYEVENTF_SCANCODE.0;
        if !pressed {
            flags |= KEYEVENTF_KEYUP.0;
        }

        Ok(KeyboardPreview {
            virtual_key: None,
            scan_code: Some(scan_code),
            pressed,
            flags,
        })
    }

    pub fn inject_scan_code_event(&self, scan_code: u16, pressed: bool) -> Result<KeyboardPreview> {
        self.ensure_active()?;
        let preview = self.preview_scan_code_event(scan_code, pressed)?;

        let mut flags = KEYEVENTF_SCANCODE;
        if !pressed {
            flags |= KEYEVENTF_KEYUP;
        }

        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: scan_code,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };

        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        if sent != 1 {
            let error = WindowsError::from_win32();
            return Err(anyhow!(
                "SendInput scan-code event failed: sent {sent}/1, code {:?}, message {}",
                error.code(),
                error.message()
            ));
        }

        Ok(preview)
    }

    /// Inject the exact Unicode characters produced by the technician's
    /// active keyboard layout. This bypasses VK/OEM layout differences and
    /// handles extended UTF-16 characters without pressing modifier keys.
    /// Does not grant permission: the active Host session remains mandatory.
    pub fn inject_unicode_text(&self, text: &str) -> Result<usize> {
        self.ensure_active()?;
        let inputs = build_unicode_inputs(text)?;
        let expected = inputs.len() as u32;
        let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
        if sent != expected {
            let err = WindowsError::from_win32();
            return Err(anyhow!(
                "SendInput Unicode text incomplete: {sent}/{expected}, error {err}"
            ));
        }
        Ok(text.chars().count())
    }

    pub fn preview_unicode_text(&self, text: &str) -> Result<usize> {
        self.ensure_active()?;
        let _ = build_unicode_inputs(text)?;
        Ok(text.chars().count())
    }

    pub fn desktop_size(&self) -> (i32, i32) {
        (self.desktop_width, self.desktop_height)
    }

    fn ensure_active(&self) -> Result<()> {
        if self.state() == SessionState::Active {
            Ok(())
        } else {
            Err(anyhow!(
                "input mapping is disabled while session state is {:?}",
                self.state()
            ))
        }
    }
}

impl Drop for InputController {
    fn drop(&mut self) {
        self.release_held_keys();
        self.release_held_buttons();
    }
}

/// Build a single atomic SendInput batch. Supplementary Unicode characters
/// require both UTF-16 surrogate downs before either release.
fn build_unicode_inputs(text: &str) -> Result<Vec<INPUT>> {
    const MAX_TEXT_SCALARS: usize = 64;
    const MAX_TEXT_BYTES: usize = 256;
    if text.is_empty()
        || text.chars().count() > MAX_TEXT_SCALARS
        || text.len() > MAX_TEXT_BYTES
        || text.chars().any(char::is_control)
    {
        return Err(anyhow!("invalid remote Unicode text payload"));
    }
    let mut inputs = Vec::with_capacity(text.encode_utf16().count() * 2);
    for scalar in text.chars() {
        let mut buffer = [0u16; 2];
        let units = scalar.encode_utf16(&mut buffer);
        for &unit in units.iter() {
            inputs.push(make_unicode_input(unit, false));
        }
        for &unit in units.iter() {
            inputs.push(make_unicode_input(unit, true));
        }
    }
    Ok(inputs)
}

fn make_unicode_input(unit: u16, release: bool) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: unit,
                dwFlags: if release {
                    KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
                } else {
                    KEYEVENTF_UNICODE
                },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn desktop_dimensions() -> Option<(i32, i32)> {
    unsafe {
        let width = GetSystemMetrics(SM_CXSCREEN);
        let height = GetSystemMetrics(SM_CYSCREEN);
        if width > 0 && height > 0 {
            Some((width, height))
        } else {
            None
        }
    }
}

fn state_to_u8(state: SessionState) -> u8 {
    match state {
        SessionState::Inactive => SESSION_INACTIVE,
        SessionState::PendingConsent => SESSION_PENDING,
        SessionState::Active => SESSION_ACTIVE,
    }
}

fn u8_to_state(value: u8) -> SessionState {
    match value {
        SESSION_PENDING => SessionState::PendingConsent,
        SESSION_ACTIVE => SessionState::Active,
        _ => SessionState::Inactive,
    }
}

fn build_mouse_preview(
    normalized_x: f32,
    normalized_y: f32,
    desktop_width: i32,
    desktop_height: i32,
) -> Result<MousePreview> {
    if !normalized_x.is_finite() || !normalized_y.is_finite() {
        return Err(anyhow!("normalized coordinates must be finite"));
    }

    let clamped_x = normalized_x.clamp(0.0, 1.0);
    let clamped_y = normalized_y.clamp(0.0, 1.0);
    let absolute_x = (clamped_x * WINDOWS_ABSOLUTE_MAX as f32).round() as i32;
    let absolute_y = (clamped_y * WINDOWS_ABSOLUTE_MAX as f32).round() as i32;
    let desktop_x = ((desktop_width.saturating_sub(1)) as f32 * clamped_x).round() as i32;
    let desktop_y = ((desktop_height.saturating_sub(1)) as f32 * clamped_y).round() as i32;
    let flags = MOUSEEVENTF_MOVE.0 | MOUSEEVENTF_ABSOLUTE.0 | MOUSEEVENTF_VIRTUALDESK.0;

    Ok(MousePreview {
        absolute_x,
        absolute_y,
        desktop_x,
        desktop_y,
        flags,
    })
}

pub fn show_host_consent_dialog(requester_id: &str) -> Result<bool> {
    let message = format!(
        "Remote Support Request: User [{}] is requesting permission to view and interact with your desktop. Do you authorize this session?",
        requester_id
    );
    let title = "NexusP2P Security Consent";

    let message_utf16: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    let title_utf16: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();

    let response = unsafe {
        MessageBoxW(
            None,
            PCWSTR(message_utf16.as_ptr()),
            PCWSTR(title_utf16.as_ptr()),
            MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };

    if response == IDYES {
        Ok(true)
    } else if response == IDNO {
        Ok(false)
    } else {
        Err(anyhow!(
            "MessageBoxW returned unexpected response code: {}",
            response.0
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{build_mouse_preview, u8_to_state, SessionState, WINDOWS_ABSOLUTE_MAX};

    #[test]
    fn unicode_plan_covers_symbols_hebrew_and_non_bmp() {
        let input = super::build_unicode_inputs("-|$€₪אב😀").unwrap();
        let utf16_len = "-|$€₪אב😀".encode_utf16().count();
        assert_eq!(input.len(), utf16_len * 2);
        assert!(input.iter().all(|item| unsafe {
            item.Anonymous.ki.wVk.0 == 0
                && (item.Anonymous.ki.dwFlags.0 & 0x0004) != 0
        }));
        let final_four = &input[input.len()-4..];
        assert!(unsafe { (final_four[0].Anonymous.ki.dwFlags.0 & 0x0002) == 0 });
        assert!(unsafe { (final_four[1].Anonymous.ki.dwFlags.0 & 0x0002) == 0 });
        assert!(unsafe { (final_four[2].Anonymous.ki.dwFlags.0 & 0x0002) != 0 });
        assert!(unsafe { (final_four[3].Anonymous.ki.dwFlags.0 & 0x0002) != 0 });
    }

    #[test]
    fn unicode_input_rejects_invalid_control_and_oversized_payloads() {
        assert!(super::build_unicode_inputs("").is_err());
        assert!(super::build_unicode_inputs("abc\\n").is_ok()); // literal backslash+n
        assert!(super::build_unicode_inputs("abc\n").is_err());
        assert!(super::build_unicode_inputs(&"x".repeat(65)).is_err());
        assert!(super::build_unicode_inputs(&"😀".repeat(65)).is_err());
    }

    #[test]
    fn mouse_preview_clamps_coordinates() {
        let preview = build_mouse_preview(-5.0, 4.0, 1920, 1080).expect("preview generation");

        assert_eq!(preview.absolute_x, 0);
        assert_eq!(preview.absolute_y, WINDOWS_ABSOLUTE_MAX);
        assert_eq!(preview.desktop_x, 0);
        assert_eq!(preview.desktop_y, 1079);
    }

    #[test]
    fn mouse_preview_rejects_nan() {
        let result = build_mouse_preview(f32::NAN, 0.5, 1920, 1080);
        assert!(result.is_err());
    }

    #[test]
    fn unknown_session_state_defaults_to_inactive() {
        assert_eq!(u8_to_state(255), SessionState::Inactive);
    }
}

pub fn show_client_permission_dialog(server_addr: &str, session_id: &str) -> Result<bool> {
    let message = format!(
        "Incoming Access Request: Server [{}] requests access using Session ID [{}]. Do you approve this connection?",
        server_addr, session_id
    );
    let title = "NexusP2P Client Permission";

    let message_utf16: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    let title_utf16: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();

    let response = unsafe {
        MessageBoxW(
            None,
            PCWSTR(message_utf16.as_ptr()),
            PCWSTR(title_utf16.as_ptr()),
            MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };

    if response == IDYES {
        Ok(true)
    } else if response == IDNO {
        Ok(false)
    } else {
        Err(anyhow!(
            "MessageBoxW returned unexpected response code: {}",
            response.0
        ))
    }
}