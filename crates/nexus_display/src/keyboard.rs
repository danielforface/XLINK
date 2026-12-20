//! Full Windows keyboard bridge for the native minifb viewer.
//!
//! The old A-Z/0-9 only table dropped punctuation completely. This bridge
//! transports WM_CHAR Unicode text (correct across Israeli/US/European
//! layouts) independently of real key transitions (shortcuts, modifiers,
//! navigation, function keys, numpad). It tracks forwarded downs so focus
//! loss and window recreation cannot strand modifiers on the remote Host.
use minifb::{InputCallback, Key, KeyRepeat, Window};
use std::{cell::RefCell, collections::HashSet, rc::Rc};
use tokio::sync::mpsc::Sender;
use crate::ViewerInputEvent;

const MAX_TEXT_SCALARS: usize = 64;

struct CharacterCallback {
    chars: Rc<RefCell<Vec<u32>>>,
    pending_high_surrogate: Option<u16>,
}

fn decode_wm_char(value: u32, pending: &mut Option<u16>) -> Option<u32> {
    // Windows WM_CHAR can deliver supplementary Unicode as a *pair* of
    // 16-bit surrogate messages. minifb may surface those separately.
    if let Some(high) = pending.take() {
        if (0xDC00..=0xDFFF).contains(&value) {
            return Some(
                0x10000 + (((high as u32) - 0xD800) << 10)
                    + (value - 0xDC00)
            );
        }
    }
    if (0xD800..=0xDBFF).contains(&value) {
        *pending = Some(value as u16);
        None
    } else if (0xDC00..=0xDFFF).contains(&value) {
        None // invalid orphaned low surrogate
    } else {
        char::from_u32(value).map(|_| value)
    }
}

impl InputCallback for CharacterCallback {
    fn add_char(&mut self, unicode: u32) {
        let Some(codepoint) =
            decode_wm_char(unicode, &mut self.pending_high_surrogate)
        else { return };
        // Keep the queue bounded even when a slow QUIC connection backs up.
        let mut chars = self.chars.borrow_mut();
        if chars.len() < 512 {
            chars.push(codepoint);
        }
    }
}

pub(super) struct KeyboardBridge {
    characters: Rc<RefCell<Vec<u32>>>,
    forwarded: HashSet<Key>,
    last_active: bool,
    physical_mode: bool,
}

impl KeyboardBridge {
    pub(super) fn attach(window: &mut Window) -> Self {
        let characters = Rc::new(RefCell::new(Vec::with_capacity(32)));
        window.set_input_callback(Box::new(CharacterCallback {
            chars: Rc::clone(&characters),
            pending_high_surrogate: None,
        }));
        Self {
            characters,
            forwarded: HashSet::new(),
            last_active: true,
            physical_mode: false,
        }
    }

    pub(super) fn set_physical_mode(
        &mut self, enabled: bool, sender: &Sender<ViewerInputEvent>
    ) {
        if self.physical_mode != enabled {
            self.release_all(sender);
            self.physical_mode = enabled;
        }
    }

    pub(super) fn physical_mode(&self) -> bool { self.physical_mode }

    pub(super) fn release_all(&mut self, sender: &Sender<ViewerInputEvent>) {
        for key in self.forwarded.drain() {
            if let Some(vk) = virtual_key(key) {
                let _ = sender.blocking_send(ViewerInputEvent::Keyboard {
                    virtual_key: vk, pressed: false,
                });
            }
        }
        self.characters.borrow_mut().clear();
    }

    pub(super) fn capture(&mut self, window: &mut Window, sender: &Sender<ViewerInputEvent>) {
        let active = window.is_active();
        if !active {
            if self.last_active {
                self.release_all(sender);
            } else {
                self.characters.borrow_mut().clear();
            }
            self.last_active = false;
            return;
        }
        self.last_active = true;

        // minifb delivers WM_CHAR through InputCallback. It preserves the
        // character actually produced by the technician's active layout,
        // including Shift symbols, AltGr, dead-key composition and Unicode.
        let received = std::mem::take(&mut *self.characters.borrow_mut());
        let text = normalize_text(&received);
        if !self.physical_mode && !text.is_empty() {
            for chunk in chunks(&text, MAX_TEXT_SCALARS) {
                if sender.blocking_send(
                    ViewerInputEvent::TextInput { text: chunk }
                ).is_err() {
                    return;
                }
            }
        }

        let ctrl = window.is_key_down(Key::LeftCtrl)
            || window.is_key_down(Key::RightCtrl);
        let alt = window.is_key_down(Key::LeftAlt)
            || window.is_key_down(Key::RightAlt);
        let super_key = window.is_key_down(Key::LeftSuper)
            || window.is_key_down(Key::RightSuper);
        // Ctrl/Alt/Win combinations are real key combinations rather than
        // plain text; AltGr with a produced Unicode character is text instead.
        let shortcut = ctrl || alt || super_key;
        let altgr_text = !text.is_empty()
            && window.is_key_down(Key::RightAlt);

        for key in window.get_keys_pressed(KeyRepeat::No) {
            if (!self.physical_mode && is_local_viewer_shortcut(key))
                || virtual_key(key).is_none() {
                continue;
            }
            if !self.physical_mode && is_character_key(key)
                && (!shortcut || altgr_text) {
                // The corresponding WM_CHAR has already been forwarded.
                // If it is a dead key, defer until its composed character.
                continue;
            }
            if altgr_text && matches!(key, Key::LeftCtrl | Key::RightAlt) {
                // AltGr is a text modifier on many keyboard layouts. Avoid
                // turning an AltGr character into Ctrl+Alt shortcut remotely.
                continue;
            }
            if self.forwarded.insert(key) {
                if let Some(virtual_key) = virtual_key(key) {
                    if sender.blocking_send(ViewerInputEvent::Keyboard {
                        virtual_key, pressed: true,
                    }).is_err() {
                        return;
                    }
                }
            }
        }

        for key in window.get_keys_released() {
            if self.forwarded.remove(&key) {
                if let Some(virtual_key) = virtual_key(key) {
                    if sender.blocking_send(ViewerInputEvent::Keyboard {
                        virtual_key, pressed: false,
                    }).is_err() { return; }
                }
            }
        }
    }
}

fn normalize_text(chars: &[u32]) -> String {
    chars.iter().filter_map(|value| char::from_u32(*value))
        .filter(|value| !value.is_control())
        .collect()
}

fn chunks(text: &str, limit: usize) -> Vec<String> {
    let mut result = Vec::new();
    let mut part = String::new();
    for ch in text.chars() {
        if part.chars().count() == limit {
            result.push(std::mem::take(&mut part));
        }
        part.push(ch);
    }
    if !part.is_empty() { result.push(part); }
    result
}

fn is_local_viewer_shortcut(key: Key) -> bool {
    matches!(key,
        Key::F2 | Key::F3 | Key::F4 | Key::F5 | Key::F6 |
        Key::F7 | Key::F8 | Key::F9 | Key::F10 |
        Key::F11 | Key::F12)
}

fn is_character_key(key: Key) -> bool {
    matches!(key,
        Key::A | Key::B | Key::C | Key::D | Key::E | Key::F |
        Key::G | Key::H | Key::I | Key::J | Key::K | Key::L |
        Key::M | Key::N | Key::O | Key::P | Key::Q | Key::R |
        Key::S | Key::T | Key::U | Key::V | Key::W | Key::X |
        Key::Y | Key::Z |
        Key::Key0 | Key::Key1 | Key::Key2 | Key::Key3 |
        Key::Key4 | Key::Key5 | Key::Key6 | Key::Key7 |
        Key::Key8 | Key::Key9 |
        Key::Apostrophe | Key::Backquote | Key::Backslash |
        Key::Comma | Key::Equal | Key::LeftBracket | Key::Minus |
        Key::Period | Key::RightBracket | Key::Semicolon |
        Key::Slash | Key::Space |
        Key::NumPad0 | Key::NumPad1 | Key::NumPad2 |
        Key::NumPad3 | Key::NumPad4 | Key::NumPad5 |
        Key::NumPad6 | Key::NumPad7 | Key::NumPad8 |
        Key::NumPad9 | Key::NumPadDot |
        Key::NumPadSlash | Key::NumPadAsterisk |
        Key::NumPadMinus | Key::NumPadPlus)
}

/// Windows Virtual-Key mapping for every minifb 0.27 physical key except
/// Unknown/Count and local-only viewer shortcuts. OEM keys pass through their
/// hardware positions; text uses WM_CHAR/KEYEVENTF_UNICODE, not OEM key codes.
fn virtual_key(key: Key) -> Option<u16> {
    match key {
        Key::A => Some(0x41), Key::B => Some(0x42),
        Key::C => Some(0x43), Key::D => Some(0x44),
        Key::E => Some(0x45), Key::F => Some(0x46),
        Key::G => Some(0x47), Key::H => Some(0x48),
        Key::I => Some(0x49), Key::J => Some(0x4A),
        Key::K => Some(0x4B), Key::L => Some(0x4C),
        Key::M => Some(0x4D), Key::N => Some(0x4E),
        Key::O => Some(0x4F), Key::P => Some(0x50),
        Key::Q => Some(0x51), Key::R => Some(0x52),
        Key::S => Some(0x53), Key::T => Some(0x54),
        Key::U => Some(0x55), Key::V => Some(0x56),
        Key::W => Some(0x57), Key::X => Some(0x58),
        Key::Y => Some(0x59), Key::Z => Some(0x5A),
        Key::Key0 => Some(0x30), Key::Key1 => Some(0x31),
        Key::Key2 => Some(0x32), Key::Key3 => Some(0x33),
        Key::Key4 => Some(0x34), Key::Key5 => Some(0x35),
        Key::Key6 => Some(0x36), Key::Key7 => Some(0x37),
        Key::Key8 => Some(0x38), Key::Key9 => Some(0x39),

        Key::Apostrophe => Some(0xDE), Key::Backquote => Some(0xC0),
        Key::Backslash => Some(0xDC), Key::Comma => Some(0xBC),
        Key::Equal => Some(0xBB), Key::LeftBracket => Some(0xDB),
        Key::Minus => Some(0xBD), Key::Period => Some(0xBE),
        Key::RightBracket => Some(0xDD), Key::Semicolon => Some(0xBA),
        Key::Slash => Some(0xBF),

        Key::Backspace => Some(0x08), Key::Delete => Some(0x2E),
        Key::End => Some(0x23), Key::Enter => Some(0x0D),
        Key::Escape => Some(0x1B), Key::Home => Some(0x24),
        Key::Insert => Some(0x2D), Key::Menu => Some(0x5D),
        Key::PageDown => Some(0x22), Key::PageUp => Some(0x21),
        Key::Pause => Some(0x13), Key::Space => Some(0x20),
        Key::Tab => Some(0x09), Key::NumLock => Some(0x90),
        Key::CapsLock => Some(0x14), Key::ScrollLock => Some(0x91),
        Key::Left => Some(0x25), Key::Right => Some(0x27),
        Key::Up => Some(0x26), Key::Down => Some(0x28),
        Key::LeftShift => Some(0xA0), Key::RightShift => Some(0xA1),
        Key::LeftCtrl => Some(0xA2), Key::RightCtrl => Some(0xA3),
        Key::LeftAlt => Some(0xA4), Key::RightAlt => Some(0xA5),
        Key::LeftSuper => Some(0x5B), Key::RightSuper => Some(0x5C),

        Key::NumPad0 => Some(0x60), Key::NumPad1 => Some(0x61),
        Key::NumPad2 => Some(0x62), Key::NumPad3 => Some(0x63),
        Key::NumPad4 => Some(0x64), Key::NumPad5 => Some(0x65),
        Key::NumPad6 => Some(0x66), Key::NumPad7 => Some(0x67),
        Key::NumPad8 => Some(0x68), Key::NumPad9 => Some(0x69),
        Key::NumPadDot => Some(0x6E), Key::NumPadSlash => Some(0x6F),
        Key::NumPadAsterisk => Some(0x6A),
        Key::NumPadMinus => Some(0x6D), Key::NumPadPlus => Some(0x6B),
        Key::NumPadEnter => Some(0x0D),

        Key::F1 => Some(0x70), Key::F2 => Some(0x71),
        Key::F3 => Some(0x72), Key::F4 => Some(0x73),
        Key::F5 => Some(0x74), Key::F6 => Some(0x75),
        Key::F7 => Some(0x76), Key::F8 => Some(0x77),
        Key::F9 => Some(0x78), Key::F10 => Some(0x79),
        Key::F11 => Some(0x7A), Key::F12 => Some(0x7B),
        Key::F13 => Some(0x7C), Key::F14 => Some(0x7D),
        Key::F15 => Some(0x7E),
        Key::Unknown | Key::Count => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punctuation_and_numpad_are_not_silently_dropped() {
        let required = [
            (Key::Minus, 0xBD), (Key::Backslash, 0xDC),
            (Key::Equal, 0xBB), (Key::Apostrophe, 0xDE),
            (Key::Backquote, 0xC0), (Key::Slash, 0xBF),
            (Key::LeftBracket, 0xDB), (Key::RightBracket, 0xDD),
            (Key::Semicolon, 0xBA), (Key::Comma, 0xBC),
            (Key::Period, 0xBE),
            (Key::NumPadMinus, 0x6D), (Key::NumPadPlus, 0x6B),
            (Key::NumPadSlash, 0x6F), (Key::NumPadAsterisk, 0x6A),
        ];
        for (key, vk) in required {
            assert_eq!(virtual_key(key), Some(vk), "{key:?} omitted");
            assert!(is_character_key(key));
        }
    }

    #[test]
    fn extended_navigation_and_modifier_sides_are_distinct() {
        assert_eq!(virtual_key(Key::LeftShift), Some(0xA0));
        assert_eq!(virtual_key(Key::RightShift), Some(0xA1));
        assert_eq!(virtual_key(Key::LeftCtrl), Some(0xA2));
        assert_eq!(virtual_key(Key::RightCtrl), Some(0xA3));
        assert_eq!(virtual_key(Key::RightAlt), Some(0xA5));
        assert_eq!(virtual_key(Key::LeftSuper), Some(0x5B));
        assert_eq!(virtual_key(Key::PageDown), Some(0x22));
        assert_eq!(virtual_key(Key::Delete), Some(0x2E));
        assert_eq!(virtual_key(Key::F13), Some(0x7C));
    }

    #[test]
    fn windows_surrogate_pair_is_combined_even_across_callback_frames() {
        let mut pending = None;
        assert_eq!(decode_wm_char(0xD83D, &mut pending), None);
        assert_eq!(pending, Some(0xD83D));
        assert_eq!(decode_wm_char(0xDE00, &mut pending), Some(0x1F600));
        assert_eq!(pending, None);
        assert_eq!(decode_wm_char(0xDE00, &mut pending), None);
        assert_eq!(decode_wm_char('ש' as u32, &mut pending), Some('ש' as u32));
    }

    #[test]
    fn unicode_preserves_punctuation_rtl_and_non_bmp() {
        let text = "\u{002D}\u{007C}\u{0024}\u{20AA}\u{05D0}\u{1F600}";
        let units: Vec<u32> = text.chars().map(|c| c as u32).collect();
        assert_eq!(normalize_text(&units), text);
        assert_eq!(normalize_text(&[0, 10, 13, 0x1F, 0x110000]), "");
    }

    #[test]
    fn chunks_preserve_utf8_scalar_boundaries() {
        let value = "ש".repeat(130);
        let chunks = chunks(&value, 64);
        assert_eq!(chunks.iter().map(|s| s.chars().count()).collect::<Vec<_>>(),
                   vec![64, 64, 2]);
        assert_eq!(chunks.join(""), value);
    }

    #[test]
    fn viewer_shortcuts_cannot_accidentally_reach_host() {
        assert!(is_local_viewer_shortcut(Key::F2));
        assert!(is_local_viewer_shortcut(Key::F11));
        assert!(is_local_viewer_shortcut(Key::F12));
        assert!(!is_local_viewer_shortcut(Key::F1));
    }
}
