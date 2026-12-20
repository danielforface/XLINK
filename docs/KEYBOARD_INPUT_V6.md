# XLINK v6 — Complete keyboard pipeline and acceptance

## Root cause corrected

Previously `nexus_display::minifb_key_to_virtual_key` translated only A–Z,
0–9, simple arrows, Enter, Tab, Space and three modifier keys. All punctuation
keys fell through `None`, so `-`, `\\`, `|`, `$`, brackets, quotes,
semicolon, slash, keyboard number-pad keys and layout-specific characters
never reached the Host.

Even mapped letters used only `SimulatedKeyEvent { virtual_key, pressed }`,
which causes the Host's *own keyboard layout* to determine the character.
This is incorrect for a Hebrew/English technician typing into a differently
configured remote Windows computer.

## New dual-channel design

1. **Unicode text mode (default).** The viewer uses minifb's native
   `InputCallback::add_char` from the local operating system (WM_CHAR on
   Windows), preserving the **actual composed Unicode character** independent
   of the Host's installed keyboard layout. The new
   `ControlMessage::SimulatedTextInput` delivers UTF-8 text inside the
   existing authenticated, encrypted QUIC control channel.
2. The Host checks active consent, validates length/control characters,
   converts text to UTF-16, then uses Windows `SendInput` with
   `KEYEVENTF_UNICODE`. Non-BMP symbols use correctly ordered surrogate-pair
   press/release events. **Typed characters are never logged.**
3. **Physical key mode** is available from the native viewer's
   **Keyboard** menu. Every mapped physical key, including punctuation,
   number pad, left/right modifiers and F1–F15, is forwarded as press/release.
   In this mode local F2–F12 hotkeys are disabled so the remote applications
   can receive all physical F keys. Control XLINK from the native menu.
4. Key transitions remain separate for Ctrl/Shift/Alt/Win chords, navigation,
   shortcuts, Delete/Backspace, function keys and non-text actions.
5. On viewer focus loss, closure, mode toggle or viewer recreation, every
   forwarded key is released. Physical down/up transitions are reliably
   delivered instead of silently dropping them under congestion.
6. The control protocol version and iroh ALPN have been advanced to **v6**;
   both endpoints must use this version. Old versions are not allowed to
   silently decode incompatible text control messages.

## Acceptance matrix

Tests to run in **Notepad and in the target remote application**, on
Windows 10/11 and with identical and differing source/target layouts:

| Category | Test data / actions | Expected |
| --- | --- | --- |
| Basic punctuation | `- _ = + , . / ? ; : ' " [ ] { } \\ |` | Exact local characters in text mode |
| Shift symbols | `! @ # $ % ^ & * ( )` | No omission or unintended Shift state |
| Unicode/RTL | `עברית ₪ € é ñ 😀` | Exact Unicode output, RTL handled by target editor |
| Numpad | digits, `+ - * / .`, NumLock on/off | Correct physical events; text mode uses OS-produced characters |
| Shortcuts | Ctrl+C, Ctrl+V, Ctrl+X, Ctrl+Z, Ctrl+Shift+S, Alt+Tab | Correct remote action when Windows permits |
| Navigation | arrows, Home, End, PageUp, PageDown, Insert, Delete, Tab, Enter | Key-down and key-up received |
| Function keys | F1–F15 | Test in physical mode; native XLINK menu remains available |
| Focus | Hold Ctrl/Shift/Alt, switch away from viewer and back | No stuck remote modifier |
| Viewer lifecycle | Resize remote display, close viewer while key held | Remote key state released |
| Connection failure | Disconnect while key held | Host releases all keys at session teardown |
| Security | Before consent, deny consent, stop sharing | No remote text or key injection |
| Mixed layouts | Hebrew source / US remote and reverse | Literal text remains identical |
| Macro/password privacy | Enter tokens/passwords during approved session | No text payloads in XLINK logs |

The source includes unit tests for punctuation mapping, UTF-8 and
UTF-16/surrogate roundtrips, text payload bounds and protocol serialization.

### Windows platform boundaries

No user-mode remote control app can promise **literally every** OS-reserved
combination on every desktop. Windows does not deliver some secure-attention
combinations such as Ctrl+Alt+Del to ordinary applications, and **UIPI**
restricts injecting input into more-privileged windows or UAC secure desktops.
IME support depends on what the source app/input callback actually exposes,
and physical mode uses the receiving computer's layout. These are platform
limits, not a reason to silently discard ordinary punctuation. See Windows
`SendInput` and `KEYBDINPUT` documentation.

UI and protocol tests are not a substitute for physical two-computer testing.
Keep PR in Draft until tested on both keyboard layouts.
