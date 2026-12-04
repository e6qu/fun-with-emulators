//! The Mac's keys as Linux's: a macOS virtual key code (`kVK_*`, from
//! Carbon's `Events.h`) to the Linux evdev code the keymap (`us.xkb`)
//! names; and, for the display's test interface, the keys that type a
//! character on that keymap ([`typed`]) and a key by xdotool's name
//! ([`named`], [`combination`]).

/// Linux's evdev code for each macOS virtual key code; 0 for a key Linux
/// has none for (`fn`).
const EVDEV: [u16; 128] = [
    30, 31, 32, 33, 35, 34, 44, 45, 46, 47, 86, 48, 16, 17, 18, 19, 21, 20, 2, 3, 4, 5, 7, 6, 13,
    10, 8, 12, 9, 11, 27, 24, 22, 26, 23, 25, 28, 38, 36, 40, 37, 39, 43, 51, 53, 49, 50, 52, 15,
    57, 41, 14, 0, 1, 126, 125, 42, 58, 56, 29, 54, 100, 97, 0, 187, 83, 0, 55, 0, 78, 0, 69, 115,
    114, 113, 98, 96, 0, 74, 188, 189, 117, 82, 79, 80, 81, 75, 76, 77, 71, 190, 72, 73, 0, 0, 0,
    63, 64, 65, 61, 66, 67, 0, 87, 0, 183, 186, 184, 0, 68, 0, 88, 0, 185, 110, 102, 104, 111, 62,
    107, 60, 109, 59, 105, 106, 108, 103, 0,
];

/// Linux's evdev code for macOS virtual key code `mac`, if it has one.
pub fn evdev(mac: u16) -> Option<u32> {
    EVDEV.get(usize::from(mac)).copied().filter(|&c| c != 0).map(u32::from)
}

/// The keymap's modifier masks (`us.xkb`'s real modifiers).
pub const SHIFT: u32 = 1;
pub const LOCK: u32 = 2;
pub const CONTROL: u32 = 4;
/// Mod1: Alt, the Mac's Option.
pub const MOD1: u32 = 8;
/// Mod4: Super, the Mac's Command.
pub const MOD4: u32 = 64;

/// The evdev code that types `c` on the US keymap, and whether Shift is
/// held for it.
pub fn typed(c: char) -> Option<(u32, bool)> {
    const PLAIN: &str = "1234567890-=qwertyuiop[]asdfghjkl;'`\\zxcvbnm,./";
    const SHIFTED: &str = "!@#$%^&*()_+QWERTYUIOP{}ASDFGHJKL:\"~|ZXCVBNM<>?";
    const CODES: [u32; 47] = [
        2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30,
        31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
    ];
    match c {
        ' ' => Some((57, false)),
        '\n' => Some((28, false)),
        '\t' => Some((15, false)),
        _ => {
            if let Some(i) = PLAIN.chars().position(|p| p == c) {
                return Some((CODES[i], false));
            }
            SHIFTED.chars().position(|p| p == c).map(|i| (CODES[i], true))
        }
    }
}

/// The evdev code of the key xdotool names `name` (an X keysym's name, a
/// modifier's short name, or a character's key).
pub fn named(name: &str) -> Option<u32> {
    let code = match name {
        "Return" | "Enter" | "KP_Enter" => 28,
        "Escape" => 1,
        "Tab" => 15,
        "BackSpace" => 14,
        "Delete" => 111,
        "Insert" => 110,
        "space" => 57,
        "Up" => 103,
        "Down" => 108,
        "Left" => 105,
        "Right" => 106,
        "Home" => 102,
        "End" => 107,
        "Page_Up" | "Prior" => 104,
        "Page_Down" | "Next" => 109,
        "ctrl" | "Control_L" => 29,
        "Control_R" => 97,
        "shift" | "Shift_L" => 42,
        "Shift_R" => 54,
        "alt" | "Alt_L" | "meta" | "Meta_L" => 56,
        "Alt_R" => 100,
        "super" | "Super_L" => 125,
        "Super_R" => 126,
        "minus" => 12,
        "equal" => 13,
        "comma" => 51,
        "period" => 52,
        "slash" => 53,
        _ => {
            if let Some(n) = name.strip_prefix('F').and_then(|n| n.parse::<u32>().ok()) {
                return match n {
                    1..=10 => Some(58 + n),
                    11 => Some(87),
                    12 => Some(88),
                    _ => None,
                };
            }
            let mut chars = name.chars();
            let (Some(c), None) = (chars.next(), chars.next()) else { return None };
            return typed(c.to_ascii_lowercase()).map(|(code, _)| code);
        }
    };
    Some(code)
}

/// The keys of an xdotool combination (`ctrl+shift+t`): its modifiers'
/// codes, then its key's, in the order they are pressed.
pub fn combination(spec: &str) -> Option<Vec<u32>> {
    spec.split('+').map(named).collect()
}

/// The modifier mask a key of `code` holds, if it is a modifier.
pub fn modifier(code: u32) -> u32 {
    match code {
        42 | 54 => SHIFT,
        29 | 97 => CONTROL,
        56 | 100 => MOD1,
        125 | 126 => MOD4,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Letters, digits and the keys around them land where Linux has them;
    /// `fn` has no Linux key.
    #[test]
    fn characters_and_names_are_keys() {
        assert_eq!(typed('a'), Some((30, false)));
        assert_eq!(typed('A'), Some((30, true)));
        assert_eq!(typed('?'), Some((53, true)));
        assert_eq!(typed('\\'), Some((43, false)));
        assert_eq!(typed('"'), Some((40, true)));
        assert_eq!(typed('\n'), Some((28, false)));
        assert_eq!(typed('é'), None);
        assert_eq!(combination("ctrl+q"), Some(vec![29, 16]));
        assert_eq!(combination("alt+F4"), Some(vec![56, 62]));
        assert_eq!(combination("Return"), Some(vec![28]));
        assert_eq!(combination("ctrl+nope"), None);
        assert_eq!((modifier(29), modifier(16)), (CONTROL, 0));
    }

    #[test]
    fn mac_keys_are_linuxs() {
        assert_eq!(evdev(0x00), Some(30)); // A
        assert_eq!(evdev(0x12), Some(2)); // 1
        assert_eq!(evdev(0x24), Some(28)); // Return
        assert_eq!(evdev(0x35), Some(1)); // Escape
        assert_eq!(evdev(0x37), Some(125)); // Command: Super_L
        assert_eq!(evdev(0x3A), Some(56)); // Option: Alt_L
        assert_eq!(evdev(0x7E), Some(103)); // Up
        assert_eq!(evdev(0x3F), None); // fn
        assert_eq!(evdev(200), None);
    }
}
