//! The Mac's keys as Linux's: a macOS virtual key code (`kVK_*`, from
//! Carbon's `Events.h`) to the Linux evdev code the keymap (`us.xkb`)
//! names.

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Letters, digits and the keys around them land where Linux has them;
    /// `fn` has no Linux key.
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
