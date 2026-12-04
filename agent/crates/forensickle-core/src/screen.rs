//! How large the main screen is, for a window to size itself by before it
//! is opened.

/// The main screen's width and height in points, the unit a window is
/// sized in: pixels divided by the screen's scaling, so a 2560 by 1440
/// screen set to 200% is 1280 by 720. None where it cannot be found out,
/// and off Windows.
pub fn points() -> Option<[f32; 2]> {
    imp::points()
}

/// Pixels and the dots-per-inch Windows scales by, as points. Windows
/// counts 96 dots to the inch as no scaling.
#[cfg_attr(not(any(windows, forensickle_typecheck, test)), allow(dead_code))]
fn in_points(pixels: [i32; 2], dpi: u32) -> Option<[f32; 2]> {
    if pixels[0] <= 0 || pixels[1] <= 0 || dpi == 0 {
        return None;
    }
    let scale = dpi as f32 / 96.0;
    Some([pixels[0] as f32 / scale, pixels[1] as f32 / scale])
}

#[cfg(not(windows))]
mod imp {
    pub fn points() -> Option<[f32; 2]> {
        None
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use windows_sys::Win32::UI::HiDpi::GetDpiForSystem;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    /// Asks Windows. A program that has not said it handles scaling is
    /// told a size already divided by it and a scaling of none; one that
    /// has is told pixels and the real scaling. Either way the two give
    /// the same points.
    pub fn points() -> Option<[f32; 2]> {
        // SAFETY: both calls take no pointers and have no preconditions.
        let (pixels, dpi) = unsafe {
            (
                [GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)],
                GetDpiForSystem(),
            )
        };
        super::in_points(pixels, dpi)
    }
}

#[cfg(windows)]
mod imp {
    pub use super::win::points;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixels_are_divided_by_the_scaling() {
        assert_eq!(in_points([2560, 1440], 192), Some([1280.0, 720.0]));
        assert_eq!(in_points([1920, 1080], 96), Some([1920.0, 1080.0]));
        assert_eq!(in_points([1920, 1080], 120), Some([1536.0, 864.0]));
        assert_eq!(in_points([0, 1080], 96), None);
        assert_eq!(in_points([1920, 1080], 0), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_says_how_large_the_screen_is() {
        let [across, down] = points().expect("a screen");
        assert!(across >= 320.0 && down >= 200.0, "{across} by {down}");
    }
}
