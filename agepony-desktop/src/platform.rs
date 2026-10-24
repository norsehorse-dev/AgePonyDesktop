//! The two places AgePony Desktop talks to the OS directly (3.0.0):
//!
//! - **Screen-capture protection** (P14). macOS: `NSWindow.sharingType = none`
//!   keeps the window out of screenshots, screen recording and screen sharing.
//!   Windows: `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` does the same
//!   (Windows 10 2004 and later; earlier versions show the window black).
//!   Linux has no equivalent, under X11 or Wayland.
//! - **The memory probe** for passphrase files (P5): how much memory scrypt may
//!   use, so a file whose work factor needs more is refused with a message
//!   instead of an aborted allocation. Linux is handled in the core
//!   (`/proc/meminfo`).
//!
//! This is the only module in the crate allowed `unsafe`: both are foreign
//! calls with no safe wrapper. Each block is one call on a handle the window
//! system just gave us, on the main thread.

#![allow(unsafe_code)]

/// Whether capture protection exists on this platform.
#[must_use]
pub const fn capture_protection_supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

/// Turn screen-capture protection on or off for the app window.
///
/// # Errors
///
/// When the window handle is unavailable or the OS call fails. On Linux this
/// is a no-op and succeeds; Settings says protection is unavailable there.
pub fn set_capture_protection(frame: &eframe::Frame, protect: bool) -> Result<(), String> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
        let handle = frame.window_handle().map_err(|e| e.to_string())?;
        match handle.as_raw() {
            #[cfg(target_os = "macos")]
            RawWindowHandle::AppKit(h) => {
                use objc2_app_kit::{NSView, NSWindowSharingType};
                // SAFETY: winit hands out a valid, retained NSView for the
                // lifetime of the window, and eframe calls us on the main
                // thread, which AppKit requires.
                let view: &NSView = unsafe { h.ns_view.cast::<NSView>().as_ref() };
                let window = view.window().ok_or("the view has no window yet")?;
                window.setSharingType(if protect {
                    NSWindowSharingType::None
                } else {
                    NSWindowSharingType::ReadOnly
                });
                Ok(())
            }
            #[cfg(target_os = "windows")]
            RawWindowHandle::Win32(h) => {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
                };
                let hwnd = h.hwnd.get() as windows_sys::Win32::Foundation::HWND;
                let affinity = if protect {
                    WDA_EXCLUDEFROMCAPTURE
                } else {
                    WDA_NONE
                };
                // SAFETY: hwnd is the live top-level window winit created,
                // and this is called from the thread that owns it.
                let ok = unsafe { SetWindowDisplayAffinity(hwnd, affinity) };
                if ok == 0 {
                    Err("SetWindowDisplayAffinity failed".to_owned())
                } else {
                    Ok(())
                }
            }
            _ => Err("unexpected window handle type".to_owned()),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (frame, protect);
        Ok(())
    }
}

/// How much memory scrypt may use, in bytes. Installed into the core with
/// `agepony_core::passphrase::set_memory_probe` at startup.
#[must_use]
pub fn memory_for_scrypt() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        // macOS compresses and swaps rather than failing an allocation, so
        // physical memory is the honest ceiling.
        let info = objc2_foundation::NSProcessInfo::processInfo();
        Some(info.physicalMemory())
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: u32::try_from(std::mem::size_of::<MEMORYSTATUSEX>()).unwrap_or(64),
            dwMemoryLoad: 0,
            ullTotalPhys: 0,
            ullAvailPhys: 0,
            ullTotalPageFile: 0,
            ullAvailPageFile: 0,
            ullTotalVirtual: 0,
            ullAvailVirtual: 0,
            ullAvailExtendedVirtual: 0,
        };
        // SAFETY: a correctly sized, writable MEMORYSTATUSEX with dwLength set,
        // as the API requires.
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        if ok == 0 {
            return None;
        }
        // Windows fails an allocation once the commit limit is reached, so the
        // available commit is the ceiling, capped at physical memory.
        Some(status.ullAvailPageFile.min(status.ullTotalPhys))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        agepony_core::passphrase::linux_mem_available()
    }
}
