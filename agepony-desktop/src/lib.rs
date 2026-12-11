//! AgePony Desktop.
//!
//! A library so the GUI binary and the console binary can share it. On macOS
//! and Linux one binary does both jobs; on Windows a GUI-subsystem process has
//! no stdout, so `agepony-cli` exists as a second, console-subsystem binary
//! over exactly this code.

// deny, not forbid: `platform` is the one module that needs `unsafe`, for the
// OS calls behind screen-capture protection and the memory probe, and it says
// so with an `allow` of its own. Everything else stays unsafe-free.
#![deny(unsafe_code)]

pub mod app;
pub mod cli;
pub mod errors;
pub mod i18n;
pub mod mark;
pub mod panels;
pub mod paper;
pub mod platform;
pub mod qr;
pub mod tasks;
pub mod theme;

/// Open the window.
///
/// # Errors
///
/// Whatever `eframe` returns if the window cannot be created.
pub fn run_gui() -> eframe::Result {
    // The system's language until the saved choice is read, so even the
    // "already open" notice is in it.
    i18n::set_language(i18n::system_language());

    // The dock, taskbar and Alt-Tab icon, rendered from the same vertex data
    // the UI draws — so it can never drift from the mark on screen.
    //
    // On macOS this is not the Dock icon: that comes from the .app bundle's
    // .icns, which is inset to Apple's 824/1024 grid because macOS does not
    // mask icons. See tools/make-icons.py.
    const ICON: usize = 256;
    let icon = egui::IconData {
        rgba: mark::rasterise(ICON),
        width: ICON as u32,
        height: ICON as u32,
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 700.0])
            .with_min_inner_size([760.0, 500.0])
            .with_title("AgePony")
            .with_icon(icon),
        ..Default::default()
    };

    agepony_core::passphrase::set_memory_probe(platform::memory_for_scrypt);

    // One copy at a time: two would each keep their own lock state, attempt
    // counter and notes index and write over each other's.
    let _instance = match hold_instance_lock() {
        Ok(file) => file,
        Err(InstanceError::Running) => {
            rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Info)
                .set_title("AgePony")
                .set_description(i18n::t("AgePony is already open."))
                .set_buttons(rfd::MessageButtons::Ok)
                .show();
            return Ok(());
        }
        // A settings folder that can't hold the lock file will fail later
        // with a clearer message; don't refuse to start over it.
        Err(InstanceError::Io) => None,
    };

    eframe::run_native(
        "AgePony",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(app::App::new(cc)))
        }),
    )
}

enum InstanceError {
    Running,
    Io,
}

/// Take the instance lock in the settings folder. The OS releases it when
/// the process ends, however it ends, so a crash never leaves it stuck.
fn hold_instance_lock() -> Result<Option<std::fs::File>, InstanceError> {
    let dir = app::config_dir();
    std::fs::create_dir_all(&dir).map_err(|_| InstanceError::Io)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(app::INSTANCE_LOCK))
        .map_err(|_| InstanceError::Io)?;
    // Stable since 1.89. The declared MSRV (1.85) is already below what
    // egui 0.35 needs (1.92); raising it is tracked in the 3.0.0 plan.
    #[allow(clippy::incompatible_msrv)]
    let locked = file.try_lock();
    match locked {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Err(InstanceError::Running),
        Err(std::fs::TryLockError::Error(_)) => Err(InstanceError::Io),
    }
}

/// Arguments, minus the program name.
#[must_use]
pub fn args() -> Vec<String> {
    std::env::args().skip(1).collect()
}
