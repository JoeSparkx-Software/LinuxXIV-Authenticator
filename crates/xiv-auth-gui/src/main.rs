use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use iced::widget::image::Handle;
use iced::{Element, Subscription, Task, Theme};

mod pages;
mod settings;
mod ui;
mod updates;

use settings::{AutoLock, Preferences, ThemeChoice};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Authenticator,
    Settings,
    About,
    ConfirmDelete,
}

use xiv_auth_core::otp_import::ImportedAccount;
use xiv_auth_core::qr_import::import_image;
use xiv_auth_core::vault_store::{
    AuthenticatorVault, UnlockedVault, VaultProtectionMode, default_vault_path,
};
use xiv_auth_core::xiv_launcher::DeliveryStatus;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupProtection {
    Password,
    TpmPassphrase,
    TpmPin,
}

impl fmt::Display for SetupProtection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password => "Passphrase",
            Self::TpmPassphrase => "TPM + Passphrase",
            Self::TpmPin => "TPM + PIN",
        })
    }
}

struct App {
    update_status: String,
    update_checking: bool,
    available_update: Option<String>,
    page: Page,
    preferences: Preferences,
    app_icon: Handle,
    jss_logo: Handle,
    setup_protection: SetupProtection,
    status: String,
    has_vault: bool,
    vault_present: bool,
    reset_confirmation: String,
    vault_uses_pin: bool,
    vault_uses_tpm: bool,
    tpm_problem: Option<&'static str>,
    can_create: bool,
    setup_secret: Zeroizing<String>,
    imported_accounts: Vec<Arc<ImportedAccount>>,
    confirmation: Zeroizing<String>,
    busy: bool,
    passphrase: Zeroizing<String>,
    unlocked: Option<Arc<UnlockedVault>>,
    unlocked_at: Option<Instant>,
    code: String,
    remaining: u64,
    launch_pending_until: Option<Instant>,
    launch_poll_after: Instant,
}

#[derive(Clone)]
enum Message {
    CheckUpdates,
    UpdateChecked(Result<Option<String>, String>),
    OpenReleases,
    OpenWebsite,
    OpenRepository,
    OpenKofi,
    Navigate(Page),
    ThemeChanged(ThemeChoice),
    AutoLockChanged(AutoLock),
    DeleteVault,
    ResetConfirmationChanged(String),
    Refresh,
    ImportQr,
    ImportFinished(Result<Option<Vec<Arc<ImportedAccount>>>, String>),
    ChooseAccount(usize),
    CancelQrSelection,
    PassphraseChanged(String),
    SecretChanged(String),
    ConfirmationChanged(String),
    ProtectionChanged(SetupProtection),
    Create(SetupProtection),
    CreateFinished(Result<(), String>),
    Unlock,
    UnlockFinished(Result<Arc<UnlockedVault>, String>),
    CopyOtp,
    SendToLauncher,
    SendFinished(Result<DeliveryStatus, String>),
    LaunchAndSend,
    LaunchFinished(Result<(), String>),
    Lock,
    Tick,
}

// Never expose passphrases or unlocked vault data through Debug.
impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Navigate(_) => "Navigate",
            Self::ThemeChanged(_) => "ThemeChanged",
            Self::AutoLockChanged(_) => "AutoLockChanged",
            Self::DeleteVault => "DeleteVault",
            Self::ResetConfirmationChanged(_) => "ResetConfirmationChanged",
            Self::OpenWebsite => "OpenWebsite",
            Self::OpenRepository => "OpenRepository",
            Self::OpenKofi => "OpenKofi",
            Self::CheckUpdates => "CheckUpdates",
            Self::UpdateChecked(_) => "UpdateChecked",
            Self::OpenReleases => "OpenReleases",
            Self::Refresh => "Refresh",
            Self::ImportQr => "ImportQr",
            Self::ImportFinished(_) => "ImportFinished",
            Self::ChooseAccount(_) => "ChooseAccount",
            Self::CancelQrSelection => "CancelQrSelection",
            Self::PassphraseChanged(_) => "PassphraseChanged",
            Self::SecretChanged(_) => "SecretChanged",
            Self::ConfirmationChanged(_) => "ConfirmationChanged",
            Self::ProtectionChanged(_) => "ProtectionChanged",
            Self::Create(_) => "Create",
            Self::CreateFinished(_) => "CreateFinished",
            Self::Unlock => "Unlock",
            Self::UnlockFinished(_) => "UnlockFinished",
            Self::CopyOtp => "CopyOtp",
            Self::SendToLauncher => "SendToLauncher",
            Self::SendFinished(_) => "SendFinished",
            Self::LaunchAndSend => "LaunchAndSend",
            Self::LaunchFinished(_) => "LaunchFinished",
            Self::Lock => "Lock",
            Self::Tick => "Tick",
        })
    }
}

impl App {
    fn boot() -> (Self, Task<Message>) {
        let mut app = Self::new();
        let task = app.update(Message::CheckUpdates);

        (app, task)
    }

    fn new() -> Self {
        let mut app = Self {
            update_status: "Not checked yet.".into(),
            update_checking: false,
            available_update: None,
            page: Page::Authenticator,
            preferences: Preferences::load(),
            app_icon: Handle::from_bytes(ui::APP_ICON),
            jss_logo: Handle::from_bytes(ui::JSS_LOGO),
            setup_protection: SetupProtection::Password,
            status: String::new(),
            has_vault: false,
            vault_present: false,
            reset_confirmation: String::new(),
            vault_uses_pin: false,
            vault_uses_tpm: false,
            tpm_problem: None,
            can_create: false,
            setup_secret: Zeroizing::new(String::new()),
            imported_accounts: Vec::new(),
            confirmation: Zeroizing::new(String::new()),
            busy: false,
            passphrase: Zeroizing::new(String::new()),
            unlocked: None,
            unlocked_at: None,
            code: "------".into(),
            remaining: 0,
            launch_pending_until: None,
            launch_poll_after: Instant::now(),
        };

        app.reload();

        app
    }

    fn check_tpm(&mut self) {
        #[cfg(feature = "tpm")]
        {
            self.tpm_problem = xiv_auth_core::tpm::probe_hardware().err();
        }
        #[cfg(not(feature = "tpm"))]
        {
            self.tpm_problem = Some("This build does not include TPM support.");
        }

        if self.tpm_problem.is_some() && self.setup_protection != SetupProtection::Password {
            self.setup_protection = SetupProtection::Password;
            self.passphrase = Zeroizing::new(String::new());
            self.confirmation = Zeroizing::new(String::new());
        }
    }

    fn reload(&mut self) {
        self.has_vault = false;
        self.vault_present = false;
        self.vault_uses_pin = false;
        self.vault_uses_tpm = false;
        self.tpm_problem = None;
        self.can_create = false;

        let path = match default_vault_path() {
            Ok(path) => path,
            Err(error) => {
                self.status = error.to_owned();
                return;
            }
        };

        match path.try_exists() {
            Ok(false) => {
                self.can_create = true;
                self.check_tpm();
                self.status = "No authenticator configured.".into();
                return;
            }
            Err(error) => {
                self.status = error.to_string();
                return;
            }
            Ok(true) => self.vault_present = true,
        }

        match AuthenticatorVault::load(&path) {
            Ok(vault) => {
                self.has_vault = true;
                self.vault_uses_pin = vault.uses_pin();
                self.vault_uses_tpm = vault.protection_mode() == VaultProtectionMode::Tpm;
                if self.vault_uses_tpm {
                    self.check_tpm();
                }

                self.status = match vault.protection_mode() {
                    VaultProtectionMode::Password => "Password-protected vault locked.".into(),
                    VaultProtectionMode::Tpm if self.vault_uses_pin => {
                        "TPM PIN-protected vault locked.".into()
                    }
                    VaultProtectionMode::Tpm => "TPM-protected vault locked.".into(),
                };
            }
            Err(error) => self.status = error.to_owned(),
        }
    }

    fn lock(&mut self) {
        self.page = Page::Authenticator;
        self.reset_confirmation.clear();
        self.launch_pending_until = None;
        self.unlocked = None;
        self.unlocked_at = None;
        self.passphrase = Zeroizing::new(String::new());
        self.code = "------".into();
        self.remaining = 0;

        self.reload();
    }

    fn refresh_otp(&mut self) {
        if let Some(vault) = &self.unlocked {
            match vault.generate_otp() {
                Ok(otp) => {
                    self.code = otp.code;
                    self.remaining = otp.remaining_seconds;
                }
                Err(error) => {
                    self.code = "------".into();
                    self.remaining = 0;
                    self.status = error;
                }
            }
        }
    }

    fn select_imported_account(&mut self, index: usize) {
        if let Some(account) = self.imported_accounts.get(index) {
            self.setup_secret = Zeroizing::new(account.secret.as_str().to_owned());

            self.status = format!("Imported {}.", account.display_name());
            self.imported_accounts.clear();
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Navigate(page) => {
                if !self.busy && self.launch_pending_until.is_none() {
                    self.reset_confirmation.clear();
                    self.page = page;
                }
            }

            Message::ThemeChanged(theme) => {
                self.preferences.theme = theme;

                if let Err(error) = self.preferences.save() {
                    self.status = format!("Unable to save settings: {error}");
                } else {
                    self.status = "Settings saved.".into();
                }
            }

            Message::AutoLockChanged(auto_lock) => {
                self.preferences.auto_lock = auto_lock;

                if let Err(error) = self.preferences.save() {
                    self.status = format!("Unable to save settings: {error}");
                } else {
                    self.status = "Settings saved.".into();
                }
            }

            Message::ResetConfirmationChanged(value) => {
                if self.page == Page::ConfirmDelete && !self.busy {
                    self.reset_confirmation = value;
                }
            }

            Message::DeleteVault => {
                if self.page != Page::ConfirmDelete
                    || !self.vault_present
                    || self.reset_confirmation != "RESET"
                    || self.busy
                    || self.launch_pending_until.is_some()
                {
                    return Task::none();
                }

                let result =
                    default_vault_path().and_then(|path| AuthenticatorVault::delete_saved(&path));

                match result {
                    Ok(()) => {
                        self.lock();
                        self.setup_secret = Zeroizing::new(String::new());
                        self.confirmation = Zeroizing::new(String::new());
                        self.imported_accounts.clear();
                        self.status = "Vault reset. Import your authenticator again.".into();
                    }
                    Err(error) => {
                        self.status = error.into();
                    }
                }
            }

            Message::OpenWebsite => {
                if let Err(error) = open::that_detached("https://joesparkx-software.github.io/") {
                    self.status = error.to_string();
                }
            }

            Message::OpenRepository => {
                if let Err(error) = open::that_detached(
                    "https://github.com/JoeSparkx-Software/LinuxXIV-Authenticator",
                ) {
                    self.status = error.to_string();
                }
            }

            Message::OpenKofi => {
                if let Err(error) = open::that_detached("https://ko-fi.com/joesparkx") {
                    self.status = error.to_string();
                }
            }

            Message::CheckUpdates => {
                if self.update_checking {
                    return Task::none();
                }

                self.update_checking = true;
                self.update_status = "Checking for updates...".into();

                return Task::perform(
                    async {
                        tokio::task::spawn_blocking(updates::check)
                            .await
                            .map_err(|_| "Update check failed.".to_owned())?
                    },
                    Message::UpdateChecked,
                );
            }

            Message::UpdateChecked(result) => {
                self.update_checking = false;

                match result {
                    Ok(Some(version)) => {
                        self.update_status = format!("Version {version} is available.");
                        self.available_update = Some(version);
                    }
                    Ok(None) => {
                        self.available_update = None;
                        self.update_status = "No newer compatible release found.".into();
                    }
                    Err(_) => {
                        self.update_status = "Unable to check for updates.".into();
                    }
                }
            }

            Message::OpenReleases => {
                if let Err(error) = open::that_detached(updates::RELEASES_PAGE) {
                    self.status = error.to_string();
                }
            }

            Message::Refresh => {
                if !self.busy && self.unlocked.is_none() {
                    self.reload();
                }
            }

            Message::ImportQr => {
                if self.busy || !self.can_create {
                    return Task::none();
                }

                self.imported_accounts.clear();
                self.busy = true;
                self.status = "Select an authenticator QR image.".into();

                return Task::perform(
                    async {
                        let Some(file) = rfd::AsyncFileDialog::new()
                            .set_title("Import authenticator QR image")
                            .add_filter("QR images", &["png", "jpg", "jpeg", "webp"])
                            .pick_file()
                            .await
                        else {
                            return Ok(None);
                        };

                        let path = file.path().to_path_buf();

                        let accounts = tokio::task::spawn_blocking(move || {
                            import_image(&path).map_err(|error| error.to_string())
                        })
                        .await
                        .map_err(|_| "QR import task failed.".to_owned())??;

                        Ok(Some(accounts.into_iter().map(Arc::new).collect()))
                    },
                    Message::ImportFinished,
                );
            }

            Message::ImportFinished(result) => {
                self.busy = false;

                match result {
                    Ok(Some(accounts)) if !accounts.is_empty() => {
                        self.setup_secret = Zeroizing::new(String::new());
                        self.imported_accounts = accounts;

                        if self.imported_accounts.len() == 1 {
                            self.select_imported_account(0);
                        } else {
                            self.status = "Select the account to import.".into();
                        }
                    }
                    Ok(Some(_)) => {
                        self.status = "No compatible accounts found.".into();
                    }
                    Ok(None) => {
                        self.status = "Import cancelled.".into();
                    }
                    Err(error) => self.status = error,
                }
            }

            Message::ChooseAccount(index) => {
                self.select_imported_account(index);
            }

            Message::CancelQrSelection => {
                self.imported_accounts.clear();
                self.status = "Import cancelled.".into();
            }

            Message::PassphraseChanged(value) => {
                self.passphrase = Zeroizing::new(value);
            }

            Message::SecretChanged(value) => {
                self.setup_secret = Zeroizing::new(value);
            }

            Message::ConfirmationChanged(value) => {
                self.confirmation = Zeroizing::new(value);
            }

            Message::ProtectionChanged(protection) => {
                if protection != SetupProtection::Password && self.tpm_problem.is_some() {
                    return Task::none();
                }

                self.setup_protection = protection;
                self.passphrase = Zeroizing::new(String::new());
                self.confirmation = Zeroizing::new(String::new());
            }

            Message::Create(protection) => {
                let tpm = protection != SetupProtection::Password;
                let pin = protection == SetupProtection::TpmPin;
                if self.busy || !self.can_create {
                    return Task::none();
                }

                if self.setup_secret.trim().is_empty() {
                    self.status = "Enter your authenticator secret.".into();
                    return Task::none();
                }

                if self.passphrase.as_str() != self.confirmation.as_str() {
                    self.status = "Credentials do not match.".into();
                    return Task::none();
                }

                if pin {
                    if !(6..=12).contains(&self.passphrase.len())
                        || !self.passphrase.bytes().all(|c| c.is_ascii_digit())
                    {
                        self.status = "Use a PIN containing 6 to 12 digits.".into();
                        return Task::none();
                    }
                } else if self.passphrase.chars().count() < 12 || self.passphrase.trim().is_empty()
                {
                    self.status = "Use at least 12 characters.".into();
                    return Task::none();
                }

                if tpm && let Some(problem) = self.tpm_problem {
                    self.status = problem.into();
                    return Task::none();
                }

                self.busy = true;
                self.status = "Creating encrypted vault...".into();

                let secret = std::mem::take(&mut self.setup_secret);
                let passphrase = std::mem::take(&mut self.passphrase);

                self.confirmation = Zeroizing::new(String::new());

                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || -> Result<(), String> {
                            let path = default_vault_path()?;

                            let vault = if tpm {
                                #[cfg(feature = "tpm")]
                                {
                                    if pin {
                                        AuthenticatorVault::create_tpm_pin(
                                            secret.as_str(),
                                            passphrase.as_str(),
                                        )?
                                    } else {
                                        AuthenticatorVault::create_tpm(
                                            secret.as_str(),
                                            passphrase.as_str(),
                                        )?
                                    }
                                }

                                #[cfg(not(feature = "tpm"))]
                                {
                                    return Err("TPM support is unavailable.".into());
                                }
                            } else {
                                AuthenticatorVault::create_password(
                                    secret.as_str(),
                                    passphrase.as_str(),
                                )?
                            };

                            vault.save_new(&path)?;

                            Ok(())
                        })
                        .await
                        .map_err(|_| "Vault creation task failed.".to_owned())?
                    },
                    Message::CreateFinished,
                );
            }

            Message::CreateFinished(result) => {
                self.busy = false;
                self.reload();

                match result {
                    Ok(()) => {
                        self.status = if self.vault_uses_pin {
                            "Vault created. Enter your PIN to unlock.".into()
                        } else {
                            "Vault created. Enter your passphrase to unlock.".into()
                        };
                    }
                    Err(error) => self.status = error,
                }
            }

            Message::Unlock => {
                if self.busy || !self.has_vault || self.passphrase.is_empty() {
                    return Task::none();
                }

                if self.vault_uses_tpm
                    && let Some(problem) = self.tpm_problem
                {
                    self.status = problem.into();
                    return Task::none();
                }

                self.busy = true;
                self.status = "Unlocking vault...".into();

                let passphrase = std::mem::take(&mut self.passphrase);

                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let path = default_vault_path()?;

                            let vault = AuthenticatorVault::load(&path)?;

                            vault.unlock(passphrase.as_str()).map(Arc::new)
                        })
                        .await
                        .map_err(|_| "Vault unlock task failed.".to_owned())?
                    },
                    Message::UnlockFinished,
                );
            }

            Message::UnlockFinished(result) => {
                self.busy = false;

                match result {
                    Ok(vault) => {
                        self.unlocked = Some(vault);
                        self.unlocked_at = Some(Instant::now());
                        self.status = "Vault unlocked.".into();

                        self.refresh_otp();
                    }
                    Err(error) => {
                        if self.vault_uses_tpm {
                            self.check_tpm();
                        }
                        self.status = error;
                    }
                }
            }

            Message::LaunchAndSend => {
                if self.busy || self.unlocked.is_none() || self.launch_pending_until.is_some() {
                    return Task::none();
                }

                if self.unlocked_at.is_some_and(|started| {
                    started.elapsed() >= self.preferences.auto_lock.duration()
                }) {
                    self.lock();
                    return Task::none();
                }

                self.busy = true;
                self.launch_pending_until = Some(Instant::now() + Duration::from_secs(90));

                self.status = "Starting XIVLauncher...".into();

                return Task::perform(
                    async {
                        tokio::task::spawn_blocking(|| {
                            xiv_auth_core::xiv_launcher::launch().map_err(str::to_owned)
                        })
                        .await
                        .map_err(|_| "Launcher task failed.".to_owned())?
                    },
                    Message::LaunchFinished,
                );
            }

            Message::LaunchFinished(result) => {
                self.busy = false;

                if self.unlocked.is_some() && self.launch_pending_until.is_some() {
                    match result {
                        Ok(()) => {
                            self.status = "Waiting for XIVLauncher login...".into();
                            self.launch_poll_after = Instant::now();
                        }
                        Err(error) => {
                            self.launch_pending_until = None;
                            self.status = error;
                        }
                    }
                }
            }

            Message::SendToLauncher => {
                if self.busy || self.unlocked.is_none() {
                    return Task::none();
                }

                if self.unlocked_at.is_some_and(|started| {
                    started.elapsed() >= self.preferences.auto_lock.duration()
                }) {
                    self.lock();
                    return Task::none();
                }

                self.refresh_otp();

                if self.remaining < 5 {
                    self.status = "Wait for the next OTP before sending.".into();
                    return Task::none();
                }

                let otp = Zeroizing::new(self.code.clone());

                self.busy = true;
                self.status = "Sending OTP to XIVLauncher...".into();

                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            xiv_auth_core::xiv_launcher::try_send_otp(otp.as_str())
                                .map_err(str::to_owned)
                        })
                        .await
                        .map_err(|_| "OTP transmission task failed.".to_owned())?
                    },
                    Message::SendFinished,
                );
            }

            Message::SendFinished(result) => {
                self.busy = false;

                if self.unlocked.is_some() {
                    match result {
                        Ok(DeliveryStatus::Sent) => {
                            self.launch_pending_until = None;
                            self.status = "OTP sent to XIVLauncher.".into();
                        }
                        Ok(DeliveryStatus::NotReady) => {
                            self.status = if self.launch_pending_until.is_some() {
                                "Waiting for XIVLauncher login...".into()
                            } else {
                                "XIVLauncher is not waiting for an OTP.".into()
                            };
                        }
                        Err(error) => {
                            self.launch_pending_until = None;
                            self.status = error;
                        }
                    }
                }
            }

            Message::CopyOtp => {
                if self.unlocked_at.is_some_and(|started| {
                    started.elapsed() >= self.preferences.auto_lock.duration()
                }) {
                    self.lock();
                    return Task::none();
                }

                self.refresh_otp();

                if self.unlocked.is_some()
                    && self.code.len() == 6
                    && self.code.bytes().all(|c| c.is_ascii_digit())
                    && self.remaining > 0
                {
                    self.status = "OTP sent to clipboard.".into();
                    return iced::clipboard::write(self.code.clone());
                }
            }

            Message::Lock => self.lock(),

            Message::Tick => {
                if self.unlocked_at.is_some_and(|started| {
                    started.elapsed() >= self.preferences.auto_lock.duration()
                }) {
                    self.lock();
                } else {
                    self.refresh_otp();

                    if let Some(deadline) = self.launch_pending_until {
                        if Instant::now() >= deadline {
                            self.launch_pending_until = None;
                            self.status = "Automatic OTP request timed out.".into();
                        } else if !self.busy
                            && self.remaining >= 5
                            && Instant::now() >= self.launch_poll_after
                        {
                            self.launch_poll_after = Instant::now() + Duration::from_secs(1);

                            return self.update(Message::SendToLauncher);
                        }
                    }
                }
            }
        }

        Task::none()
    }

    fn subscription(&self) -> Subscription<Message> {
        if self.unlocked.is_some() {
            iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick)
        } else {
            Subscription::none()
        }
    }

    fn view(&self) -> Element<'_, Message> {
        ui::view(self)
    }
}

fn main() -> iced::Result {
    iced::application(App::boot, App::update, App::view)
        .title("Linux XIV Authenticator")
        .theme(|app: &App| match app.preferences.theme {
            ThemeChoice::Dark => Theme::Dark,
            ThemeChoice::Light => Theme::Light,
        })
        .window(iced::window::Settings {
            platform_specific: iced::window::settings::PlatformSpecific {
                application_id: "io.github.JoeSparkx_Software.LinuxXIVAuthenticator".into(),
                ..Default::default()
            },
            size: iced::Size::new(460.0, 600.0),
            icon: iced::window::icon::from_file_data(ui::APP_ICON, None).ok(),
            ..Default::default()
        })
        .subscription(App::subscription)
        .centered()
        .run()
}
