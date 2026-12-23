use serde::{Deserialize, Serialize};
use std::{fmt, fs, path::PathBuf, time::Duration};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeChoice {
    #[default]
    Dark,
    Light,
}

impl fmt::Display for ThemeChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoLock {
    OneMinute,
    #[default]
    FiveMinutes,
    FifteenMinutes,
    ThirtyMinutes,
}

impl AutoLock {
    pub fn duration(self) -> Duration {
        Duration::from_secs(match self {
            Self::OneMinute => 60,
            Self::FiveMinutes => 300,
            Self::FifteenMinutes => 900,
            Self::ThirtyMinutes => 1800,
        })
    }
}

impl fmt::Display for AutoLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OneMinute => "1 minute",
            Self::FiveMinutes => "5 minutes",
            Self::FifteenMinutes => "15 minutes",
            Self::ThirtyMinutes => "30 minutes",
        })
    }
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub theme: ThemeChoice,
    pub auto_lock: AutoLock,
}

impl Preferences {
    fn path() -> Result<PathBuf, String> {
        dirs::config_dir()
            .map(|path| path.join("xiv-authenticator/settings.json"))
            .ok_or_else(|| "Unable to locate configuration directory.".into())
    }

    pub fn load() -> Self {
        Self::path()
            .ok()
            .and_then(|path| fs::read(path).ok())
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::path()?;
        let parent = path.parent().ok_or("Invalid settings path.")?;

        fs::create_dir_all(parent).map_err(|e| e.to_string())?;

        let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;

        serde_json::to_writer_pretty(&mut temporary, self).map_err(|e| e.to_string())?;

        temporary.as_file().sync_all().map_err(|e| e.to_string())?;

        temporary.persist(path).map_err(|e| e.to_string())?;

        Ok(())
    }
}
