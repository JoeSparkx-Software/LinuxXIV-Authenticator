use iced::{
    Alignment, Element, Length,
    widget::{button, column, image, pick_list, row, text},
};

use super::{
    App, Message, Page,
    settings::{AutoLock, ThemeChoice},
};

pub(super) fn navigation() -> Element<'static, Message> {
    row![
        button("Authenticator")
            .style(button::secondary)
            .on_press(Message::Navigate(Page::Authenticator)),
        button("Settings")
            .style(button::secondary)
            .on_press(Message::Navigate(Page::Settings)),
        button("About")
            .style(button::secondary)
            .on_press(Message::Navigate(Page::About)),
    ]
    .spacing(8)
    .into()
}

pub(super) fn settings(app: &App) -> Element<'_, Message> {
    let mut content = column![
        text("Appearance").size(20),
        text("Application theme"),
        pick_list(
            &[ThemeChoice::Dark, ThemeChoice::Light][..],
            Some(app.preferences.theme),
            Message::ThemeChanged,
        )
        .width(Length::Fill)
        .padding(10),
        text("Security").size(20),
        text("Automatically lock after"),
        pick_list(
            &[
                AutoLock::OneMinute,
                AutoLock::FiveMinutes,
                AutoLock::FifteenMinutes,
                AutoLock::ThirtyMinutes,
            ][..],
            Some(app.preferences.auto_lock),
            Message::AutoLockChanged,
        )
        .width(Length::Fill)
        .padding(10),
        text("Authenticator management").size(20),
    ]
    .spacing(14)
    .width(Length::Fill);

    let delete_button = button("Delete authenticator")
        .style(button::danger)
        .width(Length::Fill)
        .padding(10);

    if app.unlocked.is_some() {
        content = content.push(delete_button.on_press(Message::Navigate(Page::ConfirmDelete)));
    } else {
        content = content
            .push(delete_button)
            .push(text("Unlock your vault to delete the stored authenticator.").size(12));
    }

    content.into()
}

pub(super) fn about(app: &App) -> Element<'_, Message> {
    column![
        image(app.jss_logo.clone()).width(100).height(100),
        text("Linux XIV Authenticator").size(25),
        text(concat!("Version ", env!("CARGO_PKG_VERSION"))),
        text("Developed by JSS Software"),
        text("Built with Rust and Iced."),
        text("Open-source desktop authenticator for Final Fantasy XIV.").size(14),
        text("Independent project, not affiliated with Square Enix.").size(12),
        text(app.update_status.as_str()).size(14),
        button("Check for updates")
            .width(Length::Fill)
            .padding(10)
            .on_press_maybe((!app.update_checking).then_some(Message::CheckUpdates)),
        button("View releases")
            .width(Length::Fill)
            .padding(10)
            .on_press(Message::OpenReleases),
        text("Package installations should be updated through your package manager.").size(12),
        button("JSS Software website")
            .width(Length::Fill)
            .padding(10)
            .on_press(Message::OpenWebsite),
        button("GitHub repository")
            .width(Length::Fill)
            .padding(10)
            .on_press(Message::OpenRepository),
        button("Support me on Ko-fi")
            .width(Length::Fill)
            .padding(10)
            .on_press(Message::OpenKofi),
    ]
    .align_x(Alignment::Center)
    .spacing(14)
    .width(Length::Fill)
    .into()
}

pub(super) fn confirm_delete() -> Element<'static, Message> {
    column![
        text("Delete authenticator?").size(24),
        text("This will remove your locally stored authenticator secret."),
        text(
            "Make sure you have a working backup authenticator \
             before continuing."
        ),
        text("This action cannot be undone within this application."),
        button("Permanently delete")
            .style(button::danger)
            .width(Length::Fill)
            .padding(12)
            .on_press(Message::DeleteVault),
        button("Cancel")
            .style(button::secondary)
            .width(Length::Fill)
            .padding(12)
            .on_press(Message::Navigate(Page::Settings)),
    ]
    .spacing(14)
    .width(Length::Fill)
    .into()
}
