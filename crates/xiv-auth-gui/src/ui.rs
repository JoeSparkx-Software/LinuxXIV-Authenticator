use iced::{
    Alignment, Element, Length,
    widget::{
        button, column, container, image, pick_list, progress_bar, row, scrollable, text,
        text_input,
    },
};

use super::{App, Message, Page, SetupProtection, pages};

pub(super) const APP_ICON: &[u8] = include_bytes!("../../../assets/xivauthenticator.png");

pub(super) const JSS_LOGO: &[u8] = include_bytes!("../../../assets/jss-logo.png");

pub(super) fn view(app: &App) -> Element<'_, Message> {
    let header = row![
        image(app.app_icon.clone()).width(48).height(48),
        text("Linux XIV Authenticator").size(22),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let mut content = column![header]
        .spacing(14)
        .padding(24)
        .width(Length::Fill)
        .align_x(Alignment::Center);

    content = content.push(pages::navigation());

    if app.page != Page::Authenticator {
        let page = match app.page {
            Page::Settings => pages::settings(app),
            Page::About => pages::about(app),
            Page::ConfirmDelete => pages::confirm_delete(app),
            Page::Authenticator => unreachable!(),
        };

        content = content.push(page).push(text(app.status.as_str()).size(14));

        return container(scrollable(content)).center(Length::Fill).into();
    }

    if let Some(version) = &app.available_update {
        content = content.push(
            button(text(format!("Update available: {version}")))
                .style(button::secondary)
                .on_press(Message::Navigate(Page::About)),
        );
    }

    if !app.can_create {
        let code = if app.code.len() == 6 && app.code.bytes().all(|c| c.is_ascii_digit()) {
            format!("{} {}", &app.code[..3], &app.code[3..])
        } else {
            "--- ---".to_owned()
        };

        content = content.push(text(code).size(58).font(iced::Font::MONOSPACE));
    }

    if app.unlocked.is_some() {
        content = content
            .push(progress_bar(0.0..=30.0, app.remaining as f32).girth(8))
            .push(text(format!("{} seconds remaining", app.remaining)).size(14))
            .push(
                button("Copy OTP")
                    .width(Length::Fill)
                    .padding(12)
                    .on_press(Message::CopyOtp),
            )
            .push(
                button("Send to XIVLauncher")
                    .width(Length::Fill)
                    .padding(12)
                    .on_press(Message::SendToLauncher),
            )
            .push(
                button("Launch XIV & Send OTP")
                    .width(Length::Fill)
                    .padding(12)
                    .on_press(Message::LaunchAndSend),
            )
            .push(
                button("Lock vault")
                    .padding(10)
                    .style(button::secondary)
                    .on_press(Message::Lock),
            );
    } else if app.busy {
        content = content.push(text("Please wait..."));
    } else if app.can_create && !app.imported_accounts.is_empty() {
        let mut accounts = iced::widget::Column::new().spacing(10);

        for (index, account) in app.imported_accounts.iter().enumerate() {
            accounts = accounts.push(
                button(text(account.display_name()))
                    .width(Length::Fill)
                    .padding(10)
                    .on_press(Message::ChooseAccount(index)),
            );
        }

        content = content
            .push(text("Select an authenticator account").size(18))
            .push(scrollable(accounts).height(Length::Fixed(240.0)))
            .push(button("Cancel").on_press(Message::CancelQrSelection));
    } else if app.can_create {
        let options: &[SetupProtection] = if app.tpm_problem.is_none() {
            &[
                SetupProtection::Password,
                SetupProtection::TpmPassphrase,
                SetupProtection::TpmPin,
            ]
        } else {
            &[SetupProtection::Password]
        };

        let credential_label = if app.setup_protection == SetupProtection::TpmPin {
            "New PIN (6–12 digits)"
        } else {
            "New passphrase (12+ characters)"
        };

        let confirmation_label = if app.setup_protection == SetupProtection::TpmPin {
            "Confirm PIN"
        } else {
            "Confirm passphrase"
        };

        content = content
            .push(text("Create authenticator vault").size(18))
            .push(
                button("Import QR image")
                    .width(Length::Fill)
                    .padding(10)
                    .on_press(Message::ImportQr),
            )
            .push(
                text_input("Base32 authenticator secret", app.setup_secret.as_str())
                    .secure(true)
                    .on_input(Message::SecretChanged)
                    .padding(10),
            )
            .push(
                column![
                    text("Vault protection").size(14),
                    pick_list(
                        options,
                        Some(app.setup_protection),
                        Message::ProtectionChanged,
                    )
                    .width(Length::Fill)
                    .padding(10),
                ]
                .spacing(6),
            )
            .push(
                text_input(credential_label, app.passphrase.as_str())
                    .secure(true)
                    .on_input(Message::PassphraseChanged)
                    .padding(10),
            )
            .push(
                text_input(confirmation_label, app.confirmation.as_str())
                    .secure(true)
                    .on_input(Message::ConfirmationChanged)
                    .padding(10),
            )
            .push(
                button("Create encrypted vault")
                    .width(Length::Fill)
                    .padding(12)
                    .on_press(Message::Create(app.setup_protection)),
            )
            .push(text("Keep your phone authenticator as a backup.").size(12));

        if let Some(problem) = app.tpm_problem {
            content = content
                .push(text(problem).size(12))
                .push(
                    button("Recheck TPM")
                        .style(button::secondary)
                        .on_press(Message::Refresh),
                );
        }
    } else if app.has_vault
        && app.vault_uses_tpm
        && let Some(problem) = app.tpm_problem
    {
        content = content
            .push(text(problem).size(14))
            .push(button("Recheck TPM").on_press(Message::Refresh));
    } else if app.has_vault {
        content = content
            .push(
                text_input(
                    if app.vault_uses_pin {
                        "Vault PIN"
                    } else {
                        "Vault passphrase"
                    },
                    app.passphrase.as_str(),
                )
                .secure(true)
                .on_input(Message::PassphraseChanged)
                .on_submit(Message::Unlock)
                .padding(12),
            )
            .push(
                button("Unlock vault")
                    .width(Length::Fill)
                    .padding(12)
                    .on_press(Message::Unlock),
            );
    } else {
        content = content.push(button("Refresh").on_press(Message::Refresh));
    }

    if app.vault_present && app.unlocked.is_none() && !app.busy {
        content = content.push(
            button("Forgot PIN or passphrase? Reset vault")
                .style(button::secondary)
                .width(Length::Fill)
                .padding(10)
                .on_press(Message::Navigate(Page::ConfirmDelete)),
        );
    }

    let footer = row![
        image(app.jss_logo.clone()).width(32).height(32),
        text("JSS Software").size(12),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    content = content
        .push(text(app.status.as_str()).size(14))
        .push(footer);

    container(scrollable(content)).center(Length::Fill).into()
}
