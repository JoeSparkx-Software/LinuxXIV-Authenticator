use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(3);

pub fn send_otp(otp: &str) -> Result<(), &'static str> {
    send_to(SocketAddr::from(([127, 0, 0, 1], 4646)), otp)
}

fn send_to(address: SocketAddr, otp: &str) -> Result<(), &'static str> {
    if otp.len() != 6 || !otp.bytes().all(|c| c.is_ascii_digit()) {
        return Err("Invalid OTP.");
    }

    let mut stream = TcpStream::connect_timeout(&address, TIMEOUT).map_err(|error| {
        if error.kind() == std::io::ErrorKind::ConnectionRefused {
            NOT_READY
        } else {
            "Could not connect to XIVLauncher."
        }
    })?;

    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|_| "Could not configure connection.")?;

    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|_| "Could not configure connection.")?;

    write!(
        stream,
        "GET /ffxivlauncher/{otp} HTTP/1.1\r\n\
         Host: 127.0.0.1:4646\r\n\
         Connection: close\r\n\r\n"
    )
    .map_err(|_| "Could not send OTP to XIVLauncher.")?;

    let mut response = String::new();

    BufReader::new(stream)
        .take(256)
        .read_line(&mut response)
        .map_err(|_| "No response from XIVLauncher.")?;

    let mut parts = response.split_ascii_whitespace();

    match (parts.next(), parts.next()) {
        (Some("HTTP/1.0" | "HTTP/1.1"), Some(status))
            if status
                .parse::<u16>()
                .is_ok_and(|code| (200..300).contains(&code)) =>
        {
            Ok(())
        }
        _ => Err("XIVLauncher did not acknowledge the OTP request."),
    }
}

const NOT_READY: &str = "XIVLauncher is not waiting for an OTP.";
const FLATPAK_ID: &str = "dev.goats.xivlauncher";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    Sent,
    NotReady,
}

pub fn try_send_otp(otp: &str) -> Result<DeliveryStatus, &'static str> {
    match send_otp(otp) {
        Ok(()) => Ok(DeliveryStatus::Sent),
        Err(NOT_READY) => Ok(DeliveryStatus::NotReady),
        Err(error) => Err(error),
    }
}

pub fn launch() -> Result<(), &'static str> {
    use std::process::{Command, Stdio};

    let flatpak_installed = Command::new("flatpak")
        .args(["info", FLATPAK_ID])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());

    let mut command = if flatpak_installed {
        let mut command = Command::new("flatpak");
        command.args(["run", "--command=xivlauncher", FLATPAK_ID]);
        command
    } else {
        Command::new("xivlauncher")
    };

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Could not start XIVLauncher.")?;

    // Reap the launcher process when it eventually exits.
    drop(std::thread::spawn(move || {
        let _ = child.wait();
    }));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn rejects_invalid_otp() {
        assert!(send_otp("12345").is_err());
        assert!(send_otp("1234567").is_err());
        assert!(send_otp("abcdef").is_err());
    }

    #[test]
    fn sends_otp_to_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let mut request = String::new();

            {
                let mut reader = BufReader::new(&mut stream);

                reader.read_line(&mut request).unwrap();

                assert_eq!(request, "GET /ffxivlauncher/123456 HTTP/1.1\r\n");

                loop {
                    let mut line = String::new();

                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
            }

            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        });

        assert!(send_to(address, "123456").is_ok());

        server.join().unwrap();
    }
}
