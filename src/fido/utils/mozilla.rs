use super::{backend_error, FidoDeviceDescriptor};
use crate::error::Error;
use crate::fido::Error as FidoError;
use authenticator::{StatusPinUv, StatusUpdate};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

pub(crate) fn status_channel() -> (Sender<StatusUpdate>, Receiver<FidoError>) {
    let (status_tx, status_rx) = channel();
    let (error_tx, error_rx) = channel();

    // The authenticator waits for a reply to PIN prompts. Drop the prompt
    // so it can finish, and pass the specific PIN error back to enrollment.
    thread::spawn(move || {
        for status in status_rx {
            let error = match status {
                StatusUpdate::PinUvError(StatusPinUv::PinRequired(_)) => FidoError::PinRequired,
                StatusUpdate::PinUvError(StatusPinUv::PinAuthBlocked) => FidoError::KeyLocked,
                StatusUpdate::PinUvError(StatusPinUv::PinBlocked) => FidoError::KeyBlocked,
                StatusUpdate::PinUvError(StatusPinUv::InvalidPin(_, attempts)) => {
                    FidoError::InvalidPin(attempts)
                }
                _ => continue,
            };
            let _ = error_tx.send(error);
            break;
        }
    });
    (status_tx, error_rx)
}

/// Mozilla does not support listing devices.
pub fn list_fido_devices() -> Vec<FidoDeviceDescriptor> {
    vec![]
}

/// Determine if the device requires a PIN.
pub fn device_requires_pin(_: &str) -> Result<bool, Error> {
    Err(backend_error("Mozilla cannot query PIN requirements"))
}

/// Return the number of PIN retries left on the device.
pub fn device_pin_retries(_: &str) -> Result<i32, Error> {
    Err(backend_error("Mozilla cannot query remaining PIN retries"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_prompt_reports_the_error_and_releases_the_authenticator() {
        let (status, errors) = status_channel();
        let (prompt, reply) = channel();
        status.send(StatusUpdate::PresenceRequired).unwrap();
        status
            .send(StatusUpdate::PinUvError(StatusPinUv::PinRequired(prompt)))
            .unwrap();
        drop(status);

        assert!(matches!(errors.recv(), Ok(FidoError::PinRequired)));
        assert!(reply.recv().is_err());
    }
}
