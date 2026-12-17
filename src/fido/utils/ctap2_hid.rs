use super::{backend_error, FidoDeviceDescriptor};
use crate::error::Error;
use ctap_hid_fido2::{fidokey::get_info::InfoOption, Cfg, FidoKeyHid, HidParam};

pub(crate) fn open_device(path: Option<&str>) -> Result<FidoKeyHid, Error> {
    let devices = match path {
        Some(path) => vec![HidParam::Path(path.to_owned())],
        None => ctap_hid_fido2::get_fidokey_devices()
            .into_iter()
            .map(|device| device.param)
            .collect(),
    };
    FidoKeyHid::new(&devices, &Cfg::init()).map_err(backend_error)
}

/// List connected FIDO2 devices and the paths used to select them.
pub fn list_fido_devices() -> Vec<FidoDeviceDescriptor> {
    ctap_hid_fido2::get_fidokey_devices()
        .into_iter()
        .filter_map(|x| match x.param {
            HidParam::Path(p) => Some(FidoDeviceDescriptor {
                path: p,
                product_string: x.product_string,
            }),
            _ => None,
        })
        .collect()
}

/// Determine if the device requires a PIN.
pub fn device_requires_pin(path: &str) -> Result<bool, Error> {
    open_device(Some(path))?
        .enable_info_option(&InfoOption::ClientPin)
        .map_err(backend_error)?
        .ok_or_else(|| backend_error("Could not get pin status"))
}

/// Return the number of PIN retries left on the device.
pub fn device_pin_retries(path: &str) -> Result<i32, Error> {
    open_device(Some(path))?
        .get_pin_retries()
        .map_err(backend_error)
}
