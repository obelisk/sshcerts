#[cfg(not(feature = "fido-support-mozilla"))]
mod ctap2_hid;
#[cfg(not(feature = "fido-support-mozilla"))]
pub use ctap2_hid::sign_with_private_key;

#[cfg(feature = "fido-support-mozilla")]
mod mozilla;
#[cfg(feature = "fido-support-mozilla")]
pub use mozilla::sign_with_private_key;
