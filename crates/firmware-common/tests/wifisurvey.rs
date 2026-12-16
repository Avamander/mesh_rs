//! The Wi-Fi survey engine on the host, compiling the module and its `#[cfg(test)]` tests directly
//! since `[lib] test = false`.
#[path = "../src/net/wifisurvey.rs"]
#[allow(dead_code)]
mod wifisurvey;
