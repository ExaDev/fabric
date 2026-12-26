//! Whether the way of this host to the internet is billed by its traffic, as the operating system knows it.

use fabric_traits::{FabricError, FabricResult};

/// Ask NetworkManager on Linux and Network.framework on macOS.
///
/// # Errors
///
/// If the system does not know, which is no statement that the way is free.
pub(crate) async fn is_metered() -> FabricResult<bool> {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(fabric_macos_ffi::network_path::is_expensive)
            .await
            .map_err(|e| unknown(&e.to_string()))?
            .map_err(|e| unknown(&e))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let output = tokio::process::Command::new("busctl")
            .args(["--system", "--auto-start=no", "get-property"])
            .args(["org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager"])
            .args(["org.freedesktop.NetworkManager", "Metered"])
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| unknown(&format!("run busctl: {e}")))?;
        if !output.status.success() {
            return Err(unknown(String::from_utf8_lossy(&output.stderr).trim()));
        }
        network_manager_metered(&String::from_utf8_lossy(&output.stdout))
            .ok_or_else(|| unknown("NetworkManager has no answer"))
    }
}

fn unknown(why: &str) -> FabricError {
    FabricError::NotFound(format!("the system does not say whether its link is metered: {why}"))
}

/// What the property `Metered` of NetworkManager says, an `NMMetered` as `busctl` prints it.
#[cfg(any(test, not(target_os = "macos")))]
fn network_manager_metered(property: &str) -> Option<bool> {
    match property.trim() {
        // Set by the operator, or guessed from what the link is.
        "u 1" | "u 3" => Some(true),
        "u 2" | "u 4" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_that_network_manager_does_not_know_is_not_taken_for_free() {
        let answers = ["u 0\n", "u 1\n", "u 2\n", "u 3\n", "u 4\n", ""].map(network_manager_metered);
        assert_eq!(answers, [None, Some(true), Some(false), Some(true), Some(false), None]);
    }
}
