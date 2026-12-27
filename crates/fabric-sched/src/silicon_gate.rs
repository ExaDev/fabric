//! Whether an ARM64 guest that runs already may go on running on other processors than those it booted on.
//!
//! A kernel patches itself at its boot for the errata of the processors that it finds. On others it lacks the workarounds of theirs, so only guests whose tenants trust each other go there. Linux also refuses to bring up a vCPU later whose processor has an erratum that the boot did not see, so such a guest has to have all its vCPUs online already.

use fabric_schema::cpu_abi::GuestOrigin;
use fabric_schema::identity::HostId;
use fabric_schema::runtime::{AttestationProfile, GuestIntegrationLevel, VcpuElasticityMode};

/// A guest that runs already and is to go on running on another host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovingGuest {
    /// The host that it runs on.
    pub from: HostId,
    pub origin: GuestOrigin,
}

/// Whether a guest of `origin` may go on running on a host with the processors `silicon`. `trusted` says that the hosts have one owner and the target runs guests of no other tenant. The error says why not.
pub(crate) fn check(origin: &GuestOrigin, silicon: Option<&str>, trusted: bool) -> Result<(), String> {
    let Some(silicon) = silicon else {
        return Err("does not say which processors it has".into());
    };
    if origin.silicon == silicon {
        return Ok(());
    }
    if origin.attestation != AttestationProfile::SignedArtifactOnly {
        return Err("has other processors than those the guest booted on, and a guest with an attestation of hardware stays on the same".into());
    }
    if !trusted {
        return Err("has other processors than those the guest booted on, and another owner or guests of another tenant".into());
    }
    match origin.elasticity {
        VcpuElasticityMode::Fixed => Ok(()),
        VcpuElasticityMode::OriginMaxVcpusCpuset if origin.level == GuestIntegrationLevel::FullAgent => Ok(()),
        VcpuElasticityMode::OriginMaxVcpusCpuset => {
            Err("has other processors than those the guest booted on, and no agent in the guest holds it to the vCPUs that it may use".into())
        }
        VcpuElasticityMode::PsciHotplug | VcpuElasticityMode::AcpiHotplug => {
            Err("has other processors than those the guest booted on, whose kernel could then not bring up the vCPUs that are offline".into())
        }
    }
}
