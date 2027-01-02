//! What a confidential VM needs of the machine that restores it, and what becomes of one that does not get it.

use zeroize::Zeroizing;

use crate::GuestInitError;

/// The firmware that takes the encrypted memory of a confidential VM from the one on another host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFirmware {
    /// The Secure VM Service Module of AMD SEV-SNP.
    Svsm,
    /// The migration domain of Intel TDX.
    MigTd,
}

/// What is known of a checkpoint of a confidential VM and of the machine that is to run it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CvmRestoreSupport {
    /// Whether it is verified that the guest zeroized its keys before the checkpoint.
    pub zeroization_verified: bool,
    /// Whether it is verified that the guest reseeds its random numbers from the silicon (`RDSEED` or `RNDRRS`) after it. Those of the host are known to the host.
    pub silicon_reseed_verified: bool,
    /// `None` on ARM CCA and on every host whose TEE has no such firmware.
    pub import_firmware: Option<ImportFirmware>,
}

/// Why the memory of a checkpoint cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColdBootReason {
    ZeroizationNotVerified,
    SiliconReseedNotVerified,
    NoImportFirmware,
}

impl CvmRestoreSupport {
    /// Whether the memory of the checkpoint may be imported on another machine.
    pub const fn check_import(&self) -> Result<ImportFirmware, ColdBootReason> {
        if !self.zeroization_verified {
            return Err(ColdBootReason::ZeroizationNotVerified);
        }
        if !self.silicon_reseed_verified {
            return Err(ColdBootReason::SiliconReseedNotVerified);
        }
        match self.import_firmware {
            Some(firmware) => Ok(firmware),
            None => Err(ColdBootReason::NoImportFirmware),
        }
    }
}

/// A TEE whose quote was verified against a fresh challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestedTee {
    /// Whether the quote attests a clock that the host cannot change, such as `SecureTSC`.
    pub trusted_clock: bool,
}

/// The key that the memory of one checkpoint is encrypted with. It is used up by the import.
#[derive(Debug)]
pub struct CheckpointKey(Zeroizing<[u8; 32]>);

impl CheckpointKey {
    pub fn new(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The machine that a confidential VM is restored or booted on.
pub trait CvmPlatform {
    fn support(&self) -> CvmRestoreSupport;

    /// Have the TEE quote a challenge that was not used before, and verify the quote.
    fn attest(&mut self) -> Result<AttestedTee, GuestInitError>;

    /// Have the key of the checkpoint released to the firmware of `tee`.
    fn release_checkpoint_key(&mut self, tee: &AttestedTee) -> Result<CheckpointKey, GuestInitError>;

    /// Have the firmware decrypt the memory of the checkpoint into the private `guest_memfd` of the VM.
    fn import_private_memory(
        &mut self,
        firmware: ImportFirmware,
        key: CheckpointKey,
    ) -> Result<(), GuestInitError>;
}

/// Where a confidential VM goes on after a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvmRestoreSite {
    /// In the VM that the snapshot was taken of, whose memory never left it.
    SourceInPlace,
    /// In a new VM, which has to import the memory.
    Target,
}

/// The time that a guest gets over `NTS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtsTier {
    /// The attested clock of the TEE bounds the round trip, so the host cannot delay it unseen.
    BoundedByTeeClock,
    /// The TEE has no attested clock, so the guest does not take part in what needs a bounded time.
    Excluded,
}

impl AttestedTee {
    pub const fn nts_tier(&self) -> NtsTier {
        if self.trusted_clock { NtsTier::BoundedByTeeClock } else { NtsTier::Excluded }
    }
}

/// What came of a restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CvmRestored {
    Running { steps: Vec<&'static str>, nts: NtsTier },
    /// The memory is given up. The VM has to boot from the files that are committed.
    NeedsColdBoot(ColdBootReason),
}
