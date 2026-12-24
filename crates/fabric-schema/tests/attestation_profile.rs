//! Closed set of attestation profiles of architecture Section 6.7.

use fabric_schema::runtime::AttestationProfile;

#[test]
fn attestation_has_three_profiles_and_refuses_the_unattested_one() {
    // An enum variant without fields is `[index, []]`; index 0 carries a field and is covered by its own round trip.
    let decode = |index: u8| minicbor::decode::<AttestationProfile>(&[0x82, index, 0x80]);
    assert_eq!(decode(1).unwrap(), AttestationProfile::SignedArtifactOnly);
    assert_eq!(decode(2).unwrap(), AttestationProfile::SignedWorkerQuote);
    assert!(decode(3).is_err());

    let tee = AttestationProfile::HardwareTeeQuote { tee_kind: "sev-snp".into() };
    assert_eq!(minicbor::decode::<AttestationProfile>(&minicbor::to_vec(&tee).unwrap()).unwrap(), tee);
}
