#![forbid(unsafe_code)]
//! Milestone M13-2 macOS distribution packaging, entitlements, `launchd` service plist,
//! Homebrew cask generator, and optional Apple M3+ nested-KVM Linux appliance bundle.
//!
//! All templates and SHA-256 digests are emitted purely from Rust so `ExaDev/fabric`
//! keeps zero `.sh`, `.rb`, `.plist`, `.xml`, or `.pkg` files tracked in git.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

pub const M3_NESTED_KVM_AAD: &[u8] = b"fabric/node/m3-nested-kvm-bundle/v1";

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (used for Homebrew cask `sha256` with zero extra deps).
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
    }
    out
}

/// Emit macOS entitlements plist for `fabricd` (`Virtualization.framework` & `Hypervisor.framework`).
#[must_use]
pub fn render_virtualization_entitlements_plist() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>com.apple.security.virtualization</key>\n\
  <true/>\n\
  <key>com.apple.security.hypervisor</key>\n\
  <true/>\n\
  <key>com.apple.security.network.client</key>\n\
  <true/>\n\
  <key>com.apple.security.network.server</key>\n\
  <true/>\n\
</dict>\n\
</plist>\n"
        .to_string()
}

/// Emit macOS entitlements plist for the FSKit filesystem module extension.
#[must_use]
pub fn render_fskit_entitlements_plist() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>com.apple.developer.fskit.fsmodule</key>\n\
  <true/>\n\
  <key>com.apple.security.app-sandbox</key>\n\
  <true/>\n\
  <key>com.apple.security.application-groups</key>\n\
  <array>\n\
    <string>group.dev.exadev.fabric</string>\n\
  </array>\n\
</dict>\n\
</plist>\n"
        .to_string()
}

/// Emit macOS `launchd` service plist for `dev.exadev.fabricd`.
#[must_use]
pub fn render_macos_launchd_service_plist(
    bin_path: &Path,
    state_dir: &Path,
    listen_addr: SocketAddr,
    socket_path: &Path,
    docker_socket_path: &Path,
) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>dev.exadev.fabricd</string>\n\
  <key>AssociatedBundleIdentifiers</key>\n\
  <array>\n\
    <string>dev.exadev.fabric</string>\n\
  </array>\n\
  <key>ProcessType</key>\n\
  <string>Adaptive</string>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>FABRIC_DOCKER_SOCK</key>\n\
    <string>{}</string>\n\
  </dict>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{}</string>\n\
    <string>--state-dir</string>\n\
    <string>{}</string>\n\
    <string>--listen</string>\n\
    <string>{}</string>\n\
    <string>--socket</string>\n\
    <string>{}</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>StandardOutPath</key>\n\
  <string>{}/fabricd.stdout.log</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{}/fabricd.stderr.log</string>\n\
</dict>\n\
</plist>\n",
        docker_socket_path.display(),
        bin_path.display(),
        state_dir.display(),
        listen_addr,
        socket_path.display(),
        state_dir.display(),
        state_dir.display(),
    )
}

/// Emit macOS `installer-gui-script` Distribution XML for `productbuild`.
#[must_use]
pub fn render_distribution_xml(version: &str, component_pkg_filename: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<installer-gui-script minSpecVersion=\"2\">\n\
  <title>Fabric</title>\n\
  <pkg-ref id=\"dev.exadev.fabric\" version=\"{version}\" onConclusion=\"none\">{component_pkg_filename}</pkg-ref>\n\
  <choices-outline>\n\
    <line choice=\"default\">\n\
      <line choice=\"dev.exadev.fabric\"/>\n\
    </line>\n\
  </choices-outline>\n\
  <choice id=\"default\"/>\n\
  <choice id=\"dev.exadev.fabric\" visible=\"false\">\n\
    <pkg-ref id=\"dev.exadev.fabric\"/>\n\
  </choice>\n\
</installer-gui-script>\n"
    )
}

/// Emit a Homebrew cask recipe (`fabric.rb`) for distributing the macOS `.pkg`.
#[must_use]
pub fn render_homebrew_cask_rb(
    version: &str,
    pkg_filename: &str,
    pkg_sha256_hex: &str,
    download_url: &str,
) -> String {
    format!(
        "cask \"fabric\" do\n\
  version \"{version}\"\n\
  sha256 \"{pkg_sha256_hex}\"\n\
\n\
  url \"{download_url}\"\n\
  name \"Fabric\"\n\
  desc \"Decentralized Linux and OCI microVM execution fabric\"\n\
  homepage \"https://github.com/ExaDev/fabric\"\n\
\n\
  depends_on macos: \">= :sonoma\"\n\
\n\
  pkg \"{pkg_filename}\"\n\
\n\
  uninstall launchctl: \"dev.exadev.fabricd\",\n\
            pkgutil:   \"dev.exadev.fabric\"\n\
\n\
  zap trash: [\"~/.fabric\"]\n\
end\n"
    )
}

/// Signing and notarization status recorded by [`build_macos_pkg_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotarizationStatus {
    NotarizedAndStapled,
    SignedOnlyNoNotaryCredentials,
    AdHocSignedNoDeveloperId,
    HostNotMacOs,
}

/// Inputs for building a macOS `.pkg` installer bundle and matching Homebrew cask.
#[derive(Debug, Clone)]
pub struct MacosPkgBuildConfig {
    pub version: String,
    pub fabricd_binary: PathBuf,
    pub out_dir: PathBuf,
    pub codesign_identity: Option<String>,
    pub installer_signing_identity: Option<String>,
    pub notary_keychain_profile: Option<String>,
    pub download_base_url: String,
}

/// Output paths and verification flags returned by [`build_macos_pkg_bundle`].
#[derive(Debug, Clone)]
pub struct MacosPkgBuildReport {
    pub component_pkg_path: Option<PathBuf>,
    pub distribution_pkg_path: Option<PathBuf>,
    pub pkg_sha256_hex: String,
    pub entitlements_vz_path: PathBuf,
    pub entitlements_fskit_path: PathBuf,
    pub launchd_plist_path: PathBuf,
    pub distribution_xml_path: PathBuf,
    pub homebrew_cask_path: PathBuf,
    pub codesign_identity_used: String,
    pub entitlements_verified: bool,
    pub plutil_lint_passed: bool,
    pub pkgutil_expand_verified: bool,
    pub notarization_status: NotarizationStatus,
}

#[cfg(target_os = "macos")]
fn find_file_suffix(root: &Path, suffix: &str) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if find_file_suffix(&p, suffix) {
                return true;
            }
        } else if p.to_string_lossy().ends_with(suffix) {
            return true;
        }
    }
    false
}

/// Build macOS entitlements, `launchd` plist, `.pkg` installer, and Homebrew cask recipe.
pub fn build_macos_pkg_bundle(cfg: &MacosPkgBuildConfig) -> FabricResult<MacosPkgBuildReport> {
    if !cfg.fabricd_binary.is_file() {
        return Err(FabricError::InvalidState(format!(
            "fabricd_binary '{}' does not exist",
            cfg.fabricd_binary.display()
        )));
    }
    fs::create_dir_all(&cfg.out_dir)
        .map_err(|e| FabricError::Transport(format!("create macos pkg out_dir: {e}")))?;

    let component_filename = format!("fabric-component-{}.pkg", cfg.version);
    let dist_filename = format!("fabric-{}.pkg", cfg.version);
    let entitlements_vz_path = cfg.out_dir.join("vz.entitlements");
    let entitlements_fskit_path = cfg.out_dir.join("fskit.entitlements");
    let launchd_plist_path = cfg.out_dir.join("dev.exadev.fabricd.plist");
    let distribution_xml_path = cfg.out_dir.join("Distribution.xml");
    let homebrew_cask_path = cfg.out_dir.join("fabric.rb");

    let vz_xml = render_virtualization_entitlements_plist();
    let fskit_xml = render_fskit_entitlements_plist();
    let listen_addr: SocketAddr = "127.0.0.1:7443"
        .parse()
        .map_err(|e| FabricError::InvalidState(format!("parse listen addr: {e}")))?;
    let launchd_xml = render_macos_launchd_service_plist(
        Path::new("/usr/local/bin/fabricd"),
        Path::new("/var/lib/fabric"),
        listen_addr,
        Path::new("/var/run/fabricd.sock"),
        Path::new("~/.fabric/docker.sock"),
    );
    let dist_xml = render_distribution_xml(&cfg.version, &component_filename);

    fs::write(&entitlements_vz_path, &vz_xml)
        .map_err(|e| FabricError::Transport(format!("write vz.entitlements: {e}")))?;
    fs::write(&entitlements_fskit_path, &fskit_xml)
        .map_err(|e| FabricError::Transport(format!("write fskit.entitlements: {e}")))?;
    fs::write(&launchd_plist_path, &launchd_xml)
        .map_err(|e| FabricError::Transport(format!("write launchd plist: {e}")))?;
    fs::write(&distribution_xml_path, &dist_xml)
        .map_err(|e| FabricError::Transport(format!("write Distribution.xml: {e}")))?;

    let identity = cfg
        .codesign_identity
        .clone()
        .unwrap_or_else(|| "-".to_string());
    let download_url = format!(
        "{}/{}",
        cfg.download_base_url.trim_end_matches('/'),
        dist_filename
    );

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        for plist in [
            &entitlements_vz_path,
            &entitlements_fskit_path,
            &launchd_plist_path,
        ] {
            let out = Command::new("/usr/bin/plutil")
                .args(["-lint", &plist.to_string_lossy()])
                .output()
                .map_err(|e| FabricError::Transport(format!("exec plutil: {e}")))?;
            if !out.status.success() {
                return Err(FabricError::InvalidState(format!(
                    "plutil -lint failed for {}: {}",
                    plist.display(),
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
        }

        let pkgroot = cfg.out_dir.join("pkgroot");
        let bin_dir = pkgroot.join("usr/local/bin");
        let daemons_dir = pkgroot.join("Library/LaunchDaemons");
        fs::create_dir_all(&bin_dir)
            .map_err(|e| FabricError::Transport(format!("create pkgroot bin_dir: {e}")))?;
        fs::create_dir_all(&daemons_dir)
            .map_err(|e| FabricError::Transport(format!("create pkgroot daemons_dir: {e}")))?;

        let staged_fabricd = bin_dir.join("fabricd");
        fs::copy(&cfg.fabricd_binary, &staged_fabricd)
            .map_err(|e| FabricError::Transport(format!("stage fabricd: {e}")))?;
        let mut perms = fs::metadata(&staged_fabricd)
            .map_err(|e| FabricError::Transport(format!("stat staged fabricd: {e}")))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&staged_fabricd, perms)
            .map_err(|e| FabricError::Transport(format!("chmod staged fabricd: {e}")))?;
        fs::copy(
            &launchd_plist_path,
            daemons_dir.join("dev.exadev.fabricd.plist"),
        )
        .map_err(|e| FabricError::Transport(format!("stage launchd plist: {e}")))?;

        let sign_out = Command::new("/usr/bin/codesign")
            .args([
                "--force",
                "-s",
                &identity,
                "--entitlements",
                &entitlements_vz_path.to_string_lossy(),
                &staged_fabricd.to_string_lossy(),
            ])
            .output()
            .map_err(|e| FabricError::Transport(format!("exec codesign: {e}")))?;
        if !sign_out.status.success() {
            return Err(FabricError::Transport(format!(
                "codesign failed ({}): {}",
                sign_out.status,
                String::from_utf8_lossy(&sign_out.stderr)
            )));
        }

        let ent_out = Command::new("/usr/bin/codesign")
            .args([
                "-d",
                "--entitlements",
                "-",
                &staged_fabricd.to_string_lossy(),
            ])
            .output()
            .map_err(|e| FabricError::Transport(format!("exec codesign -d: {e}")))?;
        let ent_text = format!(
            "{}{}",
            String::from_utf8_lossy(&ent_out.stdout),
            String::from_utf8_lossy(&ent_out.stderr)
        );
        let entitlements_verified =
            ent_out.status.success() && ent_text.contains("com.apple.security.virtualization");
        if !entitlements_verified {
            return Err(FabricError::Denied(format!(
                "staged fabricd missing virtualization entitlement: {ent_text}"
            )));
        }

        let component_pkg_path = cfg.out_dir.join(&component_filename);
        let dist_pkg_unsigned = cfg.out_dir.join(format!("unsigned-{dist_filename}"));
        let dist_pkg_path = cfg.out_dir.join(&dist_filename);

        let pkgbuild_out = Command::new("/usr/bin/pkgbuild")
            .args([
                "--root",
                &pkgroot.to_string_lossy(),
                "--identifier",
                "dev.exadev.fabric",
                "--version",
                &cfg.version,
                "--install-location",
                "/",
                &component_pkg_path.to_string_lossy(),
            ])
            .output()
            .map_err(|e| FabricError::Transport(format!("exec pkgbuild: {e}")))?;
        if !pkgbuild_out.status.success() {
            return Err(FabricError::Transport(format!(
                "pkgbuild failed ({}): {}",
                pkgbuild_out.status,
                String::from_utf8_lossy(&pkgbuild_out.stderr)
            )));
        }

        let prod_target = if cfg.installer_signing_identity.is_some() {
            &dist_pkg_unsigned
        } else {
            &dist_pkg_path
        };
        let prod_out = Command::new("/usr/bin/productbuild")
            .args([
                "--distribution",
                &distribution_xml_path.to_string_lossy(),
                "--package-path",
                &cfg.out_dir.to_string_lossy(),
                &prod_target.to_string_lossy(),
            ])
            .output()
            .map_err(|e| FabricError::Transport(format!("exec productbuild: {e}")))?;
        if !prod_out.status.success() {
            return Err(FabricError::Transport(format!(
                "productbuild failed ({}): {}",
                prod_out.status,
                String::from_utf8_lossy(&prod_out.stderr)
            )));
        }

        let notarization_status = match (
            cfg.installer_signing_identity.as_deref(),
            cfg.notary_keychain_profile.as_deref(),
        ) {
            (Some(inst_id), Some(profile)) => {
                let ps_out = Command::new("/usr/bin/productsign")
                    .args([
                        "--sign",
                        inst_id,
                        &dist_pkg_unsigned.to_string_lossy(),
                        &dist_pkg_path.to_string_lossy(),
                    ])
                    .output()
                    .map_err(|e| FabricError::Transport(format!("exec productsign: {e}")))?;
                if !ps_out.status.success() {
                    return Err(FabricError::Transport(format!(
                        "productsign failed ({}): {}",
                        ps_out.status,
                        String::from_utf8_lossy(&ps_out.stderr)
                    )));
                }
                let nt_out = Command::new("/usr/bin/xcrun")
                    .args([
                        "notarytool",
                        "submit",
                        &dist_pkg_path.to_string_lossy(),
                        "--keychain-profile",
                        profile,
                        "--wait",
                    ])
                    .output()
                    .map_err(|e| FabricError::Transport(format!("exec notarytool: {e}")))?;
                if !nt_out.status.success() {
                    return Err(FabricError::Transport(format!(
                        "notarytool failed ({}): {}",
                        nt_out.status,
                        String::from_utf8_lossy(&nt_out.stderr)
                    )));
                }
                let st_out = Command::new("/usr/bin/xcrun")
                    .args(["stapler", "staple", &dist_pkg_path.to_string_lossy()])
                    .output()
                    .map_err(|e| FabricError::Transport(format!("exec stapler: {e}")))?;
                if !st_out.status.success() {
                    return Err(FabricError::Transport(format!(
                        "stapler failed ({}): {}",
                        st_out.status,
                        String::from_utf8_lossy(&st_out.stderr)
                    )));
                }
                NotarizationStatus::NotarizedAndStapled
            }
            (Some(inst_id), None) => {
                let ps_out = Command::new("/usr/bin/productsign")
                    .args([
                        "--sign",
                        inst_id,
                        &dist_pkg_unsigned.to_string_lossy(),
                        &dist_pkg_path.to_string_lossy(),
                    ])
                    .output()
                    .map_err(|e| FabricError::Transport(format!("exec productsign: {e}")))?;
                if !ps_out.status.success() {
                    return Err(FabricError::Transport(format!(
                        "productsign failed ({}): {}",
                        ps_out.status,
                        String::from_utf8_lossy(&ps_out.stderr)
                    )));
                }
                NotarizationStatus::SignedOnlyNoNotaryCredentials
            }
            (None, _) if identity == "-" => NotarizationStatus::AdHocSignedNoDeveloperId,
            (None, _) => NotarizationStatus::SignedOnlyNoNotaryCredentials,
        };

        let expanded_dir = cfg.out_dir.join("expanded-verify");
        if expanded_dir.exists() {
            let _ = fs::remove_dir_all(&expanded_dir);
        }
        let exp_out = Command::new("/usr/sbin/pkgutil")
            .args([
                "--expand-full",
                &dist_pkg_path.to_string_lossy(),
                &expanded_dir.to_string_lossy(),
            ])
            .output()
            .map_err(|e| FabricError::Transport(format!("exec pkgutil: {e}")))?;
        if !exp_out.status.success() {
            return Err(FabricError::Transport(format!(
                "pkgutil --expand-full failed ({}): {}",
                exp_out.status,
                String::from_utf8_lossy(&exp_out.stderr)
            )));
        }
        let pkgutil_expand_verified = find_file_suffix(&expanded_dir, "usr/local/bin/fabricd");
        if !pkgutil_expand_verified {
            return Err(FabricError::InvalidState(
                "expanded .pkg missing usr/local/bin/fabricd payload".into(),
            ));
        }

        let pkg_bytes = fs::read(&dist_pkg_path)
            .map_err(|e| FabricError::Transport(format!("read dist pkg for sha256: {e}")))?;
        let pkg_sha256_hex = sha256_hex(&pkg_bytes);
        let cask_rb =
            render_homebrew_cask_rb(&cfg.version, &dist_filename, &pkg_sha256_hex, &download_url);
        fs::write(&homebrew_cask_path, cask_rb)
            .map_err(|e| FabricError::Transport(format!("write fabric.rb cask: {e}")))?;

        Ok(MacosPkgBuildReport {
            component_pkg_path: Some(component_pkg_path),
            distribution_pkg_path: Some(dist_pkg_path),
            pkg_sha256_hex,
            entitlements_vz_path,
            entitlements_fskit_path,
            launchd_plist_path,
            distribution_xml_path,
            homebrew_cask_path,
            codesign_identity_used: identity,
            entitlements_verified,
            plutil_lint_passed: true,
            pkgutil_expand_verified,
            notarization_status,
        })
    }

    #[cfg(not(target_os = "macos"))]
    {
        let mut combined = Vec::new();
        combined.extend_from_slice(dist_xml.as_bytes());
        combined.extend_from_slice(vz_xml.as_bytes());
        combined.extend_from_slice(fskit_xml.as_bytes());
        combined.extend_from_slice(launchd_xml.as_bytes());
        let pkg_sha256_hex = sha256_hex(&combined);
        let cask_rb =
            render_homebrew_cask_rb(&cfg.version, &dist_filename, &pkg_sha256_hex, &download_url);
        fs::write(&homebrew_cask_path, cask_rb)
            .map_err(|e| FabricError::Transport(format!("write fabric.rb cask: {e}")))?;
        Ok(MacosPkgBuildReport {
            component_pkg_path: None,
            distribution_pkg_path: None,
            pkg_sha256_hex,
            entitlements_vz_path,
            entitlements_fskit_path,
            launchd_plist_path,
            distribution_xml_path,
            homebrew_cask_path,
            codesign_identity_used: identity,
            entitlements_verified: false,
            plutil_lint_passed: false,
            pkgutil_expand_verified: false,
            notarization_status: NotarizationStatus::HostNotMacOs,
        })
    }
}

/// Signed metadata for an optional Apple M3+ nested-KVM Linux appliance bundle.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct M3NestedKvmManifest {
    #[n(1)]
    pub version: String,
    #[n(2)]
    pub kernel_digest: Digest32,
    #[n(3)]
    pub initrd_digest: Digest32,
    #[n(4)]
    pub cmdline: String,
    #[n(5)]
    pub enable_nested_virt: bool,
    #[n(6)]
    pub enable_vsock: bool,
    #[n(7)]
    pub min_macos_major: u32,
    #[n(8)]
    pub host_nested_virt_supported: bool,
}

/// Artifacts emitted by [`build_m3_nested_kvm_appliance_bundle`].
#[derive(Debug, Clone)]
pub struct BuiltM3NestedKvmBundle {
    pub manifest_path: PathBuf,
    pub kernel_path: PathBuf,
    pub initrd_path: PathBuf,
    pub manifest: M3NestedKvmManifest,
    pub envelope: CoseSign1Envelope,
}

/// Build an optional Apple M3+ nested-KVM Linux appliance bundle signed with `COSE_Sign1`.
pub fn build_m3_nested_kvm_appliance_bundle(
    out_dir: &Path,
    version: &str,
    kernel_bytes: &[u8],
    initrd_bytes: &[u8],
    signing_key: &SigningKey,
    signer_id: HostId,
    allow_non_m3_host_packaging: bool,
) -> FabricResult<BuiltM3NestedKvmBundle> {
    let host_supported =
        fabric_macos_ffi::vz_driver::AppleVirtualizationDriver::is_nested_virtualization_supported(
        );
    if !host_supported && !allow_non_m3_host_packaging {
        return Err(FabricError::Unsupported(
            "Apple M3+ nested virtualization (VZGenericPlatformConfiguration.isNestedVirtualizationSupported) is unavailable on this host"
                .into(),
        ));
    }
    fs::create_dir_all(out_dir)
        .map_err(|e| FabricError::Transport(format!("create m3 nested-kvm dir: {e}")))?;

    let kernel_path = out_dir.join("Image");
    let initrd_path = out_dir.join("initrd.cpio");
    let manifest_path = out_dir.join("m3-nested-kvm.manifest.cbor");
    fs::write(&kernel_path, kernel_bytes)
        .map_err(|e| FabricError::Transport(format!("write nested-kvm Image: {e}")))?;
    fs::write(&initrd_path, initrd_bytes)
        .map_err(|e| FabricError::Transport(format!("write nested-kvm initrd: {e}")))?;

    let manifest = M3NestedKvmManifest {
        version: version.to_string(),
        kernel_digest: Digest32(*blake3::hash(kernel_bytes).as_bytes()),
        initrd_digest: Digest32(*blake3::hash(initrd_bytes).as_bytes()),
        cmdline: "console=hvc0 kvm-arm.mode=nested panic=-1".to_string(),
        enable_nested_virt: true,
        enable_vsock: true,
        min_macos_major: 15,
        host_nested_virt_supported: host_supported,
    };
    let payload = minicbor::to_vec(&manifest)
        .map_err(|e| FabricError::InvalidState(format!("encode M3NestedKvmManifest: {e}")))?;
    let envelope = CoseSign1Envelope::sign_ed25519(
        signing_key,
        signer_id,
        Some("application/fabric-m3-nested-kvm+cbor"),
        payload,
        M3_NESTED_KVM_AAD,
    )?;
    let env_bytes = minicbor::to_vec(&envelope)
        .map_err(|e| FabricError::InvalidState(format!("encode M3NestedKvm envelope: {e}")))?;
    fs::write(&manifest_path, env_bytes)
        .map_err(|e| FabricError::Transport(format!("write M3NestedKvm manifest: {e}")))?;

    Ok(BuiltM3NestedKvmBundle {
        manifest_path,
        kernel_path,
        initrd_path,
        manifest,
        envelope,
    })
}

/// Verify an M3+ nested-KVM appliance bundle's `COSE_Sign1` signature and BLAKE3 digests on disk.
pub fn verify_m3_nested_kvm_bundle(
    bundle_dir: &Path,
    verifying_key: &VerifyingKey,
) -> FabricResult<M3NestedKvmManifest> {
    let manifest_bytes = fs::read(bundle_dir.join("m3-nested-kvm.manifest.cbor"))
        .map_err(|e| FabricError::Transport(format!("read M3NestedKvm manifest: {e}")))?;
    let env: CoseSign1Envelope = minicbor::decode(&manifest_bytes)
        .map_err(|e| FabricError::InvalidState(format!("decode M3NestedKvm envelope: {e}")))?;
    env.verify_ed25519(verifying_key, M3_NESTED_KVM_AAD)?;
    let manifest: M3NestedKvmManifest = minicbor::decode(&env.payload)
        .map_err(|e| FabricError::InvalidState(format!("decode M3NestedKvmManifest: {e}")))?;
    let kernel_bytes = fs::read(bundle_dir.join("Image"))
        .map_err(|e| FabricError::Transport(format!("read nested-kvm Image: {e}")))?;
    if Digest32(*blake3::hash(&kernel_bytes).as_bytes()) != manifest.kernel_digest {
        return Err(FabricError::Denied(
            "nested-kvm Image BLAKE3 digest mismatch".into(),
        ));
    }
    let initrd_bytes = fs::read(bundle_dir.join("initrd.cpio"))
        .map_err(|e| FabricError::Transport(format!("read nested-kvm initrd: {e}")))?;
    if Digest32(*blake3::hash(&initrd_bytes).as_bytes()) != manifest.initrd_digest {
        return Err(FabricError::Denied(
            "nested-kvm initrd BLAKE3 digest mismatch".into(),
        ));
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
