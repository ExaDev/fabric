//! Pure-Rust semantic-release, installer, packaging, and manifest generator for `ExaDev/fabric`.
//!
//! Keeps 100% of release automation in Rust so `xtask check-pure-rust` remains strict with
//! zero `.py` or `.sh` scripts tracked in the repository.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const REPO: &str = "ExaDev/fabric";
pub const UNVERSIONED_ASSETS: &[&str] = &["install.sh", "install.ps1", "SHA256SUMS"];
const RELEASE_SECTIONS: &[(&str, &str)] = &[
    ("breaking", "Breaking changes"),
    ("feat", "Features"),
    ("fix", "Fixes"),
    ("perf", "Performance"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCommit {
    pub sha: String,
    pub kind: String,
    pub scope: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePlan {
    pub version: String,
    pub tag: String,
    pub commits: Vec<ReleaseCommit>,
}

pub fn is_plain_semver(version: &str) -> bool {
    let mut parts = version.split('.');
    let Some(maj) = parts.next() else {
        return false;
    };
    let Some(min) = parts.next() else {
        return false;
    };
    let Some(pat) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [maj, min, pat]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn parse_conventional_commit(subject: &str, body: &str) -> Option<(String, Option<String>, String)> {
    let (header, desc) = subject.split_once(": ")?;
    let desc = desc.trim();
    if desc.is_empty() {
        return None;
    }
    let (without_bang, has_bang) = match header.strip_suffix('!') {
        Some(h) => (h, true),
        None => (header, false),
    };
    let (kind_raw, scope) = if let Some((t, rest)) = without_bang.split_once('(') {
        let scope = rest.strip_suffix(')')?;
        if scope.contains('(') || scope.contains(')') {
            return None;
        }
        (t, Some(scope.to_string()))
    } else {
        (without_bang, None)
    };
    if kind_raw.is_empty() || !kind_raw.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    let has_breaking_footer = body
        .lines()
        .any(|l| l.starts_with("BREAKING CHANGE:") || l.starts_with("BREAKING-CHANGE:"));
    let kind = if has_bang || has_breaking_footer {
        "breaking"
    } else {
        kind_raw
    };
    if !matches!(kind, "breaking" | "feat" | "fix" | "perf") {
        return None;
    }
    Some((kind.to_string(), scope, desc.to_string()))
}

pub fn bump_semver(current: &str, kinds: &BTreeSet<String>) -> Result<String, String> {
    if !is_plain_semver(current) {
        return Err(format!("invalid semver '{current}'"));
    }
    let mut parts = current.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);

    if kinds.contains("breaking") {
        if major >= 1 {
            Ok(format!("{}.0.0", major + 1))
        } else {
            Ok(format!("0.{}.0", minor + 1))
        }
    } else if kinds.contains("feat") {
        Ok(format!("{major}.{}.0", minor + 1))
    } else {
        Ok(format!("{major}.{minor}.{}", patch + 1))
    }
}

pub fn read_workspace_version(cargo_toml: &Path) -> Result<String, String> {
    let text = fs::read_to_string(cargo_toml)
        .map_err(|e| format!("read {}: {e}", cargo_toml.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("version = \"") {
            if let Some(ver) = rest.strip_suffix('"') {
                if is_plain_semver(ver) {
                    return Ok(ver.to_string());
                }
            }
        }
    }
    Err(format!("no workspace version found in {}", cargo_toml.display()))
}

pub fn set_workspace_version(cargo_toml: &Path, version: &str) -> Result<(), String> {
    if !is_plain_semver(version) {
        return Err(format!("not a plain semantic version: '{version}'"));
    }
    let text = fs::read_to_string(cargo_toml)
        .map_err(|e| format!("read {}: {e}", cargo_toml.display()))?;
    let mut out = String::with_capacity(text.len() + 8);
    let mut replaced = false;
    for line in text.split_inclusive('\n') {
        if !replaced && line.trim_start().starts_with("version = \"") {
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            let suffix = &line[trimmed.len()..];
            if trimmed
                .strip_prefix("version = \"")
                .and_then(|r| r.strip_suffix('"'))
                .is_some_and(is_plain_semver)
            {
                out.push_str(&format!("version = \"{version}\"{suffix}"));
                replaced = true;
                continue;
            }
        }
        out.push_str(line);
    }
    if !replaced {
        return Err(format!("no workspace version line found in {}", cargo_toml.display()));
    }
    fs::write(cargo_toml, out).map_err(|e| format!("write {}: {e}", cargo_toml.display()))
}

fn git_output(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| format!("exec git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn latest_semver_tag(root: &Path) -> Option<String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(["describe", "--tags", "--abbrev=0", "--match", "v[0-9]*"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let tag = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!tag.is_empty()).then_some(tag)
}

pub fn parse_git_log(raw: &str) -> Vec<ReleaseCommit> {
    let mut out = Vec::new();
    for rec in raw.split('\x1e') {
        let rec = rec.trim_matches(|c| c == '\n' || c == '\r');
        if rec.is_empty() {
            continue;
        }
        let mut fields = rec.splitn(3, '\x1f');
        let sha = fields.next().unwrap_or("").trim();
        let subject = fields.next().unwrap_or("").trim();
        let body = fields.next().unwrap_or("");
        if let Some((kind, scope, description)) = parse_conventional_commit(subject, body) {
            out.push(ReleaseCommit {
                sha: sha.to_string(),
                kind,
                scope,
                description,
            });
        }
    }
    out
}

pub fn compute_release_plan(root: &Path) -> Result<Option<ReleasePlan>, String> {
    let tag = latest_semver_tag(root);
    let range = match tag.as_deref() {
        Some(t) => format!("{t}..HEAD"),
        None => "HEAD".to_string(),
    };
    let raw = git_output(root, &["log", &range, "--format=%h%x1f%s%x1f%b%x1e"])?;
    let commits = parse_git_log(&raw);
    if commits.is_empty() {
        return Ok(None);
    }
    let version = match tag.as_deref() {
        Some(t) => {
            let kinds: BTreeSet<String> = commits.iter().map(|c| c.kind.clone()).collect();
            bump_semver(t.trim_start_matches('v'), &kinds)?
        }
        None => read_workspace_version(&root.join("Cargo.toml"))?,
    };
    Ok(Some(ReleasePlan {
        tag: format!("v{version}"),
        version,
        commits,
    }))
}

pub fn cmd_release_plan(root: &Path, commits_out: Option<&Path>) -> Result<(), String> {
    match compute_release_plan(root)? {
        None => {
            println!("released=false");
            Ok(())
        }
        Some(plan) => {
            if let Some(p) = commits_out {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                let json = serde_json::to_string_pretty(&plan.commits)
                    .map_err(|e| e.to_string())?;
                fs::write(p, format!("{json}\n")).map_err(|e| e.to_string())?;
            }
            println!("released=true");
            println!("version={}", plan.version);
            println!("tag={}", plan.tag);
            Ok(())
        }
    }
}

pub fn render_install_sh() -> String {
    format!(
        r#"#!/bin/sh
# Install Fabric from the latest GitHub release (Linux and macOS):
#   curl -fsSL https://github.com/{REPO}/releases/latest/download/install.sh | sh
# FABRIC_VERSION=v0.1.0 picks a release; FABRIC_INSTALL_DIR sets the bin destination (default ~/.local/bin).
set -eu

repo={REPO}
dir=${{FABRIC_INSTALL_DIR:-$HOME/.local/bin}}
lib_dir=${{FABRIC_LIB_DIR:-$HOME/.local/lib/fabric}}

os=$(uname -s)
arch=$(uname -m)
case "$os-$arch" in
  Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux-aarch64 | Linux-arm64) target=aarch64-unknown-linux-gnu ;;
  Darwin-x86_64 | Darwin-arm64) target=macos-universal ;;
  *) echo "fabric: no release for $os $arch" >&2; exit 1 ;;
esac

if [ -n "${{FABRIC_VERSION:-}}" ]; then
  tag=$FABRIC_VERSION
else
  latest_url=$(curl -fsSL -o /dev/null -w '%{{url_effective}}' "https://github.com/$repo/releases/latest")
  tag=${{latest_url%%\?*}}
  tag=${{tag%/}}
  tag=${{tag##*/}}
  if [ -z "$tag" ] || [ "$tag" = "latest" ] || [ "$tag" = "releases" ]; then
    echo "fabric: could not resolve latest release tag from $latest_url" >&2
    exit 1
  fi
fi
ver=${{tag#v}}
base="https://github.com/$repo/releases/download/$tag"
archive="fabric-$ver-$target.tar.gz"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "$base/$archive" -o "$tmp/$archive"
curl -fsSL "$base/$archive.sha256" -o "$tmp/$archive.sha256"

expected=$(cut -d' ' -f1 "$tmp/$archive.sha256")
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$archive" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$tmp/$archive" | cut -d' ' -f1)
fi
if [ "$expected" != "$actual" ]; then
  echo "fabric: checksum mismatch for $archive" >&2
  exit 1
fi

mkdir -p "$dir" "$tmp/extract"
tar -xzf "$tmp/$archive" -C "$tmp/extract"
for bin in fabric fabricd fabric-vmm-worker; do
  if [ -f "$tmp/extract/$bin" ]; then
    cp -p "$tmp/extract/$bin" "$dir/$bin.new"
    chmod 755 "$dir/$bin.new"
    mv -f "$dir/$bin.new" "$dir/$bin"
    if [ "$os" = "Darwin" ]; then
      xattr -d com.apple.quarantine "$dir/$bin" 2>/dev/null || true
      codesign --verify "$dir/$bin"
    fi
  fi
done
if [ "$os" = "Linux" ]; then
  for helper in fabric-guest-init libfabric_cuda_shim.so libfabric_remexec_preload.so overwire-ebpf; do
    if [ -f "$tmp/extract/$helper" ]; then
      mkdir -p "$lib_dir"
      cp -p "$tmp/extract/$helper" "$lib_dir/$helper"
      case "$helper" in
        *.so | overwire-ebpf) chmod 644 "$lib_dir/$helper" ;;
        *) chmod 755 "$lib_dir/$helper" ;;
      esac
    fi
  done
fi
echo "fabric installed to $dir"
case ":$PATH:" in *":$dir:"*) ;; *) echo "add $dir to PATH to run it" ;; esac
"#
    )
}

pub fn render_install_ps1() -> String {
    format!(
        r#"# Install Fabric from the latest GitHub release (Windows):
#   irm https://github.com/{REPO}/releases/latest/download/install.ps1 | iex
# $env:FABRIC_VERSION = "v0.1.0" picks a release; $env:FABRIC_INSTALL_DIR sets the destination.
$ErrorActionPreference = "Stop"
$repo = "{REPO}"
$dir = if ($env:FABRIC_INSTALL_DIR) {{ $env:FABRIC_INSTALL_DIR }} else {{ Join-Path $env:LOCALAPPDATA "fabric\bin" }}

$target = $null
try {{
  $arch = (Get-CimInstance Win32_Processor | Select-Object -First 1).Architecture
  $target = switch ($arch) {{
    9  {{ "x86_64-pc-windows-msvc" }}
    12 {{ "aarch64-pc-windows-msvc" }}
    default {{ $null }}
  }}
}} catch {{
  $target = $null
}}
if (-not $target) {{
  $proc = $env:PROCESSOR_ARCHITECTURE
  $target = switch ($proc) {{
    "AMD64" {{ "x86_64-pc-windows-msvc" }}
    "ARM64" {{ "aarch64-pc-windows-msvc" }}
    default {{ throw "fabric: no release for processor architecture $proc" }}
  }}
}}

if ($env:FABRIC_VERSION) {{
  $tag = $env:FABRIC_VERSION
}} else {{
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $req = [System.Net.HttpWebRequest]::Create("https://github.com/$repo/releases/latest")
  $req.Method = "HEAD"
  $req.AllowAutoRedirect = $true
  $req.UserAgent = "fabric-installer"
  $resp = $req.GetResponse()
  try {{
    $tag = ($resp.ResponseUri.AbsolutePath.TrimEnd('/') -split '/')[-1]
  }} finally {{
    $resp.Close()
  }}
  if (-not $tag -or $tag -eq "latest" -or $tag -eq "releases") {{
    throw "fabric: could not resolve latest release tag"
  }}
}}
$ver = $tag -replace '^v', ''
$base = "https://github.com/$repo/releases/download/$tag"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ([System.Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {{
  $stem = "fabric-$ver-$target"
  $archive = "$stem.zip"
  Invoke-WebRequest "$base/$archive" -OutFile (Join-Path $tmp $archive)
  Invoke-WebRequest "$base/$archive.sha256" -OutFile (Join-Path $tmp "$archive.sha256")
  $expected = ((Get-Content (Join-Path $tmp "$archive.sha256")) -split " ")[0].ToUpperInvariant()
  $actual = (Get-FileHash (Join-Path $tmp $archive) -Algorithm SHA256).Hash.ToUpperInvariant()
  if ($expected -ne $actual) {{ throw "fabric: checksum mismatch for $archive" }}
  Expand-Archive (Join-Path $tmp $archive) -DestinationPath $tmp
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Copy-Item (Join-Path $tmp "$stem\fabric.exe") (Join-Path $dir "fabric.exe") -Force
  Write-Host "fabric installed to $dir"
  if (($env:PATH -split ";") -notcontains $dir) {{ Write-Host "add $dir to PATH to run it" }}
}} finally {{
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}}
"#
    )
}

pub fn render_vz_entitlements_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.virtualization</key>
  <true/>
  <key>com.apple.security.hypervisor</key>
  <true/>
  <key>com.apple.security.network.client</key>
  <true/>
  <key>com.apple.security.network.server</key>
  <true/>
</dict>
</plist>
"#
}

pub fn render_launchd_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.exadev.fabricd</string>
  <key>AssociatedBundleIdentifiers</key>
  <array>
    <string>dev.exadev.fabric</string>
  </array>
  <key>ProcessType</key>
  <string>Adaptive</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>FABRIC_DOCKER_SOCK</key>
    <string>~/.fabric/docker.sock</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/fabricd</string>
    <string>--state-dir</string>
    <string>/var/lib/fabric</string>
    <string>--listen</string>
    <string>127.0.0.1:9471</string>
    <string>--socket</string>
    <string>/var/run/fabricd.sock</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/var/lib/fabric/fabricd.stdout.log</string>
  <key>StandardErrorPath</key>
  <string>/var/lib/fabric/fabricd.stderr.log</string>
</dict>
</plist>
"#
}

pub fn render_distribution_xml(version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>Fabric</title>
  <pkg-ref id="dev.exadev.fabric" version="{version}" onConclusion="none">fabric-component-{version}.pkg</pkg-ref>
  <choices-outline>
    <line choice="default">
      <line choice="dev.exadev.fabric"/>
    </line>
  </choices-outline>
  <choice id="default"/>
  <choice id="dev.exadev.fabric" visible="false">
    <pkg-ref id="dev.exadev.fabric"/>
  </choice>
</installer-gui-script>
"#
    )
}

pub fn render_systemd_service() -> &'static str {
    r#"[Unit]
Description=Fabric Decentralized Execution Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/fabricd --state-dir /var/lib/fabric --listen 127.0.0.1:9471 --socket /run/fabric/fabricd.sock
Restart=on-failure
RestartSec=2s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/fabric
RuntimeDirectory=fabric
Delegate=yes

[Install]
WantedBy=multi-user.target
"#
}

pub fn render_nfpm_yaml(version: &str, nfpm_arch: &str, stage_dir: &str) -> String {
    format!(
        r#"name: fabric
arch: {nfpm_arch}
platform: linux
version: {version}
section: utils
maintainer: ExaDev <ops@exadev.io>
description: Decentralized three-tier execution fabric for heterogeneous microVM clusters.
homepage: https://github.com/{REPO}
license: Apache-2.0
# Without it fabricd refuses the commands of the fleet that name no microVM.
recommends:
  - bubblewrap
contents:
  - src: {stage_dir}/fabric
    dst: /usr/bin/fabric
    file_info:
      mode: 0755
  - src: {stage_dir}/fabricd
    dst: /usr/bin/fabricd
    file_info:
      mode: 0755
  - src: {stage_dir}/fabric-vmm-worker
    dst: /usr/bin/fabric-vmm-worker
    file_info:
      mode: 0755
  - src: {stage_dir}/fabric-guest-init
    dst: /usr/lib/fabric/fabric-guest-init
    file_info:
      mode: 0755
  - src: {stage_dir}/libfabric_cuda_shim.so
    dst: /usr/lib/fabric/libfabric_cuda_shim.so
    file_info:
      mode: 0644
  - src: {stage_dir}/libfabric_remexec_preload.so
    dst: /usr/lib/fabric/libfabric_remexec_preload.so
    file_info:
      mode: 0644
  - src: {stage_dir}/overwire-ebpf
    dst: /usr/lib/fabric/overwire-ebpf
    file_info:
      mode: 0644
  - src: {stage_dir}/fabricd.service
    dst: /usr/lib/systemd/system/fabricd.service
    file_info:
      mode: 0644
  - src: {stage_dir}/LICENSE
    dst: /usr/share/doc/fabric/LICENSE
    file_info:
      mode: 0644
"#
    )
}

pub fn render_wix_wxs() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">
  <Package Name="fabric" Manufacturer="ExaDev" Version="$(Version)"
           UpgradeCode="d6a8146e-2f4b-4b23-9e42-1a43f91b7c50" Scope="perMachine">
    <MajorUpgrade DowngradeErrorMessage="A newer version of fabric is already installed." />
    <MediaTemplate EmbedCab="yes" />
    <StandardDirectory Id="ProgramFiles64Folder">
      <Directory Id="INSTALLFOLDER" Name="fabric">
        <Component Id="FabricExe" Guid="*">
          <File Id="fabric.exe" Source="$(Binary)" KeyPath="yes" />
        </Component>
        <Component Id="FabricPath" Guid="a7c32981-61b4-40f8-9c12-4c9e0b531f27">
          <Environment Id="FabricPathEnv" Name="PATH" Value="[INSTALLFOLDER]" Part="last" Action="set" System="yes" />
          <CreateFolder />
        </Component>
      </Directory>
    </StandardDirectory>
    <Feature Id="Main" Title="fabric" Level="1">
      <ComponentRef Id="FabricExe" />
      <ComponentRef Id="FabricPath" />
    </Feature>
  </Package>
</Wix>
"#
}

pub fn cmd_emit_assets(
    out_dir: &Path,
    version: &str,
    nfpm_arch: Option<&str>,
    stage: Option<&str>,
) -> Result<(), String> {
    if !is_plain_semver(version) {
        return Err(format!("not a plain semantic version: '{version}'"));
    }
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let install_sh_path = out_dir.join("install.sh");
    fs::write(&install_sh_path, render_install_sh()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&install_sh_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }
    fs::write(out_dir.join("install.ps1"), render_install_ps1()).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("vz.entitlements"), render_vz_entitlements_plist())
        .map_err(|e| e.to_string())?;
    fs::write(out_dir.join("dev.exadev.fabricd.plist"), render_launchd_plist())
        .map_err(|e| e.to_string())?;
    fs::write(out_dir.join("Distribution.xml"), render_distribution_xml(version))
        .map_err(|e| e.to_string())?;
    fs::write(out_dir.join("fabricd.service"), render_systemd_service())
        .map_err(|e| e.to_string())?;
    fs::write(out_dir.join("fabric.wxs"), render_wix_wxs()).map_err(|e| e.to_string())?;
    if let (Some(arch), Some(stage_dir)) = (nfpm_arch, stage) {
        fs::write(
            out_dir.join("nfpm.yaml"),
            render_nfpm_yaml(version, arch, stage_dir),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn download_url(version: &str, asset: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/v{version}/{asset}")
}

fn md_link(version: &str, asset: &str) -> String {
    format!("[`{asset}`]({})", download_url(version, asset))
}

fn list_dist_files(dist_dir: &Path) -> Result<Vec<String>, String> {
    if !dist_dir.is_dir() {
        return Err(format!("dist directory does not exist: {}", dist_dir.display()));
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dist_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.path().is_file() {
            if let Some(name) = entry.file_name().to_str() {
                files.push(name.to_string());
            }
        }
    }
    files.sort();
    Ok(files)
}

pub fn render_release_notes(
    version: &str,
    commits: &[ReleaseCommit],
    dist_files: &[String],
) -> String {
    let dist_set: BTreeSet<&str> = dist_files.iter().map(String::as_str).collect();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut push_link = |name: &str| -> String {
        if let Some(&existing) = dist_set.get(name) {
            used.insert(existing);
            md_link(version, existing)
        } else {
            "—".to_string()
        }
    };

    let mut out = format!("## {version}\n\n");
    for (kind, title) in RELEASE_SECTIONS {
        let group: Vec<&ReleaseCommit> = commits.iter().filter(|c| c.kind == *kind).collect();
        if group.is_empty() {
            continue;
        }
        out.push_str(&format!("### {title}\n\n"));
        for c in group {
            match c.scope.as_deref() {
                Some(scope) => out.push_str(&format!("- **{scope}:** {} ({})\n", c.description, c.sha)),
                None => out.push_str(&format!("- {} ({})\n", c.description, c.sha)),
            }
        }
        out.push('\n');
    }

    out.push_str("### Downloads\n\n");
    out.push_str("#### Install Scripts & Checksums\n\n");
    for (name, desc) in [
        ("install.sh", "Linux and macOS installer (auto-detects architecture; uses universal binary on macOS)"),
        ("install.ps1", "Windows PowerShell installer (x64 and ARM64)"),
        ("SHA256SUMS", "SHA-256 checksums for every asset in this release"),
    ] {
        if dist_set.contains(name) {
            out.push_str(&format!("- {} — {desc}\n", push_link(name)));
        }
    }
    out.push('\n');

    out.push_str("#### Package Managers\n\n");
    out.push_str(&format!(
        "```sh\n\
# Homebrew (Formula: macOS universal + Linux x86_64/arm64)\n\
brew tap {REPO} https://github.com/{REPO}\n\
brew install fabric\n\
\n\
# Homebrew Cask (macOS universal, strips quarantine on ad-hoc signed binaries)\n\
brew install --cask {REPO}/fabric\n\
\n\
# Scoop (Windows x64/ARM64)\n\
scoop bucket add fabric https://github.com/{REPO}\n\
scoop install fabric\n\
```\n\n"
    ));

    out.push_str("#### macOS (Universal `arm64` + `x86_64`, Ad-Hoc Signed)\n\n");
    out.push_str(
        "Universal Mach-O binaries built with `lipo` and ad-hoc signed (`codesign --sign -`). \
`fabricd` and `fabric-vmm-worker` carry `com.apple.security.hypervisor`, \
`com.apple.security.virtualization`, `com.apple.security.network.client`, and \
`com.apple.security.network.server` entitlements. Binaries are not Apple-notarized; if \
downloaded via a browser, clear quarantine with `xattr -dr com.apple.quarantine <path>`.\n\n",
    );
    out.push_str("| Artifact | Download |\n|---|---|\n");
    for name in [
        format!("fabric-{version}-macos-universal.pkg"),
        format!("fabric-{version}-macos-universal.dmg"),
        format!("fabric-{version}-macos-universal.tar.gz"),
        format!("fabric-{version}-macos-universal.tar.gz.sha256"),
        format!("fabric-{version}-macos-universal"),
        format!("fabricd-{version}-macos-universal"),
        format!("fabric-vmm-worker-{version}-macos-universal"),
    ] {
        if dist_set.contains(name.as_str()) {
            out.push_str(&format!("| `{name}` | {} |\n", push_link(&name)));
        }
    }
    out.push('\n');

    out.push_str("#### Linux (`x86_64` & `aarch64`)\n\n");
    out.push_str(
        "| Arch | `.deb` | `.rpm` | Archive (`.tar.gz`) | Checksum |\n\
|---|---|---|---|---|\n",
    );
    for (label, arch, deb_arch, target) in [
        ("x86_64 (`amd64`)", "x86_64", "amd64", "x86_64-unknown-linux-gnu"),
        ("aarch64 (`arm64`)", "aarch64", "arm64", "aarch64-unknown-linux-gnu"),
    ] {
        let deb = format!("fabric_{version}_{deb_arch}.deb");
        let rpm = format!("fabric-{version}.{arch}.rpm");
        let tar = format!("fabric-{version}-{target}.tar.gz");
        let sha = format!("{tar}.sha256");
        if dist_set.contains(deb.as_str())
            || dist_set.contains(rpm.as_str())
            || dist_set.contains(tar.as_str())
        {
            out.push_str(&format!(
                "| {label} | {} | {} | {} | {} |\n",
                push_link(&deb),
                push_link(&rpm),
                push_link(&tar),
                push_link(&sha)
            ));
        }
    }
    out.push('\n');
    out.push_str("Standalone Linux binaries (`fabric-guest-init` is statically linked with musl):\n\n");
    for arch in ["x86_64", "aarch64"] {
        for bin in ["fabric", "fabricd", "fabric-vmm-worker", "fabric-guest-init"] {
            let name = format!("{bin}-{version}-linux-{arch}");
            if dist_set.contains(name.as_str()) {
                out.push_str(&format!("- {}\n", push_link(&name)));
            }
        }
    }
    out.push('\n');

    out.push_str("#### Windows (`x86_64` & `aarch64`)\n\n");
    out.push_str(
        "| Arch | Installer (`.msi`) | Archive (`.zip`) | Standalone (`.exe`) | Checksum |\n\
|---|---|---|---|---|\n",
    );
    for (label, arch, target) in [
        ("x64 (`x86_64`)", "x86_64", "x86_64-pc-windows-msvc"),
        ("ARM64 (`aarch64`)", "aarch64", "aarch64-pc-windows-msvc"),
    ] {
        let msi = format!("fabric-{version}-{target}.msi");
        let zip = format!("fabric-{version}-{target}.zip");
        let exe = format!("fabric-{version}-windows-{arch}.exe");
        let sha = format!("{zip}.sha256");
        if dist_set.contains(msi.as_str())
            || dist_set.contains(zip.as_str())
            || dist_set.contains(exe.as_str())
        {
            out.push_str(&format!(
                "| {label} | {} | {} | {} | {} |\n",
                push_link(&msi),
                push_link(&zip),
                push_link(&exe),
                push_link(&sha)
            ));
        }
    }
    out.push('\n');

    let remaining: Vec<&str> = dist_files
        .iter()
        .map(String::as_str)
        .filter(|name| !used.contains(name))
        .collect();
    if !remaining.is_empty() {
        out.push_str("#### Additional Assets\n\n");
        for name in remaining {
            out.push_str(&format!("- {}\n", md_link(version, name)));
        }
        out.push('\n');
    }

    out.trim_end().to_string() + "\n"
}

pub fn cmd_render_notes(
    version: &str,
    commits_file: &Path,
    dist_dir: &Path,
    out_file: &Path,
) -> Result<(), String> {
    if !is_plain_semver(version) {
        return Err(format!("not a plain semantic version: '{version}'"));
    }
    let commits_raw = fs::read_to_string(commits_file).map_err(|e| e.to_string())?;
    let commits: Vec<ReleaseCommit> =
        serde_json::from_str(&commits_raw).map_err(|e| format!("parse commits JSON: {e}"))?;
    let dist_files = list_dist_files(dist_dir)?;
    let notes = render_release_notes(version, &commits, &dist_files);
    fs::write(out_file, notes).map_err(|e| e.to_string())
}

pub fn verify_release_notes(
    notes_text: &str,
    version: &str,
    dist_files: &[String],
) -> Vec<String> {
    let mut errors = Vec::new();
    if dist_files.is_empty() {
        errors.push("dist directory is empty".to_string());
        return errors;
    }
    let dist_set: BTreeSet<&str> = dist_files.iter().map(String::as_str).collect();
    for name in dist_files {
        if !UNVERSIONED_ASSETS.contains(&name.as_str()) && !name.contains(version) {
            errors.push(format!("release asset '{name}' does not include version '{version}'"));
        }
        let expected = download_url(version, name);
        if !notes_text.contains(&expected) {
            errors.push(format!("missing direct download link for '{name}': {expected}"));
        }
    }

    let prefix = format!("https://github.com/{REPO}/releases/");
    let mut cursor = notes_text;
    while let Some(idx) = cursor.find(&prefix) {
        let rest = &cursor[idx + prefix.len()..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '>' | '"' | '\'' | '`'))
            .unwrap_or(rest.len());
        let tail = &rest[..end];
        if tail.starts_with("latest/download/") {
            errors.push(format!("unpinned /releases/latest/download/ link: {prefix}{tail}"));
        } else if let Some(after_dl) = tail.strip_prefix("download/") {
            if let Some((tag, asset)) = after_dl.split_once('/') {
                if tag != format!("v{version}") {
                    errors.push(format!(
                        "release link targets tag '{tag}' instead of 'v{version}': {prefix}{tail}"
                    ));
                }
                if !dist_set.contains(asset) {
                    errors.push(format!(
                        "notes link asset '{asset}' does not exist in dist directory"
                    ));
                }
            } else {
                errors.push(format!("malformed release download link: {prefix}{tail}"));
            }
        } else {
            errors.push(format!("unexpected release link format: {prefix}{tail}"));
        }
        cursor = &rest[end..];
    }
    errors
}

pub fn cmd_verify_notes(notes_file: &Path, version: &str, dist_dir: &Path) -> Result<(), String> {
    let notes_text = fs::read_to_string(notes_file).map_err(|e| e.to_string())?;
    let dist_files = list_dist_files(dist_dir)?;
    let errors = verify_release_notes(&notes_text, version, &dist_files);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

pub fn parse_sha256sums(contents: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(digest) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let name = name_raw.trim_start_matches('*');
        if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            map.insert(name.to_string(), digest.to_ascii_lowercase());
        }
    }
    map
}

pub fn render_homebrew_formula(version: &str, sums: &BTreeMap<String, String>) -> Result<String, String> {
    let mac = format!("fabric-{version}-macos-universal.tar.gz");
    let lin_x64 = format!("fabric-{version}-x86_64-unknown-linux-gnu.tar.gz");
    let lin_arm = format!("fabric-{version}-aarch64-unknown-linux-gnu.tar.gz");
    let get = |k: &str| {
        sums.get(k)
            .cloned()
            .ok_or_else(|| format!("SHA256SUMS missing entry for '{k}'"))
    };
    Ok(format!(
        r##"class Fabric < Formula
  desc "Decentralized three-tier execution fabric for heterogeneous microVM clusters"
  homepage "https://github.com/{REPO}"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    url "{}"
    sha256 "{}"
  end

  on_linux do
    on_intel do
      url "{}"
      sha256 "{}"
    end
    on_arm do
      url "{}"
      sha256 "{}"
    end
  end

  def install
    bin.install "fabric"
    bin.install "fabricd" if File.exist?("fabricd")
    bin.install "fabric-vmm-worker" if File.exist?("fabric-vmm-worker")
    (lib/"fabric").install "fabric-guest-init" if File.exist?("fabric-guest-init")
    (lib/"fabric").install "libfabric_cuda_shim.so" if File.exist?("libfabric_cuda_shim.so")
    (lib/"fabric").install "libfabric_remexec_preload.so" if File.exist?("libfabric_remexec_preload.so")
    (lib/"fabric").install "overwire-ebpf" if File.exist?("overwire-ebpf")
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/fabric --version")
  end
end
"##,
        download_url(version, &mac),
        get(&mac)?,
        download_url(version, &lin_x64),
        get(&lin_x64)?,
        download_url(version, &lin_arm),
        get(&lin_arm)?,
    ))
}

pub fn render_homebrew_cask(version: &str, sums: &BTreeMap<String, String>) -> Result<String, String> {
    let mac = format!("fabric-{version}-macos-universal.tar.gz");
    let sha = sums
        .get(&mac)
        .ok_or_else(|| format!("SHA256SUMS missing entry for '{mac}'"))?;
    Ok(format!(
        r##"# Rendered by `xtask release-render-manifests` from SHA256SUMS. Do not edit by hand.
cask "fabric" do
  version "{version}"
  sha256 "{sha}"

  url "https://github.com/{REPO}/releases/download/v#{{version}}/fabric-#{{version}}-macos-universal.tar.gz"
  name "Fabric"
  desc "Decentralized three-tier execution fabric for heterogeneous microVM clusters"
  homepage "https://github.com/{REPO}"

  binary "fabric"
  binary "fabricd"
  binary "fabric-vmm-worker"

  # Ad-hoc signed (not notarized): clear download quarantine while keeping entitlements intact.
  postflight do
    %w[fabric fabricd fabric-vmm-worker].each do |bin_name|
      system_command "/usr/bin/xattr",
                     args: ["-dr", "com.apple.quarantine", "#{{staged_path}}/#{{bin_name}}"],
                     must_succeed: false
    end
  end
end
"##
    ))
}

pub fn render_scoop_manifest(version: &str, sums: &BTreeMap<String, String>) -> Result<String, String> {
    let x64 = format!("fabric-{version}-x86_64-pc-windows-msvc.zip");
    let arm64 = format!("fabric-{version}-aarch64-pc-windows-msvc.zip");
    let get = |k: &str| {
        sums.get(k)
            .cloned()
            .ok_or_else(|| format!("SHA256SUMS missing entry for '{k}'"))
    };
    let manifest = serde_json::json!({
        "version": version,
        "description": "Decentralized three-tier execution fabric for heterogeneous microVM clusters",
        "homepage": format!("https://github.com/{REPO}"),
        "license": "Apache-2.0",
        "architecture": {
            "64bit": {
                "url": download_url(version, &x64),
                "hash": get(&x64)?,
                "extract_dir": format!("fabric-{version}-x86_64-pc-windows-msvc")
            },
            "arm64": {
                "url": download_url(version, &arm64),
                "hash": get(&arm64)?,
                "extract_dir": format!("fabric-{version}-aarch64-pc-windows-msvc")
            }
        },
        "bin": "fabric.exe",
        "checkver": {
            "github": format!("https://github.com/{REPO}")
        },
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": format!("https://github.com/{REPO}/releases/download/v$version/fabric-$version-x86_64-pc-windows-msvc.zip"),
                    "extract_dir": "fabric-$version-x86_64-pc-windows-msvc"
                },
                "arm64": {
                    "url": format!("https://github.com/{REPO}/releases/download/v$version/fabric-$version-aarch64-pc-windows-msvc.zip"),
                    "extract_dir": "fabric-$version-aarch64-pc-windows-msvc"
                }
            },
            "hash": {
                "url": format!("https://github.com/{REPO}/releases/download/v$version/SHA256SUMS")
            }
        }
    });
    let mut s = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}

pub fn cmd_render_manifests(root: &Path, version: &str, dist_dir: &Path) -> Result<(), String> {
    if !is_plain_semver(version) {
        return Err(format!("not a plain semantic version: '{version}'"));
    }
    let sums_path = dist_dir.join("SHA256SUMS");
    let sums_text = fs::read_to_string(&sums_path)
        .map_err(|e| format!("read {}: {e}", sums_path.display()))?;
    let sums = parse_sha256sums(&sums_text);
    let formula = render_homebrew_formula(version, &sums)?;
    let cask = render_homebrew_cask(version, &sums)?;
    let scoop = render_scoop_manifest(version, &sums)?;

    fs::create_dir_all(root.join("Formula")).map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join("Casks")).map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join("bucket")).map_err(|e| e.to_string())?;
    fs::write(root.join("Formula/fabric.rb"), formula).map_err(|e| e.to_string())?;
    fs::write(root.join("Casks/fabric.rb"), cask).map_err(|e| e.to_string())?;
    fs::write(root.join("bucket/fabric.json"), scoop).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_dist_files(v: &str) -> Vec<String> {
        vec![
            "SHA256SUMS".into(),
            "install.ps1".into(),
            "install.sh".into(),
            format!("fabric-{v}-aarch64-pc-windows-msvc.msi"),
            format!("fabric-{v}-aarch64-pc-windows-msvc.zip"),
            format!("fabric-{v}-aarch64-pc-windows-msvc.zip.sha256"),
            format!("fabric-{v}-aarch64-unknown-linux-gnu.tar.gz"),
            format!("fabric-{v}-aarch64-unknown-linux-gnu.tar.gz.sha256"),
            format!("fabric-{v}-linux-aarch64"),
            format!("fabric-{v}-linux-x86_64"),
            format!("fabric-{v}-macos-universal"),
            format!("fabric-{v}-macos-universal.dmg"),
            format!("fabric-{v}-macos-universal.pkg"),
            format!("fabric-{v}-macos-universal.tar.gz"),
            format!("fabric-{v}-macos-universal.tar.gz.sha256"),
            format!("fabric-{v}-windows-aarch64.exe"),
            format!("fabric-{v}-windows-x86_64.exe"),
            format!("fabric-{v}-x86_64-pc-windows-msvc.msi"),
            format!("fabric-{v}-x86_64-pc-windows-msvc.zip"),
            format!("fabric-{v}-x86_64-pc-windows-msvc.zip.sha256"),
            format!("fabric-{v}-x86_64-unknown-linux-gnu.tar.gz"),
            format!("fabric-{v}-x86_64-unknown-linux-gnu.tar.gz.sha256"),
            format!("fabric-{v}.aarch64.rpm"),
            format!("fabric-{v}.x86_64.rpm"),
            format!("fabric-guest-init-{v}-linux-aarch64"),
            format!("fabric-guest-init-{v}-linux-x86_64"),
            format!("fabric-vmm-worker-{v}-linux-aarch64"),
            format!("fabric-vmm-worker-{v}-linux-x86_64"),
            format!("fabric-vmm-worker-{v}-macos-universal"),
            format!("fabric_{v}_amd64.deb"),
            format!("fabric_{v}_arm64.deb"),
            format!("fabricd-{v}-linux-aarch64"),
            format!("fabricd-{v}-linux-x86_64"),
            format!("fabricd-{v}-macos-universal"),
        ]
    }

    #[test]
    fn parses_conventional_commits_and_ignores_non_releasable() {
        assert_eq!(
            parse_conventional_commit("feat(vmm): add universal binary", ""),
            Some(("feat".into(), Some("vmm".into()), "add universal binary".into()))
        );
        assert_eq!(
            parse_conventional_commit("fix: tighten credits", ""),
            Some(("fix".into(), None, "tighten credits".into()))
        );
        assert_eq!(
            parse_conventional_commit("perf(net): reduce copies", ""),
            Some(("perf".into(), Some("net".into()), "reduce copies".into()))
        );
        assert_eq!(
            parse_conventional_commit("feat!: drop old ABI", ""),
            Some(("breaking".into(), None, "drop old ABI".into()))
        );
        assert_eq!(
            parse_conventional_commit("fix(cli): adjust flag", "BREAKING CHANGE: renamed"),
            Some(("breaking".into(), Some("cli".into()), "adjust flag".into()))
        );
        assert_eq!(parse_conventional_commit("chore(release): v0.1.0", ""), None);
        assert_eq!(parse_conventional_commit("docs(spec): tweak prose", ""), None);
        assert_eq!(parse_conventional_commit("ci: cache cargo", ""), None);
        assert_eq!(parse_conventional_commit("Merge pull request #1", ""), None);
    }

    #[test]
    fn bumps_semver_for_pre_and_post_1_0() {
        let fix: BTreeSet<String> = ["fix".into()].into_iter().collect();
        let feat: BTreeSet<String> = ["feat".into()].into_iter().collect();
        let brk: BTreeSet<String> = ["breaking".into()].into_iter().collect();

        assert_eq!(bump_semver("0.1.0", &fix).unwrap(), "0.1.1");
        assert_eq!(bump_semver("0.1.0", &feat).unwrap(), "0.2.0");
        assert_eq!(bump_semver("0.1.0", &brk).unwrap(), "0.2.0");
        assert_eq!(bump_semver("1.2.3", &fix).unwrap(), "1.2.4");
        assert_eq!(bump_semver("1.2.3", &feat).unwrap(), "1.3.0");
        assert_eq!(bump_semver("1.2.3", &brk).unwrap(), "2.0.0");
    }

    #[test]
    fn updates_workspace_version_only() {
        let dir = std::env::temp_dir().join(format!("fabric-xtask-ver-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cargo = dir.join("Cargo.toml");
        fs::write(
            &cargo,
            "[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        assert_eq!(read_workspace_version(&cargo).unwrap(), "0.1.0");
        set_workspace_version(&cargo, "0.2.3").unwrap();
        assert_eq!(read_workspace_version(&cargo).unwrap(), "0.2.3");
        assert!(set_workspace_version(&cargo, "v0.2.3").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_and_verifies_notes_strictly() {
        let v = "0.2.0";
        let commits = vec![ReleaseCommit {
            sha: "abc1234".into(),
            kind: "feat".into(),
            scope: Some("release".into()),
            description: "add semantic releases".into(),
        }];
        let files = mock_dist_files(v);
        let notes = render_release_notes(v, &commits, &files);
        assert!(verify_release_notes(&notes, v, &files).is_empty());

        let mut extra_files = files.clone();
        extra_files.push(format!("fabric-{v}-extra.tar.gz"));
        assert!(!verify_release_notes(&notes, v, &extra_files).is_empty());

        let bad_unversioned = vec!["fabric-macos-universal".to_string()];
        assert!(!verify_release_notes(&notes, v, &bad_unversioned).is_empty());

        let bad_latest = format!("{notes}\nhttps://github.com/{REPO}/releases/latest/download/install.sh\n");
        assert!(!verify_release_notes(&bad_latest, v, &files).is_empty());
    }

    #[test]
    fn emits_assets_and_renders_valid_manifests() {
        let dir = std::env::temp_dir().join(format!("fabric-xtask-assets-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        cmd_emit_assets(&dir, "0.1.0", Some("amd64"), Some("/tmp/stage")).unwrap();
        for f in [
            "install.sh",
            "install.ps1",
            "vz.entitlements",
            "dev.exadev.fabricd.plist",
            "Distribution.xml",
            "fabricd.service",
            "fabric.wxs",
            "nfpm.yaml",
        ] {
            assert!(dir.join(f).is_file(), "missing emitted asset {f}");
        }
        #[cfg(unix)]
        {
            let status = Command::new("sh")
                .args(["-n", &dir.join("install.sh").to_string_lossy()])
                .status()
                .unwrap();
            assert!(status.success(), "install.sh failed sh -n syntax check");
        }
        let nfpm_raw = fs::read_to_string(dir.join("nfpm.yaml")).unwrap();
        assert!(
            nfpm_raw.contains("\n  - src: /tmp/stage/fabric\n    dst: /usr/bin/fabric\n    file_info:\n      mode: 0755\n"),
            "nfpm.yaml lost YAML indentation:\n{nfpm_raw}"
        );
        assert!(nfpm_raw.contains("\n  - src: /tmp/stage/overwire-ebpf\n    dst: /usr/lib/fabric/overwire-ebpf\n"), "{nfpm_raw}");
        assert!(nfpm_raw.contains("\nrecommends:\n  - bubblewrap\ncontents:\n"), "{nfpm_raw}");
        let d = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = parse_sha256sums(&format!(
            "{d}  fabric-0.1.0-macos-universal.tar.gz\n\
{d}  fabric-0.1.0-x86_64-unknown-linux-gnu.tar.gz\n\
{d}  fabric-0.1.0-aarch64-unknown-linux-gnu.tar.gz\n\
{d}  fabric-0.1.0-x86_64-pc-windows-msvc.zip\n\
{d}  fabric-0.1.0-aarch64-pc-windows-msvc.zip\n"
        ));
        let formula = render_homebrew_formula("0.1.0", &sums).unwrap();
        assert!(formula.contains("\n  on_macos do\n"));
        assert!(formula.contains("macos-universal.tar.gz"));
        assert!(formula.contains(".install \"overwire-ebpf\""));
        let cask = render_homebrew_cask("0.1.0", &sums).unwrap();
        assert!(cask.contains("\n  binary \"fabric\"\n"));
        assert!(cask.contains("com.apple.quarantine"));
        let scoop_raw = render_scoop_manifest("0.1.0", &sums).unwrap();
        let scoop: serde_json::Value = serde_json::from_str(&scoop_raw).unwrap();
        assert_eq!(scoop["version"], "0.1.0");
        assert!(scoop["architecture"]["arm64"]["url"].as_str().unwrap().contains("aarch64"));
        let _ = fs::remove_dir_all(&dir);
    }
}
