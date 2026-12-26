//! Pure-Rust OS service unit emitters (`systemd` for Linux, `launchd` plist for macOS).

use std::net::SocketAddr;
use std::path::Path;

/// Render a hardened Linux `systemd` service unit for `fabricd`.
/// The tunnel of a daemon that was killed has no filter any more, so systemd takes it down. `$$` is how a unit writes the `$` that the shell sees.
pub fn render_systemd_unit(
    bin_path: &Path,
    state_dir: &Path,
    listen_addr: SocketAddr,
    socket_path: &Path,
) -> String {
    format!(
        "[Unit]\n\
Description=Fabric Decentralized Execution Daemon\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={} --state-dir {} --listen {} --socket {}\n\
ExecStopPost=/bin/sh -c '[ -z \"$$FABRIC_TUNNEL\" ] || ip link set dev \"$$FABRIC_TUNNEL\" down'\n\
Restart=on-failure\n\
RestartSec=2s\n\
NoNewPrivileges=yes\n\
PrivateTmp=yes\n\
ProtectSystem=strict\n\
ReadWritePaths={}\n\
RuntimeDirectory=fabric\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        bin_path.display(),
        state_dir.display(),
        listen_addr,
        socket_path.display(),
        state_dir.display(),
    )
}

/// Render a native macOS `launchd` user/daemon property list for `fabricd`.
pub fn render_launchd_plist(
    bin_path: &Path,
    state_dir: &Path,
    listen_addr: SocketAddr,
    socket_path: &Path,
) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>dev.exadev.fabricd</string>\n\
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
        bin_path.display(),
        state_dir.display(),
        listen_addr,
        socket_path.display(),
        state_dir.display(),
        state_dir.display(),
    )
}
