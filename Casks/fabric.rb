# Rendered by `xtask release-render-manifests` from SHA256SUMS. Do not edit by hand.
cask "fabric" do
  version "0.2.0"
  sha256 "90856090d492a20ad80b04faed20475e02a6b4ecbdbb0bcfe9a548da772ec91b"

  url "https://github.com/ExaDev/fabric/releases/download/v#{version}/fabric-#{version}-macos-universal.tar.gz"
  name "Fabric"
  desc "Decentralized three-tier execution fabric for heterogeneous microVM clusters"
  homepage "https://github.com/ExaDev/fabric"

  binary "fabric"
  binary "fabricd"
  binary "fabric-vmm-worker"

  # Ad-hoc signed (not notarized): clear download quarantine while keeping entitlements intact.
  postflight do
    %w[fabric fabricd fabric-vmm-worker].each do |bin_name|
      system_command "/usr/bin/xattr",
                     args: ["-dr", "com.apple.quarantine", "#{staged_path}/#{bin_name}"],
                     must_succeed: false
    end
  end
end
