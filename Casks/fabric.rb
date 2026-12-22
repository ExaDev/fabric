# Rendered by `xtask release-render-manifests` from SHA256SUMS. Do not edit by hand.
cask "fabric" do
  version "0.1.0"
  sha256 "0ef0bdfd65e89961db0aaf58c6b7babf6e411d7a86c4639f393d6870b0074802"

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
