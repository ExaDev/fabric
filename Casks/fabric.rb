# Rendered by `xtask release-render-manifests` from SHA256SUMS. Do not edit by hand.
cask "fabric" do
  version "0.2.1"
  sha256 "8208a46da8dac9ed28defc343db3a97c2270bf0fc8355812954742cac64483ff"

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
