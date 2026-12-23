class Fabric < Formula
  desc "Decentralized three-tier execution fabric for heterogeneous microVM clusters"
  homepage "https://github.com/ExaDev/fabric"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    url "https://github.com/ExaDev/fabric/releases/download/v0.2.0/fabric-0.2.0-macos-universal.tar.gz"
    sha256 "90856090d492a20ad80b04faed20475e02a6b4ecbdbb0bcfe9a548da772ec91b"
  end

  on_linux do
    on_intel do
      url "https://github.com/ExaDev/fabric/releases/download/v0.2.0/fabric-0.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "e9851cd16dfb59605136da5c9e8df7192d995f2c392d728fb70288ba2a55f52e"
    end
    on_arm do
      url "https://github.com/ExaDev/fabric/releases/download/v0.2.0/fabric-0.2.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "b8627db440bbb139eb3f7b9d1f30c7295958d3ea39ec2f1ab4d346b46b4219e5"
    end
  end

  def install
    bin.install "fabric"
    bin.install "fabricd" if File.exist?("fabricd")
    bin.install "fabric-vmm-worker" if File.exist?("fabric-vmm-worker")
    (lib/"fabric").install "fabric-guest-init" if File.exist?("fabric-guest-init")
    (lib/"fabric").install "libfabric_cuda_shim.so" if File.exist?("libfabric_cuda_shim.so")
    (lib/"fabric").install "libfabric_remexec_preload.so" if File.exist?("libfabric_remexec_preload.so")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/fabric --version")
  end
end
