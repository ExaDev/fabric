class Fabric < Formula
  desc "Decentralized three-tier execution fabric for heterogeneous microVM clusters"
  homepage "https://github.com/ExaDev/fabric"
  version "0.1.1"
  license "Apache-2.0"

  on_macos do
    url "https://github.com/ExaDev/fabric/releases/download/v0.1.1/fabric-0.1.1-macos-universal.tar.gz"
    sha256 "f7d2eab047235ead5013c1bf8856ce5bf9bc8654e2ada000bad0cb3f758cf704"
  end

  on_linux do
    on_intel do
      url "https://github.com/ExaDev/fabric/releases/download/v0.1.1/fabric-0.1.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "eebd75e0b6be70623ec787e72a5281042dcd8dc12e32503e679fa3067582f336"
    end
    on_arm do
      url "https://github.com/ExaDev/fabric/releases/download/v0.1.1/fabric-0.1.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9715e44c139e76cacfa3e92b0503755e8e251a4913abb7ac091919e45382a3f5"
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
