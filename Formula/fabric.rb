class Fabric < Formula
  desc "Decentralized three-tier execution fabric for heterogeneous microVM clusters"
  homepage "https://github.com/ExaDev/fabric"
  version "0.2.1"
  license "Apache-2.0"

  on_macos do
    url "https://github.com/ExaDev/fabric/releases/download/v0.2.1/fabric-0.2.1-macos-universal.tar.gz"
    sha256 "8208a46da8dac9ed28defc343db3a97c2270bf0fc8355812954742cac64483ff"
  end

  on_linux do
    on_intel do
      url "https://github.com/ExaDev/fabric/releases/download/v0.2.1/fabric-0.2.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "d889040ff934f94d4990076c78753518befdf519cf220bc06978d9647672b626"
    end
    on_arm do
      url "https://github.com/ExaDev/fabric/releases/download/v0.2.1/fabric-0.2.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "44bdc376fd23c6c50a08a9a2c6ab82233928a066b6a54cb1542a3a88b18fa247"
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
