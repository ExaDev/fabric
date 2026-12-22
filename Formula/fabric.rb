class Fabric < Formula
  desc "Decentralized three-tier execution fabric for heterogeneous microVM clusters"
  homepage "https://github.com/ExaDev/fabric"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    url "https://github.com/ExaDev/fabric/releases/download/v0.1.0/fabric-0.1.0-macos-universal.tar.gz"
    sha256 "0ef0bdfd65e89961db0aaf58c6b7babf6e411d7a86c4639f393d6870b0074802"
  end

  on_linux do
    on_intel do
      url "https://github.com/ExaDev/fabric/releases/download/v0.1.0/fabric-0.1.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0edf6e289d1d042fdf76a91fae31280ff828da6f83bcf3e30838ef6b095c4dd9"
    end
    on_arm do
      url "https://github.com/ExaDev/fabric/releases/download/v0.1.0/fabric-0.1.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "386a7f35dc3bbe7af2c2e0fdea528031ab47dd47a03a0fa4e5bcf3dd96e1ce00"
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
