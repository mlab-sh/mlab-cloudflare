class MlabCloudflare < Formula
  desc "CLI over the Cloudflare API, for read-only account audit"
  homepage "https://github.com/mlab-sh/mlab-cloudflare"
  version "1.0.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-cloudflare/releases/download/v#{version}/mlab-cloudflare-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "a98a6fc10aa21cc4d88a75cf6c34e1efe16bd50c952c4191738fc8deaa8ec957"
    else
      url "https://github.com/mlab-sh/mlab-cloudflare/releases/download/v#{version}/mlab-cloudflare-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "e937b664550dc0162233ef11c55d0b806eaf8d145ec84aa045e8c638f254f887"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-cloudflare/releases/download/v#{version}/mlab-cloudflare-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "4be79268a9c604531f0fa6c246147861d03cb3185dae1d7e35986a679e2b6b00"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-cloudflare/releases/download/v#{version}/mlab-cloudflare-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "85137943998a968f176ac3ef1b3be19ce5cdf205dd9b75c7673eeb70164104b6"
    end
  end

  def install
    bin.install "mlab-cloudflare"
  end

  test do
    assert_match "mlab-cloudflare", shell_output("#{bin}/mlab-cloudflare --version")
  end
end
