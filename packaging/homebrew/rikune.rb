class Rikune < Formula
  desc "Universal cross-platform reverse-engineering & binary analysis engine (CLI + MCP)"
  homepage "https://github.com/Last-emo-boy/rikune"
  version "2.7.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Last-emo-boy/rikune/releases/download/v#{version}/rikune-macos-arm64"
      # Replace with SHA-256 from GitHub Release SHA256SUMS.txt when publishing to a Homebrew tap
      sha256 :no_check
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Last-emo-boy/rikune/releases/download/v#{version}/rikune-linux-x86_64"
      sha256 :no_check
    end
  end

  def install
    binary = OS.mac? ? "rikune-macos-arm64" : "rikune-linux-x86_64"
    bin.install binary => "rikune"
  end

  test do
    assert_match "\"version\"", shell_output("#{bin}/rikune status --json")
  end
end
