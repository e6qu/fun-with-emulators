# fwe for Homebrew, from this repository as a tap:
#
#   brew tap e6qu/fwe https://github.com/e6qu/fun-with-emulators
#   brew install fwe          # the latest release
#   brew install --HEAD fwe   # main
#
# fwe with its add-ons: its display (Linux programs' windows as the Mac's,
# X's through Xwayland), its sound server, and MoltenVK, the Mac's Vulkan
# driver fwe draws on the GPU with. Formula/fwe-basic.rb is fwe alone.
#
# Built from source and signed for this Mac (ad hoc) with the entitlements
# the VM backend and the hardened runtime need (hypervisor.entitlements).
class Fwe < Formula
  desc "Run Linux arm64 programs natively on macOS"
  homepage "https://github.com/e6qu/fun-with-emulators"
  url "https://github.com/e6qu/fun-with-emulators/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "RELEASE_SHA256"
  license "AGPL-3.0-or-later"
  head "https://github.com/e6qu/fun-with-emulators.git", branch: "main"

  depends_on "lld" => :build
  depends_on "rust" => :build
  depends_on arch: :arm64
  depends_on :macos
  depends_on "molten-vk"

  conflicts_with "fwe-basic", because: "both install fwe"

  def install
    # The Linux Vulkan driver fwe serves is linked by lld (Homebrew's Rust
    # has no rust-lld).
    ENV["FWE_LLD"] = Formula["lld"].opt_bin/"ld.lld"
    system "cargo", "install", *std_cargo_args(path: "crates/fwe")
    system "codesign", "--sign", "-", "--force", "--options", "runtime",
           "--entitlements", "hypervisor.entitlements", bin/"fwe"
    # fwe's add-ons, beside fwe, which starts them: its display and its
    # sound server.
    system "cargo", "install", *std_cargo_args(path: "crates/display")
    system "cargo", "install", *std_cargo_args(path: "crates/sound")
    # Fetches the Windows programs the README runs, checked against their
    # pinned SHA-256s.
    bin.install "tools/fwe-fetch"
  end

  test do
    assert_match "fwe ", shell_output("#{bin}/fwe --version")
    assert_match "winfile", shell_output("#{bin}/fwe-fetch --list")
    assert_match "usage: fwe-sound", shell_output("#{bin}/fwe-sound 2>&1", 2)
    assert_match "usage: fwe-display", shell_output("#{bin}/fwe-display 2>&1", 2)
    assert_path_exists Formula["molten-vk"].opt_prefix/"etc/vulkan/icd.d/MoltenVK_icd.json"
    # A static Linux program: guests/asm/hello.S, assembled and linked as the
    # repository's tests do. It writes a line and exits.
    hello = testpath/"hello"
    hello.binwrite <<~EOS.unpack1("m")
      f0VMRgIBAQAAAAAAAAAAAAIAtwABAAAANAEBAAABAABAAAAAAAAAAKgCAAAAAAAAAAAAAEAA
      OAAEAEAABwAFAAYAAAAEAAAAQAAAAAAAAABAAAAAAAEAAEAAAAAAAQAA4AAAAAAAAADgAAAA
      AAAAAAgAAAAAAAAAAQAAAAQAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAABAAAxAQAAAAAAADEB
      AAAAAAAAAAABAAAAAAABAAAABQAAADQBAAAAAAAANAEBAAABAAA0AQEAAAEAACAAAAAAAAAA
      IAAAAAAAAAAAAAEAAAAAAFHldGQGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      AAAAAAAAAAAAAAAAAAAAAAAAaGVsbG8gZnJvbSBsaW51eAoAAAAgAIDSQf/3ECICgNIICIDS
      AQAA1AAAgNLIC4DSAQAA1ExpbmtlcjogTExEIDIzLjEuNSAoaHR0cHM6Ly9naXRodWIuY29t
      L3J1c3QtbGFuZy9sbHZtLXByb2plY3QuZ2l0IDBhNTU3OWViNjQ5ZDM2MzRhOWMzMGFjODcz
      MzAwY2MyOTQ0ZmEwNzApAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAIANAEBAAAB
      AAAAAAAAAAAAAAQAAAAAAAEAIAEAAAABAAAAAAAAAAAAAAwAAAAAAAEAMQEAAAABAAAAAAAA
      AAAAABgAAAAAAAEAIAEAAAABAAAAAAAAAAAAABsAAAAQAAIANAEBAAABAAAAAAAAAAAAAAAu
      cm9kYXRhAC50ZXh0AC5jb21tZW50AC5zeW10YWIALnNoc3RydGFiAC5zdHJ0YWIAACR4AG1l
      c3NhZ2UAbWVzc2FnZV9lbmQAJGQAX3N0YXJ0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAEAAAACAAAA
      AAAAACABAAAAAQAAIAEAAAAAAAARAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAkA
      AAABAAAABgAAAAAAAAA0AQEAAAEAADQBAAAAAAAAIAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAA
      AAAAAAAAAAAPAAAAAQAAADAAAAAAAAAAAAAAAAAAAABUAQAAAAAAAGwAAAAAAAAAAAAAAAAA
      AAABAAAAAAAAAAEAAAAAAAAAGAAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAwAEAAAAAAACQAAAA
      AAAAAAYAAAAFAAAACAAAAAAAAAAYAAAAAAAAACAAAAADAAAAAAAAAAAAAAAAAAAAAAAAAFAC
      AAAAAAAAMgAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAqAAAAAwAAAAAAAAAAAAAA
      AAAAAAAAAACCAgAAAAAAACIAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAA
    EOS
    hello.chmod 0755
    assert_equal "hello from linux\n", shell_output("#{bin}/fwe #{hello}")
  end
end
