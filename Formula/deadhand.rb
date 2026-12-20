class Deadhand < Formula
  desc "Zero-wrapper 6-layer AppSec, 12-OS LSC, 127-protocol, Cloud CSPM, BOLA & 12-lang SAST verifier"
  homepage "https://github.com/perimeter-sec/deadhand"
  version "0.1.0"
  license "MIT"

  # Note: `.github/workflows/release.yml` automatically stamps exact per-OS archive SHA-256
  # digests into the published `deadhand.rb` GitHub Release asset upon `v0.*` tag build.
  on_macos do
    on_arm do
      url "https://github.com/perimeter-sec/deadhand/releases/download/v0.1.0/deadhand-darwin-arm64.tar.gz"
      sha256 "573781bb5d75b2da739f001e201b92f6139494a346b5dc499563502fb59ac95a"
    end
    on_intel do
      url "https://github.com/perimeter-sec/deadhand/releases/download/v0.1.0/deadhand-darwin-amd64.tar.gz"
      sha256 "49173aec533b8a9f203b491cca91f29c8333213909aa318dd6e38224a53cbb5b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/perimeter-sec/deadhand/releases/download/v0.1.0/deadhand-linux-arm64.tar.gz"
      sha256 "eb843a6576500ac0497cbbdfd2795ededc6e5d1def6fa471d642bb505ecb56bd"
    end
    on_intel do
      url "https://github.com/perimeter-sec/deadhand/releases/download/v0.1.0/deadhand-linux-amd64.tar.gz"
      sha256 "bcb046f1c15f6b089f40b228dae2fdafed7e98b8a12a591c7558377836e03f07"
    end
  end

  head "https://github.com/perimeter-sec/deadhand.git", branch: "main"

  depends_on "openssl@3"
  depends_on "python@3.12"

  def install
    libexec.install Dir["*"]
    py = Formula["python@3.12"].opt_bin/"python3.12"
    py_libexec = Formula["python@3.12"].opt_libexec/"bin"
    ossl_lib = Formula["openssl@3"].opt_lib

    (bin/"deadhand").write <<~EOS
      #!/usr/bin/env bash
      export PATH="#{py_libexec}:$PATH"
      export DYLD_FALLBACK_LIBRARY_PATH="#{ossl_lib}:${DYLD_FALLBACK_LIBRARY_PATH:-}"
      exec "#{libexec}/launch_deadhand.sh" "$@"
    EOS
    (bin/"deadhand-cli").write <<~EOS
      #!/usr/bin/env bash
      export DYLD_FALLBACK_LIBRARY_PATH="#{ossl_lib}:${DYLD_FALLBACK_LIBRARY_PATH:-}"
      exec "#{py}" "#{libexec}/deadhand_cli.py" "$@"
    EOS
    (bin/"deadhand-core").write <<~EOS
      #!/usr/bin/env bash
      exec "#{libexec}/core/native/deadhand-intel-indexer" "$@"
    EOS
    bins = [bin/"deadhand", bin/"deadhand-cli", bin/"deadhand-core"]
    if (libexec/"core/native/deadhand-agent").exist?
      (bin/"deadhand-agent").write <<~EOS
        #!/usr/bin/env bash
        exec "#{libexec}/core/native/deadhand-agent" "$@"
      EOS
      bins << (bin/"deadhand-agent")
    end
    chmod 0755, bins
  end

  test do
    assert_match "DEADHAND_DOCTOR_OK", shell_output("#{bin}/deadhand-cli --doctor")
    assert_match "DEADHAND_GO_STANDALONE_DOCTOR_OK", shell_output("#{bin}/deadhand-core doctor")
  end
end
