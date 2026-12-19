class Spectre < Formula
  desc "Zero-wrapper 6-layer AppSec, 12-OS LSC, 127-protocol, Cloud CSPM, BOLA & 12-lang SAST verifier"
  homepage "https://github.com/AmaQi701/spectre-recon"
  version "0.1.0"
  license "MIT"

  # Note: `.github/workflows/release.yml` automatically stamps exact per-OS archive SHA-256
  # digests into the published `spectre.rb` GitHub Release asset upon `v0.*` tag build.
  on_macos do
    on_arm do
      url "https://github.com/AmaQi701/spectre-recon/releases/download/v0.1.0/spectre-darwin-arm64.tar.gz"
      sha256 "94e08a58e1390425f891a2e46f0730e27e43898359029758d125a34978b27988"
    end
    on_intel do
      url "https://github.com/AmaQi701/spectre-recon/releases/download/v0.1.0/spectre-darwin-amd64.tar.gz"
      sha256 "328c61c6313a159f28141c24372d9767a22871e30784e154c982610c0f281891"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/AmaQi701/spectre-recon/releases/download/v0.1.0/spectre-linux-arm64.tar.gz"
      sha256 "4c92a2251d785966a59e772429a338184514111457593e36966619c487c24317"
    end
    on_intel do
      url "https://github.com/AmaQi701/spectre-recon/releases/download/v0.1.0/spectre-linux-amd64.tar.gz"
      sha256 "6e30f40f2c1b06c4498a9a56871669315218a98732d917469103c75a69436270"
    end
  end

  head "https://github.com/AmaQi701/spectre-recon.git", branch: "main"

  depends_on "openssl@3"
  depends_on "python@3.12"

  def install
    libexec.install Dir["*"]
    py = Formula["python@3.12"].opt_bin/"python3.12"
    py_libexec = Formula["python@3.12"].opt_libexec/"bin"
    ossl_lib = Formula["openssl@3"].opt_lib

    (bin/"spectre").write <<~EOS
      #!/usr/bin/env bash
      export PATH="#{py_libexec}:$PATH"
      export DYLD_FALLBACK_LIBRARY_PATH="#{ossl_lib}:${DYLD_FALLBACK_LIBRARY_PATH:-}"
      exec "#{libexec}/launch_spectre.sh" "$@"
    EOS
    (bin/"spectre-cli").write <<~EOS
      #!/usr/bin/env bash
      export DYLD_FALLBACK_LIBRARY_PATH="#{ossl_lib}:${DYLD_FALLBACK_LIBRARY_PATH:-}"
      exec "#{py}" "#{libexec}/spectre_cli.py" "$@"
    EOS
    (bin/"spectre-core").write <<~EOS
      #!/usr/bin/env bash
      exec "#{libexec}/core/native/spectre-intel-indexer" "$@"
    EOS
    bins = [bin/"spectre", bin/"spectre-cli", bin/"spectre-core"]
    if (libexec/"core/native/spectre-agent").exist?
      (bin/"spectre-agent").write <<~EOS
        #!/usr/bin/env bash
        exec "#{libexec}/core/native/spectre-agent" "$@"
      EOS
      bins << (bin/"spectre-agent")
    end
    chmod 0755, bins
  end

  test do
    assert_match "SPECTRE_DOCTOR_OK", shell_output("#{bin}/spectre-cli --doctor")
    assert_match "SPECTRE_GO_STANDALONE_DOCTOR_OK", shell_output("#{bin}/spectre-core doctor")
  end
end
