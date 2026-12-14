class Spectre < Formula
  desc "Zero-wrapper infrastructure, container, protocol, BOLA & SAST security verifier"
  homepage "https://github.com/AmaQi701/spectre-recon"
  url "https://github.com/AmaQi701/spectre-recon/archive/refs/tags/v24.3.0.tar.gz"
  version "24.3.0"
  license "MIT"

  depends_on "go" => :build
  depends_on "rust" => :build
  depends_on "openssl@3"
  depends_on "python@3.12"

  def install
    openssl = Formula["openssl@3"]
    on_macos do
      system ENV.cxx, "-O3", "-std=c++17", "-dynamiclib", "-fPIC",
             "-I#{openssl.opt_include}", "-L#{openssl.opt_lib}",
             *Dir["core/native/*.cpp"], "-lssl", "-lcrypto",
             "-o", "core/native/libspectre_accel.dylib"
      system "rustc", "--edition=2021", "-C", "opt-level=3", "-C", "strip=debuginfo",
             "--crate-type", "cdylib", "core/native/spectre_rust_core.rs",
             "-o", "core/native/libspectre_rust_core.dylib"
    end
    on_linux do
      system ENV.cxx, "-O3", "-std=c++17", "-shared", "-fPIC", "-pthread",
             "-I#{openssl.opt_include}", "-L#{openssl.opt_lib}",
             *Dir["core/native/*.cpp"], "-lssl", "-lcrypto",
             "-o", "core/native/libspectre_accel.so"
      system "rustc", "--edition=2021", "-C", "opt-level=3", "-C", "strip=debuginfo",
             "--crate-type", "cdylib", "core/native/spectre_rust_core.rs",
             "-o", "core/native/libspectre_rust_core.so"
    end

    cd "core/native" do
      ENV["CGO_ENABLED"] = "0"
      system "go", "build", "-ldflags=-s -w", "-o", "spectre-intel-indexer", "."
      system "go", "build", "-ldflags=-s -w", "-o", "spectre-agent", "./cmd/spectre-agent"
    end

    libexec.install Dir["*"]
    (bin/"spectre").write <<~EOS
      #!/usr/bin/env bash
      exec "#{Formula["python@3.12"].opt_bin}/python3" "#{libexec}/spectre_studio.py" "$@"
    EOS
    (bin/"spectre-cli").write <<~EOS
      #!/usr/bin/env bash
      exec "#{Formula["python@3.12"].opt_bin}/python3" "#{libexec}/spectre_cli.py" "$@"
    EOS
    chmod 0755, bin/"spectre"
    chmod 0755, bin/"spectre-cli"
  end

  test do
    assert_match "SPECTRE_DOCTOR_OK", shell_output("#{bin}/spectre-cli --doctor")
  end
end
