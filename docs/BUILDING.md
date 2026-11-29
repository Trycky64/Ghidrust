# Building from source

Moved from the README.

Requirements: a stable Rust toolchain (edition 2021) and `cargo`. Python 3 is needed for the batch memory guard on Windows.

### Windows

```powershell
git clone https://github.com/Trycky64/Ghidrust.git
cd Ghidrust
cargo build --release
.\target\release\ghidrust.exe --version
```

To build the GUI as well: `cargo build --release -p ghidrust-cli -p ghidrust-gui`.

### Linux

```bash
git clone https://github.com/Trycky64/Ghidrust.git
cd Ghidrust
cargo build --release -p ghidrust-cli
./target/release/ghidrust --version
```

The Linux CI job builds and tests the CLI and libraries (the GUI is excluded there). `batch-decompile`, the memory guard and the native differential tests are Windows-only today.
