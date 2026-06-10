fn main() {
    // SENTINEL Packet Sniffer — Build Script
    // Provides helpful error messages when pcap FFI dependencies are missing.

    println!("cargo:rerun-if-changed=build.rs");

    // Check if we're on Windows and warn about build dependencies
    #[cfg(target_os = "windows")]
    {
        // Check 1: dlltool.exe (MinGW) — required by pcap crate for FFI bindings
        let has_dlltool = std::process::Command::new("dlltool")
            .arg("--version")
            .output()
            .is_ok();

        if !has_dlltool {
            println!("cargo:warning=");
            println!("cargo:warning=⚠️  dlltool.exe not found in PATH!");
            println!("cargo:warning=  The pcap crate needs dlltool (MinGW-w64) to build.");
            println!("cargo:warning=  Install MSYS2 + MinGW-w64 from: https://www.mingw-w64.org/");
            println!("cargo:warning=  Or switch to MSVC toolchain: rustup default stable-msvc");
            println!("cargo:warning=  Or build in WSL: https://learn.microsoft.com/en-us/windows/wsl/");
            println!("cargo:warning=");
        }

        // Check 2: Npcap/WinPcap SDK
        let has_npcap = std::path::Path::new("C:\\Windows\\System32\\wpcap.dll").exists()
            || std::path::Path::new("C:\\Windows\\SysWOW64\\wpcap.dll").exists();

        if !has_npcap {
            println!("cargo:warning=");
            println!("cargo:warning=⚠️  Npcap SDK not detected!");
            println!("cargo:warning=  Install Npcap from: https://npcap.com/#download");
            println!("cargo:warning=  Check 'Install in WinPcap API-compatible Mode'");
            println!("cargo:warning=  Alternative: Use WSL with: apt install libpcap-dev");
            println!("cargo:warning=");
        }
    }

    #[cfg(target_os = "linux")]
    {
        let has_pcap = std::path::Path::new("/usr/include/pcap/pcap.h").exists()
            || std::path::Path::new("/usr/include/pcap.h").exists();

        if !has_pcap {
            println!("cargo:warning=");
            println!("cargo:warning=⚠️  libpcap-dev not found!");
            println!("cargo:warning=  Install with: sudo apt install libpcap-dev");
            println!("cargo:warning=");
        }
    }
}
