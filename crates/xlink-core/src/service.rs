use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServicePlatform {
    Macos,
    Linux,
    Windows,
}

impl ServicePlatform {
    pub fn detect_current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Linux
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

impl std::str::FromStr for ServicePlatform {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "macos" | "darwin" | "mac" => Ok(Self::Macos),
            "linux" | "systemd" => Ok(Self::Linux),
            "windows" | "win" => Ok(Self::Windows),
            other => anyhow::bail!("Unsupported service platform '{other}'. Expected: macos, linux, or windows"),
        }
    }
}

/// Generates unattended boot-time daemon definitions for macOS (`LaunchDaemon`), Linux (`systemd`),
/// and Windows (`Scheduled Task`).
///
/// On macOS, when invoked by a standard desktop user (e.g. `xy718`), `UserName` and `HOME` are
/// embedded into the `LaunchDaemon` plist so the daemon boots before desktop login while sharing
/// `~/.xlink/ipc.addr` seamlessly with the user's CLI and Desktop GUI session.
pub fn render_service_config(
    platform: ServicePlatform,
    binary_path: &Path,
    config_path: &Path,
) -> String {
    let bin = binary_path.display();
    let cfg = config_path.display();

    match platform {
        ServicePlatform::Macos => {
            let user_env = detect_macos_non_root_user_block();
            format!(
                r#"<!-- Save to: /Library/LaunchDaemons/com.xlink.daemon.plist -->
<!-- Unattended Mac setup commands (starts before desktop login & disables sleep): -->
<!--   sudo pmset -a sleep 0 disksleep 0 autorestart 1 -->
<!--   sudo chown root:wheel /Library/LaunchDaemons/com.xlink.daemon.plist -->
<!--   sudo launchctl bootstrap system /Library/LaunchDaemons/com.xlink.daemon.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.xlink.daemon</string>
    <key>ProcessType</key>
    <string>Interactive</string>{user_env}
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>up</string>
        <string>--config</string>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>3</integer>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>StandardOutPath</key>
    <string>/tmp/xlink-daemon.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/xlink-daemon.err.log</string>
</dict>
</plist>
"#,
                xml_escape(&bin.to_string()),
                xml_escape(&cfg.to_string())
            )
        }
        ServicePlatform::Linux => format!(
            r#"# Save to: /etc/systemd/system/xlink.service
# Enable: sudo systemctl daemon-reload && sudo systemctl enable --now xlink
[Unit]
Description=xlink Peer-to-Peer High-Performance Overlay Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={bin} up --config {cfg}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"#
        ),
        ServicePlatform::Windows => format!(
            r#"# Run in PowerShell (Administrator) to register xlink at system startup:
$Action = New-ScheduledTaskAction -Execute "{bin}" -Argument "up --config `"{cfg}`""
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName "XlinkDaemon" -Action $Action -Trigger $Trigger -Settings $Settings -Force
Start-ScheduledTask -TaskName "XlinkDaemon"
"#
        ),
    }
}

fn detect_macos_non_root_user_block() -> String {
    let user = std::env::var("SUDO_USER")
        .ok()
        .or_else(|| std::env::var("USER").ok())
        .filter(|u| !u.is_empty() && u != "root");
    let Some(u) = user else {
        return String::new();
    };
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty() && h != "/var/root")
        .unwrap_or_else(|| format!("/Users/{u}"));

    format!(
        r#"
    <key>UserName</key>
    <string>{}</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>{}</string>
    </dict>"#,
        xml_escape(&u),
        xml_escape(&home)
    )
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
