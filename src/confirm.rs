use anyhow::Result;
#[cfg(not(target_os = "macos"))]
use anyhow::bail;
#[cfg(target_os = "macos")]
use std::process::Command;

/// Display a native macOS confirmation dialog before reading/injecting a Keychain secret.
/// All dynamic values are passed as AppleScript argv parameters (zero script injection risk).
pub fn confirm_blind_fill(alias: &str, origin: &str, fields: &[&str]) -> Result<bool> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (alias, origin, fields);
        bail!("interactive native confirmation dialog is only implemented for macOS");
    }

    #[cfg(target_os = "macos")]
    {
        let fields_desc = fields.join(", ");
        let script = r#"
on run argv
  set aliasName to item 1 of argv
  set targetOrigin to item 2 of argv
  set fieldList to item 3 of argv
  set msg to "ego-keyfill wants to blindly inject credentials from macOS Keychain:" & return & return & "Alias: " & aliasName & return & "Origin: " & targetOrigin & return & "Fields: " & fieldList & return & return & "(The AI agent will NEVER see the plaintext password.)"
  display dialog msg with title "ego-keyfill Security Approval" buttons {"Deny", "Allow Fill"} default button "Allow Fill" cancel button "Deny" giving up after 60
  return "ALLOW"
end run
"#;

        let out = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .arg(alias)
            .arg(origin)
            .arg(&fields_desc)
            .output()?;

        if !out.status.success() {
            return Ok(false);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(stdout.trim() == "ALLOW")
    }
}
