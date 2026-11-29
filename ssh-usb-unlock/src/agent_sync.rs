use crate::locked_memory::LockedBuffer;
use ssh_key::{
    private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData},
    LineEnding, PrivateKey,
};
use std::io::Write;
use std::process::{Command, Stdio};

fn format_agent_comment(host_id: &str, user: &str, generation: u32, current_epoch: u64) -> String {
    format!(
        "trezor-epoch:{}:{}:{}:{}",
        host_id, user, generation, current_epoch
    )
}

fn calculate_remaining_ttl_secs(now_secs: u64) -> u64 {
    (3600 - (now_secs % 3600)).max(1)
}

fn parse_agent_key_comment(pubkey_line: &str) -> Option<&str> {
    let mut parts = pubkey_line.split_whitespace();
    let _key_type = parts.next()?;
    let _key_data = parts.next()?;
    parts.next()
}

fn classify_agent_keys<'a>(
    stdout_str: &'a str,
    host_id: &str,
    user: &str,
    generation: u32,
    current_epoch: u64,
) -> (bool, Vec<&'a str>) {
    let expected_comment = format_agent_comment(host_id, user, generation, current_epoch);
    let host_user_prefix = format!("trezor-epoch:{}:{}:", host_id, user);
    let current_epoch_suffix = format!(":{}", current_epoch);

    let mut current_key_already_loaded = false;
    let mut keys_to_purge = Vec::new();

    for line in stdout_str.lines() {
        let trimmed = line.trim();
        let Some(comment) = parse_agent_key_comment(trimmed) else {
            continue;
        };

        if comment == expected_comment {
            current_key_already_loaded = true;
        } else if comment.starts_with(&host_user_prefix)
            || (comment.starts_with("trezor-epoch:") && !comment.ends_with(&current_epoch_suffix))
        {
            // Clave efímera de una hora anterior o de una generación revocada del mismo (host_id, user)
            keys_to_purge.push(trimmed);
        }
    }

    (current_key_already_loaded, keys_to_purge)
}

/// Revisa `ssh-add -L`:
/// - Devuelve `Ok(true)` si la clave de `(host_id, user, generation, current_epoch)` ya está activa en RAM.
/// - Elimina automáticamente cualquier clave `trezor-epoch:` de epochs antiguos o generaciones anteriores.
pub fn sync_agent_epochs(
    host_id: &str,
    user: &str,
    generation: u32,
    current_epoch: u64,
) -> Result<bool, String> {
    let output = Command::new("ssh-add")
        .arg("-L")
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("No se pudo ejecutar ssh-add -L: {}", e))?;

    // Si ssh-add devuelve código != 0 (ej. el agente aún no tiene ninguna identidad cargada), no hay claves activas
    if !output.status.success() {
        return Ok(false);
    }

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let (current_key_already_loaded, keys_to_purge) =
        classify_agent_keys(&stdout_str, host_id, user, generation, current_epoch);

    for key_line in keys_to_purge {
        let _ = remove_public_key_from_agent(key_line);
    }

    Ok(current_key_already_loaded)
}

fn remove_public_key_from_agent(pubkey_line: &str) -> Result<(), String> {
    let mut child = Command::new("ssh-add")
        .args(["-q", "-d", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{}", pubkey_line);
    }
    let _ = child.wait();
    Ok(())
}

/// Construye la clave privada OpenSSH en memoria desde los 32 bytes del `LockedBuffer`
/// y la inyecta por pipe a `ssh-add -q -t <remaining_secs> -` sin tocar el disco.
pub fn inject_ephemeral_key_to_agent(
    seed: &LockedBuffer<32>,
    host_id: &str,
    user: &str,
    generation: u32,
    current_epoch: u64,
    now_secs: u64,
) -> Result<(), String> {
    let comment = format_agent_comment(host_id, user, generation, current_epoch);

    let ed_priv = Ed25519PrivateKey::from_bytes(seed);
    let keypair = Ed25519Keypair::from(ed_priv);
    let priv_key = PrivateKey::new(KeypairData::Ed25519(keypair), comment)
        .map_err(|e| format!("Error construyendo estructura PrivateKey OpenSSH: {}", e))?;

    // ZeroizingString: se limpia automáticamente de la RAM al salir de esta función
    let openssh_pem = priv_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("Error serializando clave OpenSSH en memoria: {}", e))?;

    // TTL estricto hasta el fin de la hora actual (el solape Make-Before-Break ya lo cubre el servidor)
    let remaining_secs = calculate_remaining_ttl_secs(now_secs);

    run_ssh_add_stdin(openssh_pem.as_bytes(), remaining_secs)?;
    eprintln!(
        "🔓 [Zero-Trust SSH] Clave efímera inyectada en RAM para '{}@{}' (expira en {} min).",
        user,
        host_id,
        remaining_secs / 60
    );
    Ok(())
}

fn run_ssh_add_stdin(pem_bytes: &[u8], ttl_secs: u64) -> Result<(), String> {
    let mut cmd = Command::new("ssh-add");
    cmd.args(["-q", "-t", &ttl_secs.to_string(), "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("No se pudo lanzar ssh-add: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(pem_bytes)
            .map_err(|e| format!("Error enviando clave por pipe a ssh-add: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Error esperando a ssh-add: {}", e))?;

    if !output.status.success() {
        let err_msg = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "ssh-add rechazó la clave en RAM: {}",
            err_msg.trim()
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{calculate_remaining_ttl_secs, classify_agent_keys, format_agent_comment};

    #[test]
    fn test_format_agent_comment_includes_generation() {
        assert_eq!(
            format_agent_comment("rasphouse", "root", 2, 498410),
            "trezor-epoch:rasphouse:root:2:498410"
        );
    }

    #[test]
    fn test_calculate_remaining_ttl_secs_strict_hour_boundary() {
        assert_eq!(calculate_remaining_ttl_secs(0), 3600);
        assert_eq!(calculate_remaining_ttl_secs(1800), 1800);
        assert_eq!(calculate_remaining_ttl_secs(3599), 1);
        assert_eq!(calculate_remaining_ttl_secs(3600), 3600);
    }

    #[test]
    fn test_classify_agent_keys_invalidates_rotated_generation_and_old_epochs() {
        let agent_output = "\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI1 user@laptop
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI2 trezor-epoch:rasphouse:root:0:498410
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI3 trezor-epoch:ionos:root:0:498410
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI4 trezor-epoch:ionos:root:0:498409
";
        let (loaded, to_purge) = classify_agent_keys(agent_output, "rasphouse", "root", 1, 498410);
        assert!(!loaded);
        assert_eq!(
            to_purge,
            vec![
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI2 trezor-epoch:rasphouse:root:0:498410",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI4 trezor-epoch:ionos:root:0:498409",
            ]
        );

        let agent_output_current = "\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI5 trezor-epoch:rasphouse:root:1:498410
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI3 trezor-epoch:ionos:root:0:498410
";
        let (loaded, to_purge) =
            classify_agent_keys(agent_output_current, "rasphouse", "root", 1, 498410);
        assert!(loaded);
        assert!(to_purge.is_empty());
    }
}