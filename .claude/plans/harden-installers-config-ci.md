---
id: 03-harden-installers-config-ci
authored_index_hash: fca52891624b963ec53c0689d7f4b403b3b3d04d59749c02fdfead7dd31c716e
invariants: [I3, I4]
---

# Objetivo
Convertir la verificación SHA-256 de los instaladores a fail-closed, eliminar la ventana TOCTOU en `trezor_master.key`, blindar `ssh_config.rs` contra marcadores rotos y colisiones de backup, y completar los gates de scripts y paridad de versiones en CI.

# Hechos anclados
- F1: `scripts/install.sh:136-141`, `scripts/install-server.sh:337-342` y `scripts/install.ps1:88-93` continúan instalando con `warn` si `SHA256SUMS.txt` no se descarga o falta el hash — blast-search "release.yml install-server install.ps1 ssh_config" · thread · manifest 5807c53cd73ebb9aee594ffd73a9c0ba8c1f4271c392f93e590d850d0e7b0d78
- F2: `scripts/install-server.sh:239-246` y `scripts/install_sshd_zero_trust.sh:47-54` escriben `KEY_FILE` con `cat <<EOF > "${KEY_FILE}"` antes de `chown`/`chmod 0440` — blast-search "ssh_config cfg unix windows install-server" · semantic · manifest 94af73b6fe1674d1dfe4f24e6a3d4a2b7906c62cdc994622a8fcf91d8ed113de
- F3: `ssh-usb-unlock/src/ssh_config.rs:259-311` mantiene `skipping = true` hasta EOF si falta `marker_end` en `strip_managed_block()` y usa granularidad de 1s en `create_config_backup()` — blast-search "ssh_config cfg unix windows install-server" · semantic · manifest 94af73b6fe1674d1dfe4f24e6a3d4a2b7906c62cdc994622a8fcf91d8ed113de
- F4: `.github/workflows/release.yml:108-113, 314` omite `bash -n` para `install_sshd_zero_trust.sh`/`orchestrate_zero_trust_ssh.sh` y no verifica paridad de versión con `sshd-epoch-auth/Cargo.toml` — blast-search "release.yml install-server install.ps1 ssh_config" · thread · manifest 5807c53cd73ebb9aee594ffd73a9c0ba8c1f4271c392f93e590d850d0e7b0d78

# Decisiones cerradas
- D1: Hacer fail-closed la verificación SHA-256 en `install.sh`, `install-server.sh` e `install.ps1` PORQUE una caída de `SHA256SUMS.txt` permite bypass trivial de integridad en descargas de binarios.
- D2: Crear `KEY_FILE` mediante subshell con `umask 077` en un temporal dentro de `/etc/ssh`, aplicar `chown root:"${AUTH_USER}"` + `chmod 0440` y moverlo con `mv -f` PORQUE elimina la ventana TOCTOU world-readable conservando atomicidad POSIX.
- D3: Devolver `Err(...)` desde `strip_managed_block()` cuando `skipping == true` al final del archivo y desambiguar `create_config_backup()` con sufijo `.1`, `.2` PORQUE garantiza I4 preservando bloques ajenos e historial de backups.
- D4: Validar `bash -n` de todos los scripts bash y la igualdad de versión entre ambos `Cargo.toml` en `.github/workflows/release.yml` PORQUE evita publicar releases desincronizados o con scripts rotos.

# Superficie de cambio
- `scripts/install.sh`: reemplazar los `warn` de fallback en la verificación `SHA256SUMS.txt` de `main()` por `die`
- `scripts/install-server.sh`: reemplazar los `warn` de fallback `SHA256SUMS.txt` por `die` en `main()` y escribir `KEY_FILE` en `provision_sshd()` con `umask 077` + temporal en `/etc/ssh` + `chown`/`chmod 0440` + `mv -f`
- `scripts/install_sshd_zero_trust.sh`: escribir `KEY_FILE` con `umask 077` + temporal en `/etc/ssh` + `chown`/`chmod 0440` + `mv -f`
- `scripts/install.ps1`: reemplazar `Write-Warning` por `throw` si falla la descarga de `SHA256SUMS.txt` o falta la entrada del archivo
- `ssh-usb-unlock/src/ssh_config.rs`: devolver `Result<(String, bool), String>` en `strip_managed_block()` fallando ante `marker_end` ausente (actualizando `upsert_host_block()` y `remove_host_block()`), desambiguar colisiones en `create_config_backup()`, y añadir tests unitarios
- `.github/workflows/release.yml`: añadir `bash -n scripts/install_sshd_zero_trust.sh` y `bash -n scripts/orchestrate_zero_trust_ssh.sh` en `test`, y validar paridad de `version` entre `ssh-usb-unlock/Cargo.toml` y `sshd-epoch-auth/Cargo.toml` en `release`

# Criterio de HECHO
- cargo test -p ssh-usb-unlock
- cargo check --workspace --all-targets
- sh -n scripts/install.sh scripts/install-server.sh
- bash -n scripts/install_sshd_zero_trust.sh scripts/orchestrate_zero_trust_ssh.sh
- ! rg -q 'omitiendo verificación de checksum' scripts/install.sh scripts/install-server.sh
- ! rg -q 'continuando\.' scripts/install.sh scripts/install-server.sh scripts/install.ps1
- rg -q 'umask 077' scripts/install-server.sh
- rg -q 'umask 077' scripts/install_sshd_zero_trust.sh
- rg -q 'install_sshd_zero_trust\.sh' .github/workflows/release.yml
- rg -q 'sshd-epoch-auth/Cargo\.toml' .github/workflows/release.yml

# Chequeo de frescura
- re-correr `blast-search "ssh_config cfg unix windows install-server"` y `blast-search "release.yml install-server install.ps1 ssh_config" --thread audit-zt-ops` y comparar manifiestos contra `94af73b6fe1674d1dfe4f24e6a3d4a2b7906c62cdc994622a8fcf91d8ed113de` y `5807c53cd73ebb9aee594ffd73a9c0ba8c1f4271c392f93e590d850d0e7b0d78`.
