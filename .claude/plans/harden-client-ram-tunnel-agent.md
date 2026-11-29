---
id: 02-harden-client-ram-tunnel-agent
authored_index_hash: fca52891624b963ec53c0689d7f4b403b3b3d04d59749c02fdfead7dd31c716e
invariants: [I1, I2, I3]
---

# Objetivo
Endurecer `ssh-usb-unlock` con bloqueo de memoria fail-closed, validación ECDH/nonce compatible con v1 en el túnel USB, TTL estricto sin fallback inseguro en `ssh-agent` e indexación de caché por `generation`.

# Hechos anclados
- F1: `ssh-usb-unlock/src/locked_memory.rs:42-70` ignora el valor de retorno de `libc::mlock` y `win_mem::VirtualLock` — blast-search "hkdf ed25519 zeroize mlock epoch" · semantic · manifest 8118a23da6ad639aac486337d13ea571acc6a59aba1d959690f372c63410a35e
- F2: `ssh-usb-unlock/src/usb_tunnel.rs:131-203` no comprueba `shared_secret.was_contributory()` ni `resp_nonce_bytes != req_nonce_bytes` antes de `cipher.decrypt()` — blast-search "usb_tunnel agent_sync chacha20poly1305" · thread · manifest b60bad12352e9a8a0319fbde51db76a9a2de4b6e51f6fd785fae779565292dc7
- F3: `ssh-usb-unlock/src/agent_sync.rs:12-112` suma `+ 60` al TTL restante, hace fallback a `run_ssh_add_stdin(..., None)` en Windows y omite `generation` en el comentario `trezor-epoch:{host_id}:{user}:{current_epoch}` — blast-search "usb_tunnel agent_sync chacha20poly1305" · thread · manifest b60bad12352e9a8a0319fbde51db76a9a2de4b6e51f6fd785fae779565292dc7
- F4: `ssh-usb-unlock/src/main.rs:13-41` llama a `sync_agent_epochs()` e `inject_ephemeral_key_to_agent()` sin pasar `generation` — blast-search "usb_tunnel agent_sync chacha20poly1305" · thread · manifest b60bad12352e9a8a0319fbde51db76a9a2de4b6e51f6fd785fae779565292dc7

# Decisiones cerradas
- D1: Hacer `LockedBuffer::new() -> Result<Self, String>` fail-closed validando `mlock == 0` / `VirtualLock != 0` PORQUE el usuario eligió I1 estricto para impedir material criptográfico en RAM paginable.
- D2: Mantener compatibilidad con el protocolo móvil v1 en `usb_tunnel.rs` añadiendo `shared_secret.was_contributory()` y rechazando `resp_nonce_bytes == req_nonce_bytes` sin alterar el HKDF actual PORQUE el usuario decidió no romper la app móvil existente.
- D3: Eliminar el fallback sin TTL (`None`) en Windows y fijar `remaining_secs = (3600 - (now_secs % 3600)).max(1)` en `agent_sync.rs` PORQUE el usuario eligió fail-closed para garantizar I1 estricto y el solape Make-Before-Break ya lo cubre el servidor.
- D4: Incluir `generation` en el comentario de `ssh-agent` (`trezor-epoch:{host_id}:{user}:{generation}:{current_epoch}`) PORQUE rotar `generation` dentro de la misma hora debe invalidar la clave revocada en caché.

# Superficie de cambio
- `ssh-usb-unlock/src/locked_memory.rs`: cambiar `LockedBuffer::new()` a `Result<Self, String>` verificando retorno de `mlock`/`VirtualLock`, ajustar `Default` o eliminarlo si no aplica, y añadir test unitario
- `ssh-usb-unlock/src/usb_tunnel.rs`: en `request_ephemeral_seed_over_usb()`, validar `shared_secret.was_contributory()`, rechazar `resp_nonce_bytes == req_nonce_bytes` antes de descifrar y usar `LockedBuffer::<32>::new()?`
- `ssh-usb-unlock/src/agent_sync.rs`: añadir `generation: u32` a `sync_agent_epochs()` y `inject_ephemeral_key_to_agent()`, formatear comentario `trezor-epoch:{host_id}:{user}:{generation}:{current_epoch}`, fijar `remaining_secs = (3600 - (now_secs % 3600)).max(1)`, eliminar el fallback `None` en `cfg!(windows)` y añadir tests unitarios de TTL y comentario
- `ssh-usb-unlock/src/main.rs`: pasar `generation` a `sync_agent_epochs()` e `inject_ephemeral_key_to_agent()` en `run_unlock()` y actualizar `test_locked_buffer_and_openssh_keypair_generation`

# Criterio de HECHO
- cargo test --workspace
- cargo check --workspace --all-targets
- rg -q 'was_contributory' ssh-usb-unlock/src/usb_tunnel.rs
- rg -q 'resp_nonce_bytes == req_nonce_bytes' ssh-usb-unlock/src/usb_tunnel.rs
- ! rg -q 'run_ssh_add_stdin\(openssh_pem\.as_bytes\(\), None\)' ssh-usb-unlock/src/agent_sync.rs
- ! rg -q '3600 - \(now_secs % 3600\) \+ 60' ssh-usb-unlock/src/agent_sync.rs
- rg -q 'pub fn new\(\) -> Result<Self' ssh-usb-unlock/src/locked_memory.rs

# Chequeo de frescura
- re-correr `blast-search "hkdf ed25519 zeroize mlock epoch"` y `blast-search "usb_tunnel agent_sync chacha20poly1305" --thread audit-zt` y comparar manifiestos contra `8118a23da6ad639aac486337d13ea571acc6a59aba1d959690f372c63410a35e` y `b60bad12352e9a8a0319fbde51db76a9a2de4b6e51f6fd785fae779565292dc7`.
