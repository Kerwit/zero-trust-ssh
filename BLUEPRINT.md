# 🏛️ BLUEPRINT — Zero-Trust Stateless SSH

## Propósito

Sistema de autenticación SSH sin estado (*stateless*) basado en derivación criptográfica determinista por épocas temporales de 60 minutos (**HKDF-SHA256 + Ed25519**).

Elimina las claves públicas estáticas (`~/.ssh/authorized_keys`) y el acceso por contraseña. Cada clave Ed25519 es efímera, vive únicamente en RAM (`ssh-agent` con TTL de época) y requiere aprobación biométrica/hardware en el Enclave Móvil (LittleKey) a través de un túnel USB cifrado (ECDH X25519 + ChaCha20-Poly1305).

---

## Linkages (Mapa del Workspace)

| Componente | Ruta | Responsabilidad |
| --- | --- | --- |
| Workspace Rust | `Cargo.toml` | Define el workspace (`resolver = "2"`) y el perfil `release` optimizado (`opt-level = "z"`, `lto = true`, `panic = "abort"`, `strip = true`). |
| Cliente CLI / Helper | `ssh-usb-unlock/src/` | Binario multiplataforma (macOS/Linux/Windows): CLI (`cli.rs`), gestión idempotente de `~/.ssh/config`, `known_hosts` y `PATH` (`ssh_config.rs`), inyección con TTL en `ssh-agent` (`agent_sync.rs`), bloqueo de memoria (`locked_memory.rs`), túnel USB cifrado en puerto 9422 (`usb_tunnel.rs`). |
| Daemon Servidor OpenSSH | `sshd-epoch-auth/src/main.rs` | Binario Linux estático (`musl`) invocado por OpenSSH como `AuthorizedKeysCommand`; deriva claves públicas Ed25519 válidas para la época actual usando `/etc/ssh/trezor_master.key`. |
| Instaladores y Orquestación | `scripts/` | Auto-instaladores de cliente (`install.sh`, `install.ps1`), servidor (`install-server.sh`, `install_sshd_zero_trust.sh`), orquestador E2E (`orchestrate_zero_trust_ssh.sh`) y utilidades CI (`scripts/ci/`). |
| Release CI/CD | `.github/workflows/release.yml` | Compilación multiplataforma (macOS, Linux musl x86_64/arm64, Windows x64/ARM64) y publicación con `SHA256SUMS.txt`. |
| Documentación de Despliegue | `docs/ZERO_TRUST_SSH_DEPLOYMENT.md` | Arquitectura, hardening de servidor (UFW, Fail2ban, OpenSSH) y flujo de despliegue paso a paso. |

---

## Restricciones (Invariantes del Repositorio)

- **`I1` — Cero secretos en disco y protección de memoria:** Las semillas efímeras y claves privadas nunca se persisten en disco en el cliente ni se imprimen en logs/stdout. Todo material sensible debe limpiarse con `zeroize` y protegerse en RAM mediante `locked_memory.rs` (`mlock` en Unix / `VirtualLock` en Windows), inyectándose exclusivamente en `ssh-agent` con TTL acotado a la época.
- **`I2` — Contrato criptográfico y versiones sincronizadas:** `ssh-usb-unlock` y `sshd-epoch-auth` deben mantener compatibilidad exacta en derivación HKDF-SHA256 + Ed25519, ventana temporal (3600s) y formato de parámetros (`host_id`, `user`, `generation`), así como versiones coherentes en sus `Cargo.toml` al publicar releases.
- **`I3` — Integridad de compilación y tests Rust:** El workspace completo debe compilar y pasar sus pruebas unitarias sin errores (`cargo test --workspace`).
- **`I4` — Portabilidad multiplataforma e idempotencia operativa:** El código de `ssh-usb-unlock` debe preservar compatibilidad condicional Unix/Windows (`cfg(unix)` / `cfg(windows)`), `ssh_config.rs` debe operar de forma idempotente sobre `~/.ssh/config`, y los scripts shell (`scripts/*.sh`) deben mantener sintaxis válida (`sh -n`) sin credenciales reales embebidas.

---

## 📐 Modo Plan — condición de ejecución correcta

El **cómo** se escribe un plan vive en `PLAN-SCHEMA.md` (autoridad). Un plan de este
repositorio es *correcto* solo si, además del gate genérico de `PLAN-SCHEMA.md`, cumple el
binding con los **invariantes declarados en *Restricciones* de este BLUEPRINT**:

1. **Gate de entrada (objetivo falsable).** No se entra a autoría sin un objetivo falsable
   —existe un comando que lo declara V/F—. Una spec, un documento de referencia o un "mejora
   X" **no es una tarea**: contiene tareas; se extraen objetivos falsables y se elige uno.
   Planificar sin objetivo falsable es un loop sin oráculo (sin condición de parada).
   [PLAN-SCHEMA, paso 0]

2. **Cero forks al congelar.** Hechos anclados a manifiesto de `blast-search`; decisiones de
   preferencia resueltas con su razón; `Criterio de HECHO` ejecutable. [PLAN-SCHEMA]

3. **Binding de invariantes.** Si la *Superficie de cambio* del plan toca el dominio de un
   invariante de este BLUEPRINT, el plan **debe**: (a) declararlo en el frontmatter
   `invariants: [...]`, y (b) incluir su **Verificación** en `Criterio de HECHO`. El **gate
   de congelación rechaza** un plan que toque la superficie de un invariante sin su check.
   Sin esto, "el plan se ejecutó" no implica "el plan es correcto para este repo".

4. **Mapa superficie → invariante → check** (qué dispara qué). Una fila por invariante real:

   | Si el plan toca… | declara | y su HECHO incluye |
   | --- | --- | --- |
   | `ssh-usb-unlock/src/{locked_memory,usb_tunnel,agent_sync}.rs`, `sshd-epoch-auth/src/main.rs` | `I1` | Verificar `zeroize`/bloqueo de memoria y ausencia de escritura/logging de secretos + `cargo test --workspace` |
   | `ssh-usb-unlock/Cargo.toml`, `sshd-epoch-auth/Cargo.toml`, derivación HKDF/Ed25519 | `I2` | Verificar paridad de versión y parámetros de derivación entre ambos crates + `cargo test --workspace` |
   | `ssh-usb-unlock/**`, `sshd-epoch-auth/**`, `Cargo.toml` | `I3` | `cargo test --workspace` y `cargo check --workspace --all-targets` con rc=0 |
   | `ssh-usb-unlock/src/ssh_config.rs`, `scripts/*.sh`, `.github/workflows/release.yml` | `I4` | `cargo test -p ssh-usb-unlock` y `sh -n scripts/install.sh scripts/install-server.sh scripts/install_sshd_zero_trust.sh` |

5. **Invariantes con deuda son ratchets.** Para un invariante con violaciones preexistentes,
   el check falla si el plan **aumenta** el conteo respecto al baseline, no si no lo deja en
   cero. Pagar la deuda es un objetivo falsable *aparte*, no un peaje de cada plan.

> **Las implicaciones entre ficheros conviene endurecerlas como gate de commit** (no solo
> línea de HECHO): un invariante que liga dos ficheros (p. ej. "si cambia A, regenera/bumpea
> B") es fácil de olvidar. Encájalo en `prepare-commit-msg` / `PreToolUse` igual que los
> demás gates de BLAST, para que sea invariante dura y no recordatorio.
