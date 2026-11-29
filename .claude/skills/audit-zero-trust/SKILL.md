---
name: audit-zero-trust
description: Recolecta evidencia quirúrgica con blast-search sobre seguridad criptográfica (I1/I2) o portabilidad/ops (I3/I4) y la delega al agente auditor correspondiente.
---

# 🔍 Audit Zero-Trust (Músculo — Activo)

Recolecta contexto mínimo y exacto del repositorio mediante `blast-search` y delega el juicio al agente correspondiente.

## Procedimiento

1. **Determinar alcance de recolección** según el foco solicitado por el usuario:
   - **Foco criptografía / secretos (`I1`, `I2`)** → agente destino: `crypto-security-auditor`.
   - **Foco portabilidad / config / scripts / release (`I3`, `I4`)** → agente destino: `cross-platform-ops-reviewer`.

2. **Recolección quirúrgica (hilo único de búsqueda):**
   - Abre un hilo con `blast-search` para el foco elegido:
     - Para `I1`/`I2`:
       ```bash
       blast-search "hkdf ed25519 zeroize mlock epoch" --thread audit-zt
       ```
     - Para `I3`/`I4`:
       ```bash
       blast-search "ssh_config cfg unix windows install-server" --thread audit-zt
       ```
   - Si necesitas acotar símbolos concretos (p. ej. túnel USB, `agent_sync` o scripts), refina **dentro del mismo hilo**:
     ```bash
     blast-search "<término específico>" --thread audit-zt
     ```
   - Lee únicamente los rangos relevantes de los ficheros devueltos por el manifiesto.

3. **Delegación obligatoria:**
   - Entrega los fragmentos recolectados y el objetivo de la revisión al agente destino (`crypto-security-auditor` o `cross-platform-ops-reviewer`).
   - No emitas veredicto propio ni redactes planes de remediación desde esta skill.
