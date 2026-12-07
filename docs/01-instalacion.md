# 01 · Instalación segura de Wazuh

- **Fecha:** 2026-12-06
- **Versión:** Wazuh 4.14.11, despliegue oficial *single-node* en Docker ([wazuh-docker](https://github.com/wazuh/wazuh-docker), tag `v4.14.11` fijo para que sea reproducible)
- **Host:** el mismo servidor Ubuntu 24.04 del proyecto [homelab-hardening](https://github.com/LucioSalva/homelab-hardening) (16 núcleos, 30 GB de RAM, 270 GB libres)

## Arquitectura

```
                 ┌──────────── Docker (red interna) ─────────────┐
 agente (host) ─►│ wazuh.manager ──► wazuh.indexer ◄── wazuh.dashboard │◄── navegador (LAN / Tailscale) :443
  127.0.0.1:1514 └────────────────────────────────────────────────┘
```

- **Manager:** recibe y analiza los eventos de los agentes con reglas.
- **Indexer:** OpenSearch; guarda e indexa las alertas.
- **Dashboard:** interfaz web.
- **Agente:** instalado en el host (no en Docker) para ver todo el sistema.

## Decisiones de seguridad (antes del primer arranque)

### 1. Contraseñas de fábrica eliminadas

El compose y la configuración oficiales traen credenciales públicas en 4 archivos:

| Usuario | Contraseña de fábrica | Acción |
|---|---|---|
| `admin` (indexer) | `SecretPassword` | Contraseña aleatoria de 29 caracteres |
| `kibanaserver` (dashboard → indexer) | `kibanaserver` | Contraseña aleatoria |
| `wazuh-wui` (dashboard → API) | `MyS3cr37P450r.*-` | Contraseña aleatoria |
| `kibanaro`, `logstash`, `readall`, `snapshotrestore` | demo | **Eliminados**: Wazuh no los usa |

- Las contraseñas viven en un `.env` con permisos `600` (nunca se publica) y el compose usa `${VARIABLE}`.
- `internal_users.yml` guarda **hashes bcrypt** generados con la herramienta oficial (`hash.sh`). Antes de arrancar se comprobó con bcrypt que cada hash corresponde a su contraseña del `.env`.
- Se cambiaron **antes del primer arranque**, así que las credenciales de fábrica nunca llegaron a funcionar.

**Verificación (después de arrancar):**

| Intento | Resultado |
|---|---|
| Indexer `admin / SecretPassword` | 401 |
| Indexer `kibanaro / kibanaro` | 401 (el usuario ya no existe) |
| API `wazuh-wui / MyS3cr37P450r.*-` | 401 |
| API `wazuh / wazuh` | 401 |
| Indexer y API con las contraseñas nuevas | 200 |

### 2. Superficie de red mínima

El compose oficial publica todos los puertos en todas las interfaces. Como Docker, en IPv4, se salta UFW (hallazgo del proyecto de hardening), la restricción tiene que estar en el propio compose:

| Puerto | Función | Oficial | Aquí |
|---|---|---|---|
| 9200 | Indexer (base de datos) | todas las interfaces | `127.0.0.1` |
| 55000 | API del manager | todas las interfaces | `127.0.0.1` |
| 1514 | Eventos de agentes | todas las interfaces | `127.0.0.1` (por ahora solo hay un agente local) |
| 1515 | Registro de agentes (sin contraseña) | todas las interfaces | `127.0.0.1` (evita que alguien en la LAN registre agentes falsos) |
| 514/udp | Syslog | todas las interfaces | `127.0.0.1` |
| 443 | Dashboard | todas las interfaces | se mantiene (LAN y Tailscale) |

Verificado con `ss -tulnH`: solo el 443 escucha fuera de `127.0.0.1`.

### 3. Certificados propios

TLS entre los tres componentes con una CA propia del laboratorio (`wazuh-certs-generator`). Todas las llaves quedaron con permisos `400`. La llave de la CA (`root-ca.key`) no sale del servidor.

## Agente en el host

- Repositorio oficial de Wazuh con la llave GPG verificada por huella (`0DCF CA55 47B1 9D2A 6099 5060 96B3 EE5F 2911 1145`) y `signed-by` para que apt solo acepte paquetes de ese repo firmados con esa llave.
- `wazuh-agent=4.14.11-1` (misma versión que el manager) y **`apt-mark hold`**: el agente nunca debe ser más nuevo que el manager, y las actualizaciones automáticas no deben subirlo solas (en el proyecto de hardening, una actualización automática de NVIDIA dejó la GPU fuera de servicio).
- Registrado como agente `001`, estado `Active`.

**Efecto secundario del hardening:** `sudo tee` creó `/etc/apt/sources.list.d/wazuh.list` con permisos `640` (el `UMASK 027` del hardening combinado con el de sudo), y `apt-cache` sin sudo no podía leerlo. Se corrigió a `644`: esos archivos no contienen secretos.

## Primera evaluación: CIS Benchmark (SCA)

El módulo SCA del agente evaluó el host contra el **CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0**:

| Passed | Failed | Not applicable | **Score** |
|---|---|---|---|
| 141 | 123 | 15 | **53 %** |

Evidencia: `evidencia/sca-cis-inicial.txt`. CIS es mucho más estricto que Lynis y está pensado para servidores empresariales recién instalados. Clasificación de las fallas:

| Grupo | Aprox. | Decisión |
|---|---|---|
| Particiones separadas (`/tmp`, `/var`, `/home`, `/var/log`, `/var/log/audit`) | 22 | Aceptado: requiere reinstalar |
| Firewall: CIS evalúa UFW, nftables e iptables, pero solo se debe usar uno | 17 | Mayormente no aplica (se usa UFW). `deny outgoing/routed` aceptado: Docker enruta tráfico |
| Reglas de auditd | 30 | **Mejorar** (más datos para el SIEM) |
| Contraseñas y PAM | 20 | Revisar caso por caso (el acceso es con llave SSH) |
| `ip_forward`, `rp_filter`, redirects | 3–5 | Aceptado: Docker y Tailscale los necesitan |

### Falsos positivos, con la causa confirmada en la regla

- **35659 "sshd PermitRootLogin is disabled":** la regla exige `PermitRootLogin no` en `/etc/ssh/sshd_config` y no revisa los drop-in de `sshd_config.d/`, que es donde está. La configuración efectiva (`sshd -T`) sí es `permitrootlogin no`.
- **35581 "MTA configured for local-only mode":** la regla es `not c:ss -lntu -> r::25 && r:127.0.0.x`, así que falla **justamente cuando** el MTA escucha solo en loopback. Postfix escucha en `127.0.0.1:25` y `[::1]:25`, que es lo correcto. La lógica está invertida.

### Hallazgo real: apport anulaba el hardening de core dumps

La regla 35543 marcó los core dumps como no restringidos. La configuración decía otra cosa, pero el kernel no:

```
/etc/sysctl.d/99-zz-hardening.conf:  fs.suid_dumpable = 0
sysctl fs.suid_dumpable:              fs.suid_dumpable = 2
```

**Causa:** `apport`, el reportador de errores de Ubuntu, escribe `fs/suid_dumpable = 2` al arrancar (`/usr/share/apport/apport`, función `start_apport`). Como arranca después de `systemd-sysctl`, sobrescribe el hardening en cada reinicio. Con el valor 2, los procesos privilegiados pueden generar volcados de memoria, que pueden contener secretos.

**Corrección:** `systemctl disable --now apport` y `enabled=0` en `/etc/default/apport`. Al detenerse, apport restaura los valores seguros (`stop_apport`).

**Verificación:** `fs.suid_dumpable = 0`, `kernel.core_pattern = core`, apport `disabled` e `inactive`.

**Lección:** no basta con escribir la configuración; hay que verificar el valor en ejecución. Otro servicio puede sobrescribirla sin avisar. Lynis 3.0.9 ya mostraba `fs.suid_dumpable (exp: 0) [ DIFFERENT ]` dentro del aviso genérico KRNL-6000, pero pasó desapercibido entre otras diferencias aceptadas; la regla específica de CIS lo hizo visible.
