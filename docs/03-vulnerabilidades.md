# 03 · Detección de vulnerabilidades

El agente inventaría los paquetes instalados (*syscollector*) y el manager los compara con las bases de CVE. Evidencia: `evidencia/vulnerabilidades-resumen.txt`.

## Primera medición: 4,451 vulnerabilidades

| Critical | High | Medium | Low | Sin clasificar | **Total** |
|---|---|---|---|---|---|
| 47 | 1,147 | 1,799 | 369 | 1,089 | **4,451** |

Al agrupar por paquete, el 100 % venía de **dos kernels**:

| Paquete | Vulnerabilidades | Rol |
|---|---|---|
| `linux-image-6.8.0-147-generic` | 3,639 | Kernel viejo de respaldo, sin usar |
| `linux-image-6.8.0-151-generic` | 812 | Kernel en ejecución |

## Remediación

1. `apt upgrade` de 47 paquetes pendientes (lista en `evidencia/actualizaciones-pendientes-antes.txt`): kernel **6.8.0-155**, Docker 29.10.1 y nvidia-container-toolkit. El agente de Wazuh no se actualizó porque tiene `apt-mark hold`.
2. Antes de reiniciar se verificó que DKMS hubiera compilado el módulo NVIDIA para el kernel nuevo (`dkms status`). Sin él, la GPU de Jellyfin habría quedado fuera de servicio, como ya pasó en el proyecto de hardening.
3. Reinicio. Verificado después: kernel 155, GPU dentro del contenedor, 18 contenedores arriba, agente activo, `systemctl --failed` vacío y `fs.suid_dumpable = 0` (la corrección de apport sobrevive al reinicio).
4. Purga de los 7 paquetes del kernel 147. El 151 queda como respaldo probado.

## Resultado

| | Critical | High | Medium | Low | Sin clasificar | **Total** |
|---|---|---|---|---|---|---|
| Antes | 47 | 1,147 | 1,799 | 369 | 1,089 | **4,451** |
| Después | 20 | 426 | 732 | 104 | 342 | **1,624** (−64 %) |

## Lectura honesta del número

- **El kernel nuevo tiene exactamente las mismas 812 vulnerabilidades que el 151.** Son CVEs sin parche publicado para toda la serie 6.8 (muchas en estado *needs-triage* o *deferred* para Canonical). Actualizar el kernel no las redujo. La reducción vino de **quitar el kernel viejo**.
- **La exposición real es de 812, no 1,624.** Un kernel instalado pero no arrancado no es explotable mientras no se arranque. Las 812 del 151 son el costo aceptado de tener un kernel de respaldo probado; se purgará cuando el siguiente kernel demuestre que arranca bien.
- Un escáner cuenta paquetes vulnerables, no riesgo. El número sirve para priorizar (aquí: limpiar kernels viejos y mantener el actual al día), no como calificación.

## Verificación de integridad después de la remediación

Con tantos cambios (instalación de Wazuh, kernel nuevo, purga del viejo, 47 actualizaciones), se aplicó la regla de oro de AIDE: **revisar antes de aceptar una foto nueva**.

**AIDE** (`aide-check-5`): 39,188 agregados, 38,792 eliminados y 6,345 cambiados. Clasificación:

| Grupo | Origen |
|---|---|
| ~76,000 en `/usr/src/linux-headers*` y `/usr/lib/modules` | Entró el kernel 155 y salió el 147 |
| 470 + 470 en `/usr/src/nvidia-*` | Recompilación DKMS del driver |
| `/usr/bin`, `/usr/lib`, `/usr/share` | Las 47 actualizaciones |
| `/var/ossec/bin`, `/var/ossec/etc` | Instalación del agente |
| `passwd`, `group`, `shadow`, `gshadow` | `wazuh-agent` creó el usuario de sistema `wazuh` (UID 112, `/sbin/nologin`). `shadow` cambió a las 18:34:09, el mismo segundo que `dpkg.log` registra la instalación. No hay otros usuarios nuevos |
| `/etc/pam.d/common-*` | Reescritos a las 19:58:35 al configurarse `libpam-systemd`. `common-auth` solo tiene los módulos estándar |
| `/etc/samba/smb.conf` | Solo cambió el *ctime*, durante la actualización automática de Samba del 4 de diciembre a las 06:56 |
| `/root/.gnupg` | Creado por `sudo gpg` al importar la llave del repo de Wazuh |

**debsums** (`sudo debsums -s`, todos los paquetes): 189 líneas, **todas del paquete `wazuh-agent`**. 3 *changed* (`client.keys` del registro, `ossec.conf` con nuestra configuración y `localtime`) y 186 *missing* (scripts de instalación y políticas SCA que no aplican, que el instalador borra a propósito). **Ningún archivo de otro paquete fue alterado.** Después de esa revisión se regeneró la base de AIDE.

**Exclusiones nuevas en AIDE:** `/var/ossec/{queue,logs,var,stats,tmp}`, que cambian solas. `/var/ossec/bin` y `/var/ossec/etc` **siguen vigilados**: si un atacante intenta cegar al SIEM modificando sus binarios o su configuración, AIDE lo detecta. Cada herramienta vigila a la otra.

**Pendiente:** el debsums semanal repetirá esas 189 líneas esperadas; hay que filtrarlas para que el reporte solo traiga lo nuevo.
