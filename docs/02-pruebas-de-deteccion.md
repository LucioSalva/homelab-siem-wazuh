# 02 · Pruebas de detección (ataques simulados)

Un servicio "corriendo" no prueba que detecte algo. Cada control se valida con un ataque simulado y se busca la alerta.

## Prueba 1: fuerza bruta por SSH

**Ataque** (desde una laptop de la LAN, que está en el `ignoreip` de Fail2ban para no quedar baneada):

```
for i in $(seq 1 10); do ssh -o BatchMode=yes -o PubkeyAuthentication=no -o ConnectTimeout=5 hacker@SERVIDOR; done
```

**Resultado:**

| Veces | Regla | Nivel | Descripción | MITRE ATT&CK |
|---|---|---|---|---|
| 9 | 5710 | 5 | sshd: Attempt to login using a non-existent user | T1110.001, T1021.004 |
| 1 | **5712** | **10** | sshd: brute force trying to get access to the system | **T1110** (Credential Access) |

- La 5712 es una regla de **correlación**: se dispara con `frequency: 8` eventos 5710 en poco tiempo, y la alerta incluye los 8 logs que la provocaron (`previous_output`).
- Wazuh extrae `srcip`, `srcuser` y `srcport` del texto del log (decoder `sshd`) y relaciona la alerta con PCI DSS 10.2.4/10.2.5/11.4, HIPAA, NIST 800-53, GDPR y TSC.
- Fuente: `journald`. Evidencia: `evidencia/alerta-5712-fuerza-bruta-ssh.json` (IP enmascarada) y `evidencia/capturas/01-fuerza-bruta-ssh-dashboard.png`.

## Prueba 2: integridad de archivos en tiempo real (puerta trasera SSH)

### Configuración

Por defecto, syscheck revisa cada 12 horas. Se activó **whodata** (tiempo real + quién hizo el cambio, vía auditd) en las rutas que un atacante toca primero: `sudoers`, configuración de SSH, `.ssh` de root y del usuario, `passwd`/`group`/`shadow`/`gshadow` y cron. Se usó `report_changes` (diff) en todas menos `shadow`/`gshadow`, para no guardar hashes de contraseñas dentro de Wazuh.

### Problema encontrado: dos controles que se estorbaban

La primera prueba **no generó ninguna alerta**, aunque todo indicaba que estaba bien: health check de whodata `Success`, 13 reglas `wazuh_fim` cargadas en auditd, plugin `audisp-af_unix` conectado, 0 eventos perdidos y ningún error.

**Diagnóstico:**
1. La base de FIM del manager seguía con el inode y la fecha viejos de `authorized_keys`: el cambio nunca llegó.
2. Con `syscheck.debug=2`, el health check funcionaba, pero el `touch` de prueba no aparecía en el log.
3. `auditctl -l` mostró la causa:

```
-w /etc/sudoers.d -p wa -k sudoers      ← regla del proyecto de hardening (se carga primero)
...
-w /etc/sudoers.d -p wa -k wazuh_fim    ← regla de Wazuh (al final)
```

**auditd aplica la primera regla que coincide.** Las 18 reglas del hardening vigilan las mismas rutas y van antes, así que los eventos salían con las etiquetas `sudoers`, `identidad`, `ssh`… y Wazuh, que por defecto solo procesa `wazuh_fim`, los descartaba en silencio. La única ruta que habría funcionado era `/root/.ssh`, porque el hardening no la vigila.

**Corrección:** sin tocar las reglas del hardening (siguen sirviendo para `ausearch -k`), se agregó en el agente:

```xml
<syscheck>
  <whodata>
    <audit_key>identidad,sudoers,ssh,llaves_ssh,cron</audit_key>
  </whodata>
</syscheck>
```

Con la depuración activa se vio el recorrido completo: `Match audit_key: 'sudoers'` → `audit_event: … auid=lucio … pname=/usr/bin/touch` → `Sending FIM event`.

**Lección:** dos herramientas de seguridad pueden anularse entre sí sin dar ningún error. Por eso se prueba con ataques simulados.

### Resultado

**Ataque:** agregar una llave SSH ajena a `authorized_keys` (técnica de persistencia MITRE T1098.004) y quitarla 10 segundos después.

| Hora (UTC) | Regla | Nivel | Evento | Usuario (auid) | Proceso | Diff |
|---|---|---|---|---|---|---|
| 01:43:40 | 550 | 7 | Integrity checksum changed | lucio | `/usr/bin/bash` | `> ssh-ed25519 AAAA… atacante@kali` |
| 01:43:50 | 550 | 7 | Integrity checksum changed | lucio | `/usr/bin/sed` | `< ssh-ed25519 AAAA… atacante@kali` |

Prueba previa en `/etc/sudoers.d` con `sudo`: regla 554 *File added* (nivel 5) y 553 *File deleted* (nivel 7, MITRE T1070.004). El proceso corrió como **root**, pero whodata registró `audit_name: lucio`, el usuario que inició la sesión. El auid no cambia con `sudo` ni con `su`, así que identifica a la persona detrás del root.

Evidencia: `evidencia/alertas-fim-whodata.json` (la llave del diff es desechable y se borró).

## Prueba 3: reglas propias (*detection engineering*)

Las alertas genéricas de FIM salen en nivel 5–7, igual que cualquier cambio de archivo legítimo (por ejemplo, una actualización). Una llave ajena en `authorized_keys` o un cambio en `sudoers` debe destacar. Se escribieron dos reglas en `local_rules.xml` del manager (copia en `config/local_rules.xml`):

| ID | Condición | Nivel | MITRE |
|---|---|---|---|
| 100100 | Regla 550/554 y la ruta coincide con `/\.ssh/authorized_keys2?$` | 12 | T1098.004 SSH Authorized Keys |
| 100101 | Regla 550/553/554 y la ruta coincide con `^/etc/sudoers(\.d/.*)?$` | 12 | T1548.003 Sudo and Sudo Caching |

La sintaxis se validó con `wazuh-analysisd -t` **antes** de reiniciar el manager, porque una regla con errores impide que arranque.

**Resultado** al repetir los ataques:

| Hora (UTC) | Regla | Nivel | Descripción | auid | Proceso |
|---|---|---|---|---|---|
| 01:51:28 | 100100 | **12** | Persistencia: se modificó un authorized_keys… Posible puerta trasera SSH | lucio | `bash` |
| 01:51:38 | 100100 | **12** | (se quitó la llave) | lucio | `sed` |
| 01:51:38 | 100101 | **12** | Escalada de privilegios: se modificó la configuración de sudo | lucio | `touch` |
| 01:51:43 | 100101 | **12** | (se borró el archivo) | lucio | `rm` |
