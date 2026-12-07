# homelab-siem-wazuh

SIEM con **Wazuh 4.14** en Docker para vigilar el mismo home lab endurecido en [homelab-hardening](https://github.com/LucioSalva/homelab-hardening): instalación segura, detección validada con **ataques simulados**, reglas propias y gestión de vulnerabilidades, con la evidencia de cada paso.

## Resultados

| Área | Resultado |
|---|---|
| **Instalación segura** | Contraseñas de fábrica cambiadas antes del primer arranque (`admin/SecretPassword` → 401), usuarios demo eliminados, base de datos y API solo en `127.0.0.1` |
| **Fuerza bruta SSH** | Detectada: regla 5712, nivel 10, MITRE T1110, relacionada con PCI DSS, HIPAA, NIST 800-53, GDPR y TSC |
| **Puerta trasera SSH** (llave ajena en `authorized_keys`) | Detectada en segundos con *whodata*: quién (auid), qué programa y **qué línea** se agregó |
| **Reglas propias** | Persistencia SSH (T1098.004) y cambios en sudoers (T1548.003) suben de nivel 7 a **12** |
| **CIS Benchmark Ubuntu 24.04** (SCA) | 53 % de línea base, con fallas clasificadas y 2 falsos positivos explicados con la regla exacta |
| **Vulnerabilidades** | 4,451 → **1,624** (−64 %); críticas 47 → 20 |

## Hallazgos que valen la pena

- **Dos controles de seguridad que se anulaban sin dar error.** La detección de cambios en tiempo real no generaba ninguna alerta, aunque todo decía "OK". La causa: auditd aplica la *primera* regla que coincide, y las reglas del proyecto de hardening vigilaban las mismas rutas antes que las de Wazuh, así que sus eventos se descartaban en silencio. Se resolvió con `audit_key` sin tocar las reglas existentes. → [docs/02](docs/02-pruebas-de-deteccion.md)
- **Un servicio del sistema anulaba el hardening en cada reinicio.** CIS detectó `fs.suid_dumpable = 2` aunque la configuración decía `0`: `apport` lo sobrescribe al arrancar. Lynis ya lo había marcado como `DIFFERENT` dentro de un aviso genérico de sysctl (KRNL-6000) y se pasó por alto: una alerta poco específica se pierde. → [docs/01](docs/01-instalacion.md)
- **Falsos positivos de CIS confirmados en la regla.** "PermitRootLogin" ignora los drop-in de `sshd_config.d`, y la regla del MTA *local-only* tiene la lógica invertida.
- **Lectura honesta de las vulnerabilidades.** La reducción vino de quitar un kernel viejo, no de actualizar (el kernel nuevo trae las mismas 812 CVEs sin parche), y la exposición real es la del kernel en ejecución. → [docs/03](docs/03-vulnerabilidades.md)
- **Cada herramienta vigila a la otra.** AIDE excluye los datos que Wazuh cambia solo, pero sigue vigilando sus binarios y su configuración: lo primero que haría un atacante es cegar al SIEM.

## Arquitectura

```
                 ┌──────────── Docker (red interna) ─────────────────┐
 agente (host) ─►│ wazuh.manager ──► wazuh.indexer ◄── wazuh.dashboard │◄── navegador :443 (LAN / Tailscale)
  127.0.0.1:1514 └────────────────────────────────────────────────────┘
```

## Estructura

```
docs/01-instalacion.md            instalación segura, agente, CIS (SCA), hallazgo de apport
docs/02-pruebas-de-deteccion.md   ataques simulados, diagnóstico de whodata y reglas propias
docs/03-vulnerabilidades.md       detección, remediación y verificación de integridad
config/local_rules.xml            reglas propias del manager
config/fim-tiempo-real.xml        FIM en tiempo real con whodata y audit_key
evidencia/                        alertas en JSON (IPs enmascaradas), CIS, vulnerabilidades, capturas
```

Las contraseñas (`.env`), los certificados y la llave de la CA del laboratorio no se publican.

## Lo que sigue

- Monitoreo de Docker y de Fail2ban.
- Respuesta activa (bloqueo automático) y notificaciones.
- Agentes en otros equipos por Tailscale.
