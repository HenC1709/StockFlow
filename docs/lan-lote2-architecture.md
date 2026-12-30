# StockFlow: Arquitectura y Correcciones Obligatorias de E8.4 / Lote 2

Documento técnico de referencia para la implementación incremental de la infraestructura LAN de StockFlow (2 a 5 empleados, operación sin Internet, único anfitrión con SQLite v30 local).

## 1. Decisiones arquitectónicas aprobadas

- **DEC-L2-01:** Kestrel integrado dentro del proceso WPF.
- **DEC-L2-02:** Pinning SHA-256 sobre SubjectPublicKeyInfo (SPKI) con política explícita de validación (vigencia, `HostId` exacto, algoritmo ECDSA P-256, usos TLS de servidor y coincidencia exacta DNS/IP por SAN).
- **DEC-L2-03:** Emparejamiento manual con verificación independiente de huella antes de transmitir cualquier secreto.
- **DEC-L2-04:** Sin registro persistente de dispositivos autorizados en SQLite.
- **DEC-L2-05:** Tokens opacos de 256 bits con sesiones administradas en memoria en el anfitrión.
- **DEC-L2-06:** `RemoteRequestAuthService` con lifetime `Scoped` por petición HTTP y servicios Application dependientes de identidad resueltos en el ámbito correspondiente.
- **DEC-L2-07:** Proyecto dedicado `src/TiendaBodegas.LanHost` (diferido a Fase C cuando se incorpore `Microsoft.AspNetCore.App` y Kestrel).
- **SQLite v30:** Permanece intacto (sin migración v31).

## 2. Correcciones obligatorias del diseño

### L2-D01: Orden seguro de emparejamiento (Reservado a Fase C/D; política preparada en Fase A)

La inspección inicial del certificado **nunca** transmitirá códigos de emparejamiento, credenciales, tokens ni otros secretos.

Orden obligatorio:

1. Inspección preliminar del certificado TLS sin envío de secretos.
2. Cálculo local de la huella SPKI SHA-256 completa (32 bytes).
3. Verificación independiente fuera de banda y confirmación explícita del usuario.
4. Nueva conexión TLS con pinning estricto sobre la huella confirmada.
5. Transmisión del código temporal de emparejamiento únicamente sobre la conexión fijada.
6. Consumo atómico del código en el anfitrión.
7. Persistencia de la confianza fijada en `lan-config.json` únicamente tras resultado satisfactorio.
8. Autenticación posterior del empleado con su usuario y contraseña.

### L2-D02: Alcance real del emparejamiento (Documentado en Fase A; aplicado en Fases C/D)

Sin credencial individual de dispositivo validada por el servidor, el emparejamiento no constituye autorización de dispositivo:

- El pinning autentica al **anfitrión frente al cliente**.
- El acceso comercial depende exclusivamente de la **autenticación del empleado** y sus permisos vigentes en SQLite.
- `/api/v1/auth/login` no afirmará distinguir dispositivos emparejados de dispositivos no emparejados.
- Rotar la clave TLS (`LanCertificateManager.RotateHostIdentity`) invalida la confianza fijada de los clientes existentes, pero no constituye un mecanismo de prohibición individual de dispositivos.
- No se crea tabla de dispositivos ni migración v31 para esta limitación.

### L2-D03: Exposición de red (Validación implementada en Fase A; filtro HTTP y firewall en Fases C/D)

- El modo `Host` exige una interfaz privada seleccionada explícitamente (`SelectedInterfaceId`) y una dirección IP privada válida (`BindAddress` en RFC 1918 o IPv6 ULA).
- No se utiliza `0.0.0.0` ni `::` como valor predeterminado ni permitido.
- La configuración inicial por defecto es `Local` sin listener operativo hasta seleccionar una interfaz privada válida.
- El futuro filtro de red en Kestrel (Fase C) restringirá conexiones a orígenes LAN admitidos sin confiar en encabezados `X-Forwarded-For` / IP reenviada, y será obligatorio en producción.
- La regla de Firewall de Windows deberá acotarse a programa, puerto, perfil Privado y alcance de red local, sin modificaciones silenciosas.

### L2-D04: Apagado y restauración (Reservado a Fases C/D)

- Kestrel impedirá nuevas solicitudes durante el apagado y durante `IDatabaseBackupService.RestoreBackup`.
- No se dispondrán dependencias compartidas (`SqliteDataContext`, `IAppLogger`) ni se liberará el mutex mientras existan operaciones activas que las utilicen.
- El período de gracia de 5 segundos es un objetivo operativo, no una garantía absoluta de terminación de transacciones.
- La restauración coordinará operaciones activas, bloqueará nuevas operaciones e invalidará todas las sesiones remotas.

### L2-D05: Revocación concurrente (Implementación base en Fase B / L2-B-F; cierre completo en Fase C)

- La emisión de sesiones remotas utiliza `ICredentialAuthenticator.AuthorizeSessionIssuance(...)`, que revalida el usuario persistido y la huella de credenciales dentro de `BEGIN IMMEDIATE` y verifica la revisión en memoria en orden estricto de bloqueos (`SQLite BEGIN IMMEDIATE` -> `SecurityRevisionTracker._sync`), sin mantener bloqueos durante PBKDF2, HTTP ni `Dispatcher`.
- Las notificaciones de revocación se registran mediante `IUnitOfWork.RegisterPostCommitAction(...)`, garantizando que solo se disparen tras el commit efectivo de la transacción propietaria y nunca tras un rollback exterior.

## 3. Requisitos de Firewall de Windows para validación física LAN (C2)

StockFlow **no** modifica automáticamente el Firewall de Windows ni habilita UPnP. Para validar conectividad real entre 2 o más equipos Windows en una red local del establecimiento:

1. Configurar el perfil de red del equipo anfitrión y de los clientes en **Red Privada** (no Red Pública).
2. En el PC anfitrión, crear una regla de entrada acotada estrictamente al ejecutable, protocolo TCP, puerto LAN configurado (por defecto `51843`), perfil `Private` y alcance `LocalSubnet`:

```powershell
New-NetFirewallRule `
  -DisplayName "StockFlow LAN Host (HTTPS)" `
  -Direction Inbound `
  -Action Allow `
  -Protocol TCP `
  -LocalPort 51843 `
  -Program "C:\Ruta\A\StockFlow.exe" `
  -Profile Private `
  -RemoteAddress LocalSubnet
```

3. No abrir reenvío de puertos en el router hacia Internet.

## 4. Pendientes explícitamente conservados para fases posteriores

- **Fase D (UI WPF e integración de arranque/apagado):** conectar `ILanHostController` (`LanHostServer`) al ciclo de vida WPF (`App.xaml.cs`), pantallas de configuración/emparejamiento/login remoto y prevención de interbloqueos entre el `Dispatcher` de WPF (incluyendo `SettingsChanged`), el apagado ordenado de Kestrel y la restauración de respaldos (`L2-D04`).
- **Fase E (Empaquetado e instalador):** validar publicación self-contained (`scripts/publish-release.ps1` e `installer/StockFlow.iss`) con `<FrameworkReference Include="Microsoft.AspNetCore.App" />` y pruebas físicas en LAN entre equipos Windows reales.
- **Lote 3 (Endpoints comerciales y respaldo preventivo remoto):** exponer contratos comerciales remotos y resolver la autorización del respaldo preventivo invocado durante conversiones de moneda remotas en `SettingsManager.UpdateSettingsAsync` sin depender de la sesión WPF local del anfitrión.
