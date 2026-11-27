<p align="center">
  <img src="sakura.png" width="120" alt="Sakura Scanner">
</p>

<h1 align="center">Sakura Scanner 桜</h1>

<p align="center">
  Confirma si un archivo se ejecutó en la <b>instancia actual</b> de Windows o de Minecraft.<br>
  Herramienta forense para screenshares · C++ / ImGui · solo lectura
</p>

---

## ¿Qué hace?

Le pasas un archivo (`.exe`, `.dll`, `.jar`, `.bat`…) y Sakura busca rastros de su ejecución en decenas de artefactos de
Windows. Cada rastro se compara con el inicio de la instancia, y al final da un veredicto:

| Veredicto | Significado |
|---|---|
| **CONFIRMADO** | Hay al menos una **prueba** de que ESTE archivo se ejecutó en esta instancia. |
| **POSIBLE** | Solo hay indicios: nada lo prueba por sí solo. |
| **ANTERIOR** | Solo hay rastros de antes del último arranque. |
| **SIN HORA** | Hay rastros, pero ninguno dice cuándo. |
| **LIMPIO** | Ninguna fuente lo menciona. |

> Un falso positivo puede acabar en un ban injusto. Por eso Sakura solo da por **prueba** lo que demuestra que se
> ejecutó **este archivo concreto** (su ruta), y no solo algo que se llama igual.

## La instancia

- **Instancia de arranque (boot instance):** todo lo ocurrido desde el último arranque real del kernel de Windows.
  Cerrar sesión no la cambia. Con *Inicio rápido* activado, **«Apagar» tampoco**: solo «Reiniciar» la cierra.
- **Instancia de Java (java instance):** desde que se abrió la sesión actual de Minecraft (el `javaw` del juego:
  Lunar, Feather, Badlion, Fabric, Forge…). Las pruebas que caen dentro salen marcadas con ☕.

## Cómo decide

| Clase | Qué es | ¿Cuenta? |
|---|---|---|
| ✔ **Prueba** | La **ruta** de este archivo con hora exacta posterior al arranque, el formato de ejecución de cada proceso en memoria, o el proceso vivo. | Sí |
| ◐ **Indicio** | Hora aproximada (~), ruta sin el formato de ejecución, o el mismo nombre con otra fecha de compilación (posible *replace*). | Solo para «posible» |
| ○ **Sin prueba** | Nombre suelto, otro archivo con el mismo nombre, detecciones de Defender, tareas programadas. | No |
| ○ **Anterior** | Cualquier rastro de antes del arranque. | No |

Además revisa la **integridad de la instancia**: USN Journal borrado, Prefetch vaciado, logs de eventos borrados, cambios
de hora y servicios clave detenidos o reiniciados. Si hay alertas, un resultado LIMPIO no es fiable.

## Fuentes

**Registro**
- **BAM**: ruta y hora exacta de la última ejecución.
- **UserAssist**: programas abiertos desde el Explorador (contador y hora; ROT13 decodificado).
- **MUICache**: prueba que se ejecutó *alguna vez*, sin hora. Si solo tiene `FriendlyAppName`, el ejecutable no tiene firma.

**Archivos**
- **Prefetch**: hasta 8 horas de ejecución. Lo reconoce por su número NTFS aunque se haya ejecutado con otro nombre o
  extensión. Detecta además lo cargado **a través de otro programa** (`.jar` con javaw, `.dll` con rundll32/regsvr32,
  `.hta` con mshta…).
- **PCA** (Windows 11 22H2+): `appcompat\pca`, con ruta y hora UTC de cada lanzamiento.
- **JumpLists**, **Recientes (.lnk)** y **SRUM**.
- **USN Journal**: cambios del archivo (creado, renombrado, borrado), aunque lo hayan renombrado.
- **Tareas programadas** y **WinRAR ArcHistory**.

**Memoria** (cada proceso solo prueba con *su* formato)

| Proceso | Prueba |
|---|---|
| DiagTrack, PcaSvc, AppInfo, SysMain, DcomLaunch | Ruta completa del archivo (`C:\…` o `\Device\HarddiskVolumeN\…`) |
| DPS | `!!nombre.exe!AAAA/MM/DD:HH:MM:SS!` con la fecha de compilación de este archivo |
| TextInputHost | Ruta completa junto a su `ProcessId` |
| Explorer | Solo la cadena **PcaClient** (últimos ~9 .exe lanzados) |
| CSRSS | Ruta completa: el de menos bytes privados para `.exe` y el de más bytes para `.dll` (ver abajo) |

**Eventos**: 4688, Sysmon, AppLocker, Application, System y los registros de compatibilidad (Program-Compatibility-Assistant…).

**El propio archivo**
- **LOLBAS**: avisa si es un binario de Windows que se suele abusar, también si está renombrado.
- **NOT MZ** y extensión falsa.
- **Esteganografía**: datos pegados al final, archivos escondidos dentro, ADS, LSB en imágenes, texto oculto.
- **Ejecución de lo escondido**: busca si se ejecutó lo que se encontró escondido dentro del archivo.

## Uso

1. Abre `SakuraScanner.exe` (pide **administrador**; sin admin muchas fuentes salen «sin acceso»).
2. Arrastra el archivo a la ventana o pulsa **Elegir archivo**.
3. Pulsa **Escanear** y revisa el **Resumen**, la **Línea de tiempo** y el detalle de cada fuente.
4. **Exportar informe** guarda todo en JSON.

También por línea de comandos:

```
SakuraScanner.exe "C:\ruta\archivo.exe" --scan
```

### CSRSS (volcado con System Informer)

`csrss.exe` es un proceso **protegido (PPL)**: Windows no deja leer su memoria desde modo usuario, ni siquiera como
administrador. Para usarlo:

1. En **System Informer** activa el *Kernel-Mode Driver*.
2. Vuelca el CSRSS que quieras (strings a `.txt` o memoria a `.bin`).
3. En Sakura pulsa **Volcados…** y cárgalo. Clic derecho en el botón los quita todos.

Solo cuenta si el volcado se hizo **después del último arranque**.

## Compilar

Necesitas **g++ 13+** (MSYS2 UCRT64) o **Visual Studio 2022**.

```bash
# MSYS2 UCRT64
./build_mingw.sh          # → build/SakuraScanner.exe
./build_mingw.sh cli      # + build/cli_test.exe (el motor sin interfaz, para pruebas)
```

```bat
:: Visual Studio (x64 Native Tools Command Prompt)
build.bat
```

También hay un `CMakeLists.txt` (MSVC y MinGW).

## Limitaciones

- Necesita **administrador** para la mayoría de fuentes (Prefetch, SRUM, memoria de servicios, USN, Security).
- **CSRSS** y **MsMpEng** (Defender) son procesos protegidos: CSRSS solo se puede analizar con un volcado importado y
  MsMpEng no se analiza.
- La memoria de los servicios solo dura hasta reiniciar, y algunos strings se pierden con el tiempo: que no aparezca no
  demuestra que no se ejecutara.

## Privacidad

Sakura es **solo lectura**: no modifica nada del sistema ni envía datos a ningún sitio. Las copias temporales que
necesita (archivos bloqueados vía VSS, lo extraído de un archivo escondido) se guardan en `%TEMP%`.

## Créditos

- [Dear ImGui](https://github.com/ocornut/imgui), interfaz (MIT).
- [LOLBAS Project](https://lolbas-project.github.io), lista de binarios abusables.
- Fuentes [Nunito](https://github.com/googlefonts/nunito) y [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono)
  (SIL OFL 1.1, licencias en `fonts/`).
