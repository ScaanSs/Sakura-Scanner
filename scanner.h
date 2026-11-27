// Sakura Scanner — motor de escaneo (solo lectura).
//
// QUÉ ES LA "INSTANCIA" (en la interfaz se muestra como «ESTA SESIÓN» / «OTRA SESIÓN»)
//   La instancia es todo lo que ha pasado desde el último ARRANQUE REAL del kernel de Windows
//   (NtQuerySystemInformation -> BootTime). Es el único corte que encaja con la memoria de los
//   servicios (DPS, PcaSvc, SysMain, CSRSS...): esa memoria nace con el arranque y muere al reiniciar.
//   · "Apagar" con Inicio rápido activo NO cierra la instancia (el kernel y la sesión 0 hibernan y
//     vuelven igual). Solo "Reiniciar" la cierra.
//   · Cerrar sesión / volver a entrar NO cierra la instancia: el inicio de sesión se muestra como
//     referencia, pero nunca se usa para decidir.
//
//   Reglas de clasificación de cada evidencia:
//     memoria de un proceso vivo       -> EN INSTANCIA (el string solo puede existir desde el arranque)
//     hora exacta  >= arranque         -> EN INSTANCIA
//     hora de archivo/clave >= arranque-> POSIBLE (la clave pudo cambiar por otra entrada)
//     cualquier hora < arranque        -> ANTES de la instancia
//     sin hora                         -> SIN HORA
#pragma once
#ifndef NOMINMAX
#define NOMINMAX  // windows.h define macros min/max que rompen std::min/std::max (MSVC)
#endif
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sk {

enum class Status { Wait, Run, Clean, Found, Old, Warn };
enum class Cls { Instance, Maybe, Old, NoHour };
enum class Kind {
    Exact,    // hora real del evento
    Approx,   // hora de última escritura del archivo / clave
    Memory,   // string vivo en la memoria de un proceso (ft = inicio del proceso)
    MemWeak,  // en memoria pero débil: Explorer, solo el nombre (pudo escribirse/buscarse) u otra ruta
    Clear,    // aviso: un registro de eventos fue borrado
    Activity, // cambio en el archivo (USN Journal): hora exacta, pero NO es ejecución
    Hidden,   // dato oculto DENTRO del archivo (esteganografía, ADS, datos tras el final): sin hora, NO es ejecución
    NoProof   // aparece, pero NO prueba nada de ESTE archivo: otro archivo con el mismo nombre, nombre suelto en memoria,
              // ruta sin el formato que prueba ejecución… Se enseña para revisar, nunca cuenta para el veredicto.
};

struct Hit {
    std::string text;
    uint64_t ft = 0;  // FILETIME UTC, 0 = sin hora
    Kind kind = Kind::Exact;
    Cls cls = Cls::NoHour;
    bool inJava = false;  // además cae dentro de la instancia de Java (sesión actual de Minecraft)
};

struct Result {
    Status status = Status::Wait;
    std::string text = "en espera";
    std::vector<Hit> hits;
};

struct Pattern {
    std::string bytes;  // ya en minúsculas
    bool wide = false;  // UTF-16LE
    bool strong = false;  // firma PE de DPS
};

// LOLBAS (https://lolbas-project.github.io): binarios legítimos de Windows que se abusan.
struct LolInfo {
    bool hit = false;
    bool renamed = false;       // el nombre no coincide pero el OriginalFilename del PE sí
    bool officialPath = false;  // está en su ruta de siempre (System32...)
    std::string name, desc, cats, url, paths;
};

struct Target {
    std::wstring origName;  // OriginalFilename de la información de versión del PE
    uint64_t frn = 0;       // número de referencia NTFS (para seguirlo en el USN Journal aunque se renombre)
    LolInfo lol;
    std::wstring path, name, nameLow, pathTailLow;  // pathTail = ruta sin la letra de unidad
    std::string nameU8, pathTailU8;
    std::vector<std::string> pathAliasU8;  // la misma ruta con %ProgramFiles%, %LOCALAPPDATA%... (minúsculas)
    std::string pathTailWide;  // UTF-16LE en minúsculas
    std::vector<Pattern> pats;
    size_t maxPat = 0;
    uint32_t peStamp = 0;
    uint64_t size = 0;
    // Tipo REAL por la firma de los primeros bytes (PE, JAR, ZIP, PNG…), sin fiarse de la extensión.
    std::string realType;
    // Extensión que le corresponde por su CONTENIDO: ".jar", ".dll", ".png", ".bat", ".ps1"… (vacía = desconocida)
    std::string realExt;
    // NOT MZ: tiene extensión de ejecutable (.exe/.dll/.sys…) pero no empieza por «MZ» (p. ej. un .jar renombrado a .dll)
    bool notMz = false;
    // La extensión no corresponde al contenido (cualquier tipo: .png que es un ZIP, .txt que es un PE…)
    bool extMismatch = false;
    // Objetivo «solo nombre» (ejecutable escondido dentro de un ZIP/RAR…): no tiene ruta propia que comparar.
    bool nameOnly = false;
};

struct Instance {
    uint64_t boot = 0;   // inicio de la instancia (arranque real del kernel)
    uint64_t logon = 0;  // inicio de sesión (solo referencia)
    uint64_t lastPowerOn = 0;  // último encendido (evento 27 Kernel-Boot)
    bool logonOk = false;
    bool fastStartup = false;
    int bootType = -1;  // 0 arranque en frío, 1 inicio rápido, 2 vuelta de hibernación
    std::string user;
    // Instancia de Java: desde que arrancó la sesión ACTUAL de Minecraft (el javaw/java del juego). 0 = no está abierto.
    uint64_t javaStart = 0;
    DWORD javaPid = 0;
    std::string javaClient;  // "Minecraft", "Lunar Client", "Feather"…
};

// Comprobación de integridad de la instancia: ¿se ha tocado algo que borre o falsee los rastros de esta sesión?
enum class Lvl { Ok, Info, Warn, Alert, NoAccess };
struct Check {
    std::string name;    // "USN Journal", "Reloj del sistema"...
    std::string detail;  // explicación corta
    Lvl lvl = Lvl::Info;
    uint64_t ft = 0;     // hora del suceso, si la hay
};

struct Source {
    const char* name;
    const char* group;  // REG / ARCH / NTFS / MEM / EVT
    const char* note;   // qué significa esta fuente
    std::function<Result(const Target&, const std::atomic<bool>&)> fn;
    bool exec = true;   // true = sus evidencias prueban EJECUCIÓN; false = solo presencia (texto en memoria, cambios en disco)
};

const std::vector<Source>& Sources();
Instance QueryInstance();
// Busca la sesión de Minecraft abierta ahora (se llama otra vez al empezar cada escaneo: el juego pudo abrirse después).
void QueryJava(Instance& in);
// Volcados de memoria/strings exportados con System Informer (CSRSS con el driver kernel, etc.): .txt o .bin.
void SetDumps(const std::vector<std::wstring>& files);
std::vector<std::wstring> Dumps();
std::vector<Check> CheckIntegrity(const Instance& in);
bool PrepareTarget(const std::wstring& path, Target& t);
std::string Sha256File(const std::wstring& path);
void Finalize(Result& r, const Instance& in);
std::vector<DWORD> PidsOf(const std::wstring& image);
std::vector<DWORD> PidsOfPath(const std::wstring& path);
void EnablePrivileges();
bool IsElevated();

std::string W2U(const std::wstring& w);
std::wstring U2W(const std::string& s);
std::string FmtTime(uint64_t ftUtc);
std::string FmtClock(uint64_t ftUtc);
std::string FmtSize(uint64_t n);
uint64_t NowFt();

}  // namespace sk
