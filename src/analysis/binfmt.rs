//! ELF / PE / Mach-O analysis: header, sections with entropy, symbols, imports/exports,
//! checksec-style hardening checks, toolchain hints and capability findings.

use anyhow::{Result, bail};
use goblin::Object;
use serde::Serialize;

use crate::widgets::{entropy, fmt_unix};

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Good,
    Bad,
    Warn,
    Info,
}

#[derive(Serialize, Clone, Debug)]
pub struct Check {
    pub name: String,
    pub state: State,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub vsize: u64,
    pub flags: String,
    pub entropy: f64,
    pub exec: bool,
    pub write: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub kind: String,
    pub bind: String,
    pub defined: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct Import {
    pub lib: String,
    pub name: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Export {
    pub name: String,
    pub addr: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Finding {
    pub severity: State,
    pub category: String,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct BinInfo {
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub endian: String,
    pub file_type: String,
    pub entry: u64,
    pub header: Vec<(String, String)>,
    pub checks: Vec<Check>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub libraries: Vec<String>,
    pub toolchain: Vec<String>,
    pub findings: Vec<Finding>,
    pub entropy: f64,
}

impl BinInfo {
    /// Map a virtual address to a file offset through the section table.
    pub fn addr_to_offset(&self, addr: u64) -> Option<u64> {
        self.sections
            .iter()
            .find(|s| {
                s.size > 0 && addr >= s.addr && addr < s.addr + s.size.max(s.vsize) && s.addr != 0
            })
            .map(|s| s.offset + (addr - s.addr))
    }

    fn check(&mut self, name: &str, state: State, detail: impl Into<String>) {
        self.checks.push(Check {
            name: name.into(),
            state,
            detail: detail.into(),
        });
    }

    fn finding(&mut self, severity: State, category: &str, detail: impl Into<String>) {
        self.findings.push(Finding {
            severity,
            category: category.into(),
            detail: detail.into(),
        });
    }

    fn kv(&mut self, k: &str, v: impl Into<String>) {
        self.header.push((k.into(), v.into()));
    }
}

fn demangle(s: &str) -> String {
    format!("{:#}", rustc_demangle::demangle(s))
}

fn section_entropy(data: &[u8], off: u64, size: u64) -> f64 {
    let s = off as usize;
    let e = (off.saturating_add(size) as usize).min(data.len());
    if s >= e {
        0.0
    } else {
        (entropy(&data[s..e]) * 100.0).round() / 100.0
    }
}

pub fn analyze(data: &[u8]) -> Result<BinInfo> {
    let mut info = match Object::parse(data)? {
        Object::Elf(e) => elf(&e, data),
        Object::PE(p) => pe(&p, data),
        Object::Mach(m) => mach(m, data)?,
        _ => bail!("unsupported binary format"),
    };
    info.entropy = (entropy(data) * 100.0).round() / 100.0;
    common_findings(&mut info, data);
    Ok(info)
}

// ───────────────────────────── ELF ─────────────────────────────

fn elf(e: &goblin::elf::Elf, data: &[u8]) -> BinInfo {
    use goblin::elf::dynamic::{DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DT_BIND_NOW};
    use goblin::elf::header::{ET_DYN, ET_EXEC, et_to_str, machine_to_str};
    use goblin::elf::program_header::{PF_X, PT_GNU_RELRO, PT_GNU_STACK};
    use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
    use goblin::elf::sym;

    let mut info = BinInfo {
        format: "ELF".into(),
        arch: machine_to_str(e.header.e_machine).to_string(),
        bits: if e.is_64 { 64 } else { 32 },
        endian: if e.little_endian { "little" } else { "big" }.into(),
        file_type: et_to_str(e.header.e_type).to_string(),
        entry: e.entry,
        ..Default::default()
    };
    info.kv("Format", format!("ELF{}", info.bits));
    info.kv("Machine", info.arch.clone());
    info.kv("Type", info.file_type.clone());
    info.kv("Endian", info.endian.clone());
    info.kv("Entry", format!("0x{:x}", e.entry));
    if let Some(i) = e.interpreter {
        info.kv("Interpreter", i);
    }
    if let Some(s) = e.soname {
        info.kv("SONAME", s);
    }
    info.kv("Segments", e.program_headers.len().to_string());
    info.kv("Sections", e.section_headers.len().to_string());
    if let Some(notes) = e.iter_note_sections(data, None) {
        for n in notes.flatten() {
            if n.n_type == 3 && n.name == "GNU" {
                let id: String = n.desc.iter().map(|b| format!("{b:02x}")).collect();
                info.kv("Build ID", id);
            }
        }
    }

    for sh in e.section_headers.iter().skip(1) {
        let name = e.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        let nobits = sh.sh_type == SHT_NOBITS;
        let f = sh.sh_flags;
        let flags = format!(
            "{}{}{}",
            if f & SHF_ALLOC as u64 != 0 { "A" } else { "-" },
            if f & SHF_WRITE as u64 != 0 { "W" } else { "-" },
            if f & SHF_EXECINSTR as u64 != 0 {
                "X"
            } else {
                "-"
            }
        );
        info.sections.push(Section {
            entropy: if nobits {
                0.0
            } else {
                section_entropy(data, sh.sh_offset, sh.sh_size)
            },
            name,
            addr: sh.sh_addr,
            offset: sh.sh_offset,
            size: if nobits { 0 } else { sh.sh_size },
            vsize: sh.sh_size,
            flags,
            exec: f & SHF_EXECINSTR as u64 != 0,
            write: f & SHF_WRITE as u64 != 0,
        });
    }

    let push_syms =
        |syms: &goblin::elf::Symtab, strtab: &goblin::strtab::Strtab, out: &mut Vec<Symbol>| {
            for s in syms.iter() {
                let t = s.st_type();
                if t == sym::STT_SECTION || t == sym::STT_FILE {
                    continue;
                }
                let Some(name) = strtab.get_at(s.st_name).filter(|n| !n.is_empty()) else {
                    continue;
                };
                out.push(Symbol {
                    name: demangle(name),
                    addr: s.st_value,
                    size: s.st_size,
                    kind: sym::type_to_str(t).to_string(),
                    bind: sym::bind_to_str(s.st_bind()).to_string(),
                    defined: s.st_shndx != 0,
                });
            }
        };
    let mut symbols = Vec::new();
    push_syms(&e.syms, &e.strtab, &mut symbols);
    let static_count = symbols.len();
    let mut dyns = Vec::new();
    push_syms(&e.dynsyms, &e.dynstrtab, &mut dyns);
    for d in &dyns {
        if !d.defined {
            info.imports.push(Import {
                lib: String::new(),
                name: d.name.clone(),
            });
        } else if d.bind != "LOCAL" && (d.kind == "FUNC" || d.kind == "OBJECT" || d.kind == "IFUNC")
        {
            info.exports.push(Export {
                name: d.name.clone(),
                addr: d.addr,
            });
        }
    }
    symbols.extend(dyns);
    symbols.sort_by(|a, b| a.addr.cmp(&b.addr).then(a.name.cmp(&b.name)));
    symbols.dedup_by(|a, b| a.name == b.name && a.addr == b.addr);
    info.symbols = symbols;
    info.libraries = e.libraries.iter().map(|s| s.to_string()).collect();
    info.kv("Libraries", info.libraries.len().to_string());

    // ── hardening ──
    let names: std::collections::HashSet<String> =
        info.symbols.iter().map(|s| s.name.clone()).collect();
    let has_sym = |n: &str| names.contains(n);
    let dynflags = e.dynamic.as_ref().map(|d| {
        (
            d.info.flags,
            d.info.flags_1,
            d.dyns.iter().any(|x| x.d_tag == DT_BIND_NOW),
        )
    });
    let pie_flag = dynflags.is_some_and(|(_, f1, _)| f1 & DF_1_PIE != 0);
    match e.header.e_type {
        ET_DYN if e.interpreter.is_some() || pie_flag => {
            info.check("PIE", State::Good, "position independent executable")
        }
        ET_DYN => info.check("PIE", State::Info, "shared object (DSO)"),
        ET_EXEC => info.check("PIE", State::Bad, "fixed load address"),
        _ => info.check("PIE", State::Info, "relocatable / other"),
    }
    let stack = e.program_headers.iter().find(|p| p.p_type == PT_GNU_STACK);
    match stack {
        Some(p) if p.p_flags & PF_X != 0 => info.check("NX", State::Bad, "executable stack"),
        Some(_) => info.check("NX", State::Good, "non-executable stack"),
        None => info.check(
            "NX",
            State::Warn,
            "no PT_GNU_STACK (stack may be executable)",
        ),
    }
    let relro = e.program_headers.iter().any(|p| p.p_type == PT_GNU_RELRO);
    let now = dynflags.is_some_and(|(f, f1, b)| b || f & DF_BIND_NOW != 0 || f1 & DF_1_NOW != 0);
    match (relro, now) {
        (true, true) => info.check("RELRO", State::Good, "full RELRO"),
        (true, false) => info.check("RELRO", State::Warn, "partial RELRO"),
        _ => info.check("RELRO", State::Bad, "no RELRO"),
    }
    if has_sym("__stack_chk_fail")
        || has_sym("__stack_chk_guard")
        || has_sym("__stack_chk_fail_local")
    {
        info.check("Canary", State::Good, "stack protector found");
    } else {
        info.check("Canary", State::Bad, "no __stack_chk_fail");
    }
    let fortified: Vec<String> = info
        .symbols
        .iter()
        .filter(|s| {
            s.name.starts_with("__") && s.name.ends_with("_chk") && s.name != "__stack_chk_fail"
        })
        .map(|s| s.name.clone())
        .take(4)
        .collect();
    if fortified.is_empty() {
        info.check("FORTIFY", State::Warn, "no fortified functions");
    } else {
        let d = fortified.join(", ");
        info.check("FORTIFY", State::Good, d);
    }
    if static_count == 0
        && !e
            .section_headers
            .iter()
            .any(|s| e.shdr_strtab.get_at(s.sh_name) == Some(".symtab"))
    {
        info.check("Symbols", State::Info, "stripped");
    } else {
        info.check(
            "Symbols",
            State::Info,
            format!("{static_count} in .symtab (not stripped)"),
        );
    }
    if !e.rpaths.is_empty() || !e.runpaths.is_empty() {
        let p: Vec<&str> = e.rpaths.iter().chain(e.runpaths.iter()).copied().collect();
        info.check("RPATH", State::Warn, p.join(":"));
    }
    if e.interpreter.is_none() && e.header.e_type == ET_EXEC {
        info.check("Linking", State::Info, "statically linked");
    }
    info
}

// ───────────────────────────── PE ─────────────────────────────

fn subsystem_name(s: u16) -> &'static str {
    match s {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows Console",
        5 => "OS/2 Console",
        7 => "POSIX Console",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows Boot Application",
        _ => "Unknown",
    }
}

fn pe(p: &goblin::pe::PE, data: &[u8]) -> BinInfo {
    use goblin::pe::header::machine_to_str;
    let coff = &p.header.coff_header;
    let oh = p.header.optional_header.as_ref();
    let dllch = oh
        .map(|o| o.windows_fields.dll_characteristics)
        .unwrap_or(0);
    let subsystem = oh.map(|o| o.windows_fields.subsystem).unwrap_or(0);
    let mut info = BinInfo {
        format: "PE".into(),
        arch: machine_to_str(coff.machine).to_string(),
        bits: if p.is_64 { 64 } else { 32 },
        endian: "little".into(),
        file_type: if p.is_lib { "DLL".into() } else { "EXE".into() },
        entry: p.entry as u64,
        ..Default::default()
    };
    info.kv("Format", if p.is_64 { "PE32+" } else { "PE32" });
    info.kv("Machine", info.arch.clone());
    info.kv("Type", info.file_type.clone());
    info.kv("Subsystem", subsystem_name(subsystem));
    info.kv("Image base", format!("0x{:x}", p.image_base));
    info.kv("Entry RVA", format!("0x{:x}", p.entry));
    info.kv("Compiled", fmt_unix(coff.time_date_stamp as i64));
    if let Some(n) = p.name {
        info.kv("Name", n);
    }
    if let Some(pdb) = p
        .debug_data
        .as_ref()
        .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
    {
        info.kv(
            "PDB",
            String::from_utf8_lossy(pdb.filename)
                .trim_end_matches('\0')
                .to_string(),
        );
    }
    info.kv("Sections", p.sections.len().to_string());

    for s in &p.sections {
        let c = s.characteristics;
        let (r, w, x) = (
            c & 0x4000_0000 != 0,
            c & 0x8000_0000 != 0,
            c & 0x2000_0000 != 0,
        );
        info.sections.push(Section {
            name: s.name().unwrap_or("?").to_string(),
            addr: s.virtual_address as u64,
            offset: s.pointer_to_raw_data as u64,
            size: s.size_of_raw_data as u64,
            vsize: s.virtual_size as u64,
            flags: format!(
                "{}{}{}",
                if r { "R" } else { "-" },
                if w { "W" } else { "-" },
                if x { "X" } else { "-" }
            ),
            entropy: section_entropy(
                data,
                s.pointer_to_raw_data as u64,
                s.size_of_raw_data as u64,
            ),
            exec: x,
            write: w,
        });
    }
    info.imports = p
        .imports
        .iter()
        .map(|i| Import {
            lib: i.dll.to_string(),
            name: i.name.to_string(),
        })
        .collect();
    info.exports = p
        .exports
        .iter()
        .map(|e| Export {
            name: e.name.unwrap_or("<ordinal>").to_string(),
            addr: e.rva as u64,
        })
        .collect();
    info.libraries = p.libraries.iter().map(|s| s.to_string()).collect();
    info.kv(
        "Imports",
        format!("{} from {} DLLs", info.imports.len(), info.libraries.len()),
    );
    if !info.exports.is_empty() {
        info.kv("Exports", info.exports.len().to_string());
    }

    let flag = |m: u16| dllch & m != 0;
    info.check(
        "ASLR",
        if flag(0x40) { State::Good } else { State::Bad },
        if flag(0x40) {
            "DYNAMIC_BASE"
        } else {
            "no DYNAMIC_BASE"
        },
    );
    if p.is_64 {
        info.check(
            "High-entropy VA",
            if flag(0x20) { State::Good } else { State::Warn },
            if flag(0x20) { "64-bit ASLR" } else { "missing" },
        );
    }
    info.check(
        "DEP / NX",
        if flag(0x100) { State::Good } else { State::Bad },
        if flag(0x100) {
            "NX_COMPAT"
        } else {
            "no NX_COMPAT"
        },
    );
    info.check(
        "CFG",
        if flag(0x4000) {
            State::Good
        } else {
            State::Warn
        },
        if flag(0x4000) {
            "Control Flow Guard"
        } else {
            "no GUARD_CF"
        },
    );
    if flag(0x400) {
        info.check("SEH", State::Info, "NO_SEH");
    }
    if flag(0x80) {
        info.check("Integrity", State::Good, "FORCE_INTEGRITY");
    }
    let dd = oh.map(|o| &o.data_directories);
    let cert = dd
        .and_then(|d| d.get_certificate_table())
        .filter(|d| d.size > 0);
    match cert {
        Some(c) => info.check(
            "Signature",
            State::Good,
            format!("Authenticode blob, {} bytes", c.size),
        ),
        None => info.check("Signature", State::Warn, "unsigned"),
    }
    if dd
        .and_then(|d| d.get_clr_runtime_header())
        .is_some_and(|d| d.size > 0)
    {
        info.check(".NET", State::Info, "managed assembly (CLR header)");
        info.toolchain.push(".NET".into());
    }
    if p.tls_data.is_some() {
        info.finding(
            State::Warn,
            "TLS callbacks",
            "TLS directory present: code may run before the entry point",
        );
    }
    // Overlay: bytes after the last section (excluding the certificate table).
    let end = p
        .sections
        .iter()
        .map(|s| s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64)
        .max()
        .unwrap_or(0);
    let mut overlay = (data.len() as u64).saturating_sub(end);
    if let Some(c) = cert
        && c.virtual_address as u64 >= end
    {
        overlay = overlay.saturating_sub(c.size as u64);
    }
    if overlay > 0 && end > 0 {
        info.finding(
            State::Info,
            "Overlay",
            format!("{overlay} bytes appended after the last section at 0x{end:x}"),
        );
    }
    if data.len() > 0x80
        && memchr::memmem::find(&data[0x40..data.len().min(0x400)], b"Rich").is_some()
    {
        info.toolchain.push("MSVC (Rich header)".into());
    }
    let is_dotnet = info.toolchain.iter().any(|t| t == ".NET");
    if !is_dotnet && !p.is_lib && info.imports.len() < 6 && !p.sections.is_empty() {
        info.finding(
            State::Warn,
            "Few imports",
            format!(
                "only {} imports: typical for packed or shellcode loaders",
                info.imports.len()
            ),
        );
    }
    info
}

// ───────────────────────────── Mach-O ─────────────────────────────

fn mach(m: goblin::mach::Mach, data: &[u8]) -> Result<BinInfo> {
    use goblin::mach::{Mach, SingleArch};
    let (macho, fat) = match m {
        Mach::Binary(b) => (b, 0),
        Mach::Fat(f) => {
            let n = f.narches;
            match f.get(0)? {
                SingleArch::MachO(b) => (b, n),
                SingleArch::Archive(_) => bail!("fat archive member is a static library"),
            }
        }
    };
    let h = &macho.header;
    let arch =
        goblin::mach::constants::cputype::get_arch_name_from_types(h.cputype(), h.cpusubtype())
            .unwrap_or("unknown")
            .to_string();
    let mut info = BinInfo {
        format: "Mach-O".into(),
        arch,
        bits: if macho.is_64 { 64 } else { 32 },
        endian: if macho.little_endian { "little" } else { "big" }.into(),
        file_type: goblin::mach::header::filetype_to_str(h.filetype).to_string(),
        entry: macho.entry,
        ..Default::default()
    };
    info.kv("Format", format!("Mach-O {}", info.bits));
    if fat > 0 {
        info.kv("Universal", format!("{fat} architectures (showing first)"));
    }
    info.kv("CPU", info.arch.clone());
    info.kv("Type", info.file_type.clone());
    info.kv("Entry", format!("0x{:x}", macho.entry));
    info.kv("Load commands", macho.load_commands.len().to_string());
    for seg in macho.segments.iter() {
        let segname = seg.name().unwrap_or("?").to_string();
        let prot = seg.initprot;
        if let Ok(sects) = seg.sections() {
            for (s, _) in sects {
                let name = format!("{segname},{}", s.name().unwrap_or("?"));
                info.sections.push(Section {
                    entropy: section_entropy(data, s.offset as u64, s.size),
                    name,
                    addr: s.addr,
                    offset: s.offset as u64,
                    size: s.size,
                    vsize: s.size,
                    flags: format!(
                        "{}{}{}",
                        if prot & 1 != 0 { "R" } else { "-" },
                        if prot & 2 != 0 { "W" } else { "-" },
                        if prot & 4 != 0 { "X" } else { "-" }
                    ),
                    exec: prot & 4 != 0,
                    write: prot & 2 != 0,
                });
            }
        }
    }
    for (name, nl) in macho.symbols().flatten() {
        if name.is_empty() {
            continue;
        }
        info.symbols.push(Symbol {
            name: demangle(name.trim_start_matches('_')),
            addr: nl.n_value,
            size: 0,
            kind: nl.type_str().to_string(),
            bind: if nl.is_global() {
                "GLOBAL".into()
            } else {
                "LOCAL".into()
            },
            defined: !nl.is_undefined(),
        });
    }
    if let Ok(imps) = macho.imports() {
        info.imports = imps
            .iter()
            .map(|i| Import {
                lib: i.dylib.to_string(),
                name: i.name.trim_start_matches('_').to_string(),
            })
            .collect();
    }
    if let Ok(exps) = macho.exports() {
        info.exports = exps
            .iter()
            .map(|e| Export {
                name: e.name.trim_start_matches('_').to_string(),
                addr: e.offset,
            })
            .collect();
    }
    info.libraries = macho
        .libs
        .iter()
        .filter(|l| **l != "self")
        .map(|s| s.to_string())
        .collect();

    let flags = h.flags;
    info.check(
        "PIE",
        if flags & 0x0020_0000 != 0 {
            State::Good
        } else {
            State::Bad
        },
        if flags & 0x0020_0000 != 0 {
            "MH_PIE"
        } else {
            "no MH_PIE"
        },
    );
    if flags & 0x0002_0000 != 0 {
        info.check("NX stack", State::Bad, "MH_ALLOW_STACK_EXECUTION");
    } else {
        info.check("NX stack", State::Good, "stack not executable");
    }
    let names: std::collections::HashSet<String> = info
        .imports
        .iter()
        .map(|i| i.name.clone())
        .chain(info.symbols.iter().map(|s| s.name.clone()))
        .collect();
    let has = |n: &str| names.contains(n);
    let canary = has("__stack_chk_fail") || has("__stack_chk_guard");
    info.check(
        "Canary",
        if canary { State::Good } else { State::Bad },
        if canary {
            "stack protector found"
        } else {
            "no __stack_chk_fail"
        },
    );
    let arc = has("objc_release");
    if arc {
        info.check("ARC", State::Good, "objc_release imported");
    }
    let lc = |cmd: u32| macho.load_commands.iter().any(|l| l.command.cmd() == cmd);
    info.check(
        "Code signature",
        if lc(0x1d) { State::Good } else { State::Warn },
        if lc(0x1d) {
            "LC_CODE_SIGNATURE"
        } else {
            "unsigned"
        },
    );
    if lc(0x21) || lc(0x2c) {
        info.check("Encrypted", State::Info, "LC_ENCRYPTION_INFO present");
    }
    Ok(info)
}

// ───────────────────────────── shared heuristics ─────────────────────────────

struct Rule {
    category: &'static str,
    severity: State,
    apis: &'static [&'static str],
    min: usize,
}

const RULES: &[Rule] = &[
    Rule {
        category: "Process injection",
        severity: State::Bad,
        min: 2,
        apis: &[
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "QueueUserAPC",
            "NtQueueApcThread",
            "SetThreadContext",
            "NtUnmapViewOfSection",
            "ZwUnmapViewOfSection",
            "RtlCreateUserThread",
            "NtWriteVirtualMemory",
        ],
    },
    Rule {
        category: "Credential access",
        severity: State::Bad,
        min: 1,
        apis: &[
            "MiniDumpWriteDump",
            "LsaEnumerateLogonSessions",
            "CredEnumerate",
            "CryptUnprotectData",
            "SamIConnect",
            "LsaRetrievePrivateData",
        ],
    },
    Rule {
        category: "Keylogging / input capture",
        severity: State::Bad,
        min: 1,
        apis: &[
            "SetWindowsHookEx",
            "GetAsyncKeyState",
            "GetKeyboardState",
            "RegisterRawInputDevices",
        ],
    },
    Rule {
        category: "Downloader",
        severity: State::Warn,
        min: 1,
        apis: &[
            "URLDownloadToFile",
            "URLDownloadToCacheFile",
            "InternetReadFile",
            "WinHttpReadData",
        ],
    },
    Rule {
        category: "Anti-debugging",
        severity: State::Warn,
        min: 1,
        apis: &[
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "NtSetInformationThread",
            "OutputDebugString",
            "ptrace",
        ],
    },
    Rule {
        category: "Privilege manipulation",
        severity: State::Warn,
        min: 1,
        apis: &[
            "AdjustTokenPrivileges",
            "ImpersonateLoggedOnUser",
            "DuplicateTokenEx",
            "setuid",
            "setreuid",
            "setresuid",
            "capset",
        ],
    },
    Rule {
        category: "Persistence (registry / services)",
        severity: State::Warn,
        min: 1,
        apis: &[
            "RegSetValueEx",
            "RegCreateKeyEx",
            "CreateService",
            "ChangeServiceConfig",
            "SHSetValue",
        ],
    },
    Rule {
        category: "Memory protection changes",
        severity: State::Info,
        min: 1,
        apis: &[
            "VirtualProtect",
            "VirtualProtectEx",
            "NtProtectVirtualMemory",
            "mprotect",
        ],
    },
    Rule {
        category: "Dynamic API resolution",
        severity: State::Info,
        min: 2,
        apis: &[
            "LoadLibrary",
            "GetProcAddress",
            "LdrLoadDll",
            "LdrGetProcedureAddress",
            "dlopen",
            "dlsym",
        ],
    },
    Rule {
        category: "Process execution",
        severity: State::Info,
        min: 1,
        apis: &[
            "CreateProcess",
            "WinExec",
            "ShellExecute",
            "ShellExecuteEx",
            "system",
            "popen",
            "execve",
            "execvp",
            "execl",
            "execlp",
            "posix_spawn",
            "posix_spawnp",
        ],
    },
    Rule {
        category: "Network",
        severity: State::Info,
        min: 1,
        apis: &[
            "WSAStartup",
            "socket",
            "connect",
            "InternetOpen",
            "InternetConnect",
            "HttpSendRequest",
            "WinHttpOpen",
            "WinHttpConnect",
            "getaddrinfo",
            "gethostbyname",
            "curl_easy_perform",
        ],
    },
    Rule {
        category: "Crypto",
        severity: State::Info,
        min: 1,
        apis: &[
            "CryptEncrypt",
            "CryptDecrypt",
            "CryptAcquireContext",
            "CryptGenKey",
            "BCryptEncrypt",
            "BCryptDecrypt",
            "BCryptGenerateSymmetricKey",
            "EVP_EncryptInit_ex",
            "EVP_CipherInit_ex",
        ],
    },
    Rule {
        category: "Clipboard access",
        severity: State::Info,
        min: 1,
        apis: &["GetClipboardData", "SetClipboardData"],
    },
    Rule {
        category: "Screen capture",
        severity: State::Info,
        min: 2,
        apis: &[
            "BitBlt",
            "GetDC",
            "CreateCompatibleBitmap",
            "GetDesktopWindow",
        ],
    },
];

/// Which capability rule (if any) an imported API belongs to.
pub fn api_category(name: &str) -> Option<(&'static str, State)> {
    let n = normalize(name);
    RULES
        .iter()
        .find(|r| r.apis.contains(&n))
        .map(|r| (r.category, r.severity))
}

/// `CreateProcessW` → `CreateProcess`, `RegSetValueExA` → `RegSetValueEx`.
fn normalize(name: &str) -> &str {
    let b = name.as_bytes();
    if b.len() > 3
        && matches!(b[b.len() - 1], b'A' | b'W')
        && (b[b.len() - 2].is_ascii_lowercase() || b[b.len() - 2] == b'x')
    {
        &name[..name.len() - 1]
    } else {
        name
    }
}

const PACKERS: &[(&str, &str)] = &[
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".petite", "Petite"),
    (".nsp0", "NsPack"),
    (".MPRESS1", "MPRESS"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".enigma1", "Enigma"),
    (".pelock", "PELock"),
    (".perplex", "Perplex"),
    ("PEC2", "PECompact"),
    (".yP", "Y0da"),
];

/// For each group of byte-reversed signatures, whether any of them occurs in `hay`.
///
/// One pass over `hay` in cache-sized blocks (overlapping by the longest signature) runs
/// every still-unmatched finder on a block while it is hot, instead of streaming the whole
/// (up to 96 MiB) input from memory once per signature. Empty groups are never searched.
fn find_signature_groups(hay: &[u8], groups: &[&[&[u8]]]) -> Vec<bool> {
    use memchr::memmem::Finder;
    const BLOCK: usize = 256 << 10;
    let mut found = vec![false; groups.len()];
    let mut pending: Vec<(usize, Vec<Finder<'static>>)> = groups
        .iter()
        .enumerate()
        .filter(|(_, g)| !g.is_empty())
        .map(|(i, g)| {
            let finders = g
                .iter()
                .map(|rev| {
                    let n: Vec<u8> = std::hint::black_box(*rev).iter().rev().copied().collect();
                    Finder::new(&n).into_owned()
                })
                .collect();
            (i, finders)
        })
        .collect();
    let longest = groups
        .iter()
        .flat_map(|g| g.iter().map(|s| s.len()))
        .max()
        .unwrap_or(1);
    let mut start = 0;
    while start < hay.len() && !pending.is_empty() {
        let block = &hay[start..(start + BLOCK + longest - 1).min(hay.len())];
        pending.retain(|(i, finders)| {
            let hit = finders.iter().any(|f| f.find(block).is_some());
            found[*i] |= hit;
            !hit
        });
        start += BLOCK;
    }
    found
}

fn common_findings(info: &mut BinInfo, data: &[u8]) {
    // Capabilities from imports.
    let names: Vec<String> = info
        .imports
        .iter()
        .map(|i| normalize(&i.name).to_string())
        .collect();
    for r in RULES {
        let hits: Vec<&str> = r
            .apis
            .iter()
            .copied()
            .filter(|a| names.iter().any(|n| n == a))
            .collect();
        if hits.len() >= r.min && !hits.is_empty() {
            info.finding(r.severity, r.category, hits.join(", "));
        }
    }
    // Section-level heuristics.
    let mut packers: Vec<&str> = Vec::new();
    let sections = info.sections.clone();
    for s in &sections {
        if s.exec && s.write {
            info.finding(
                State::Bad,
                "W^X violation",
                format!("section {} is writable and executable", s.name),
            );
        }
        if s.size > 512 && (s.entropy > 7.4 || (s.exec && s.entropy > 7.0)) {
            info.finding(
                State::Warn,
                "High entropy",
                format!(
                    "section {} has entropy {:.2}: packed or encrypted?",
                    s.name, s.entropy
                ),
            );
        }
        for (pat, name) in PACKERS {
            if s.name.starts_with(pat) && !packers.contains(name) {
                packers.push(name);
            }
        }
    }
    if data.len() > 0x400
        && memchr::memmem::find(&data[..data.len().min(0x1000)], b"UPX!").is_some()
        && !packers.contains(&"UPX")
    {
        packers.push("UPX");
    }
    for p in packers {
        info.finding(State::Bad, "Packer", format!("{p} signature"));
    }
    if info.entry != 0 && !info.sections.is_empty() {
        let in_exec = info
            .sections
            .iter()
            .any(|s| s.exec && info.entry >= s.addr && info.entry < s.addr + s.vsize.max(s.size));
        if !in_exec && info.file_type != "DLL" && info.format != "Mach-O" {
            info.finding(
                State::Warn,
                "Entry point",
                format!(
                    "entry 0x{:x} is not inside an executable section",
                    info.entry
                ),
            );
        }
    }
    // Toolchain hints. Signatures are stored byte-reversed (and un-reversed behind
    // `black_box`) so that rte's own binary does not contain them and match itself.
    let go_section = info
        .sections
        .iter()
        .any(|s| s.name.contains("gopclntab") || s.name.contains("go.buildinfo"));
    let rust_syms = info
        .symbols
        .iter()
        .any(|s| s.name.starts_with("_ZN") && s.name.contains("17h"));
    // (toolchain, already known from sections/symbols, any of these signatures)
    let groups: [(&str, bool, &[&[u8]]); 10] = [
        // "Go build ID:", "\xff Go buildinf:"
        ("Go", go_section, &[b":DI dliub oG", b":fnidliub oG \xff"]),
        // "/rustc/", "rust_begin_unwind", "library/core/src/", "library/std/src/"
        (
            "Rust",
            rust_syms,
            &[
                b"/ctsur/",
                b"dniwnu_nigeb_tsur",
                b"/crs/eroc/yrarbil",
                b"/crs/dts/yrarbil",
            ],
        ),
        // "GCC: ("
        ("GCC", false, &[b"( :CCG"]),
        // "clang version"
        ("Clang", false, &[b"noisrev gnalc"]),
        // "_MEIPASS", PyInstaller archive cookie "MEI\x0c\x0b\x0a\x0b\x0e"
        (
            "PyInstaller",
            false,
            &[b"SSAPIEM_", b"\x0e\x0b\x0a\x0b\x0cIEM"],
        ),
        // "NUITKA_ONEFILE", "__nuitka"
        ("Nuitka", false, &[b"ELIFENO_AKTIUN", b"aktiun__"]),
        // "Embarcadero", "Borland"
        ("Delphi / C++Builder", false, &[b"oredacrabmE", b"dnalroB"]),
        // "AU3!EA06"
        ("AutoIt", false, &[b"60AE!3UA"]),
        // "electron.asar"
        ("Electron", false, &[b"rasa.nortcele"]),
        // "Mingw-w64 runtime", "__mingw_"
        ("MinGW", false, &[b"emitnur 46w-wgniM", b"_wgnim__"]),
    ];
    let pending: Vec<&[&[u8]]> = groups
        .iter()
        .map(|&(_, known, sigs)| if known { &[][..] } else { sigs })
        .collect();
    let found = find_signature_groups(&data[..data.len().min(96 << 20)], &pending);
    let tc: Vec<&str> = groups
        .iter()
        .zip(found)
        .filter(|&(&(_, known, _), f)| known || f)
        .map(|(&(name, _, _), _)| name)
        .collect();
    for t in tc {
        if !info.toolchain.iter().any(|x| x == t) {
            info.toolchain.push(t.into());
        }
    }
    if !info.toolchain.is_empty() {
        let t = info.toolchain.join(", ");
        info.kv("Toolchain", t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_api_names() {
        assert_eq!(normalize("CreateProcessW"), "CreateProcess");
        assert_eq!(normalize("RegSetValueExA"), "RegSetValueEx");
        assert_eq!(normalize("ShowWindow"), "ShowWindow");
        assert_eq!(normalize("socket"), "socket");
    }

    #[test]
    fn signature_groups_across_blocks() {
        // Signatures are given byte-reversed, like the real table.
        let mut hay = vec![0u8; (256 << 10) * 3 + 77];
        let at = (256 << 10) - 3; // straddles the first block boundary
        hay[at..at + 6].copy_from_slice(b"needle");
        let end = hay.len() - 4;
        hay[end..].copy_from_slice(b"tail");
        let groups: [&[&[u8]]; 4] = [&[b"eldeen"], &[b"xxx", b"liat"], &[], &[b"absent"]];
        assert_eq!(
            find_signature_groups(&hay, &groups),
            vec![true, true, false, false]
        );
        assert_eq!(find_signature_groups(&[], &groups), vec![false; 4]);
    }

    #[test]
    fn analyzes_self() {
        // The test binary itself is a real ELF/PE/Mach-O.
        let exe = std::env::current_exe().unwrap();
        let data = std::fs::read(exe).unwrap();
        let info = analyze(&data).unwrap();
        assert!(!info.sections.is_empty());
        assert!(!info.checks.is_empty());
        assert!(info.toolchain.iter().any(|t| t == "Rust"));
    }
}
