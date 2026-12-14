//! 5-check offline release preflight gate and standard self-contained delivery bundler (DOC-09).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use regex::Regex;
use regex::bytes::Regex as BytesRegex;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use wpmmcc_protocol::{
    DeployHistoryRecord, DeployHistoryReport, PreflightFinding, ProjectProfile,
    ReleaseExportFileEntry, ReleaseExportManifest, ReleasePreflightReport, WpmmccProject,
};

const ANY_DEPTH_SKIP_DIRS: &[&str] = &[
    ".git",
    ".wpmmcc-dev",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".turbo",
    ".pytest_cache",
    ".mypy_cache",
];

const ROOT_ONLY_SKIP_DIRS: &[&str] = &[
    "board",
    "issues",
    "specs",
    "knowledge",
    "decisions",
    "changes",
    "standards",
    "releases",
    "dist",
    ".agents",
];

const MAX_RELEASE_BACKUPS: usize = 5;

const SKIP_APP_FILES: &[&str] = &[
    "wpmmcc.json",
    ".template-lock.json",
    ".syncignore",
    "AGENTS.md",
];

const DELIVERY_ENTRYPOINTS: &[&str] = &[
    "deploy",
    "deploy/docker-compose.yml",
    "deploy/docker-compose.yaml",
    "deploy/compose.yml",
    "deploy/compose.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "docker-compose.prod.yml",
    "deploy/Dockerfile",
    "Dockerfile",
    "deploy/Caddyfile",
    ".env.prod.example",
    ".env.example",
    "dist/index.html",
    "build/index.html",
    "public/index.html",
    "web/index.html",
    "apps/web/index.html",
    "apps/portal/index.html",
    "index.html",
    "package.json",
    "web/package.json",
    "apps/web/package.json",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "Cargo.toml",
    "workspace.toml",
];

fn validate_delivery_entrypoints(project_root: &Path) -> Result<(), String> {
    for rel in DELIVERY_ENTRYPOINTS {
        ensure_no_symlink_components_and_contained(project_root, rel, false)?;
    }
    Ok(())
}

const SECRET_SCAN_CHUNK_BYTES: usize = 256 * 1024;
const SECRET_SCAN_OVERLAP_BYTES: usize = 4 * 1024;
const SECRET_SCAN_MAX_BYTES: u64 = 32 * 1024 * 1024;

fn secret_regexes() -> &'static Vec<(&'static str, Regex)> {
    static SECRET_RE: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    SECRET_RE.get_or_init(|| {
        vec![
            ("SECRET_API_KEY", Regex::new(r"sk-[A-Za-z0-9_-]{12,}").unwrap()),
            (
                "SECRET_STRIPE_KEY",
                Regex::new(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}").unwrap(),
            ),
            ("SECRET_WEBHOOK_KEY", Regex::new(r"whsec_[A-Za-z0-9]{10,}").unwrap()),
            ("SECRET_GH_TOKEN", Regex::new(r"ghp_[A-Za-z0-9]{12,}").unwrap()),
            ("SECRET_AWS_KEY", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
            (
                "SECRET_PRIVATE_KEY",
                Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
            ),
        ]
    })
}

fn secret_byte_regexes() -> &'static Vec<(&'static str, BytesRegex)> {
    static SECRET_BYTES_RE: OnceLock<Vec<(&'static str, BytesRegex)>> = OnceLock::new();
    SECRET_BYTES_RE.get_or_init(|| {
        vec![
            (
                "SECRET_API_KEY",
                BytesRegex::new(r"(?-u)sk-[A-Za-z0-9_-]{12,}").unwrap(),
            ),
            (
                "SECRET_STRIPE_KEY",
                BytesRegex::new(r"(?-u)(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}").unwrap(),
            ),
            (
                "SECRET_WEBHOOK_KEY",
                BytesRegex::new(r"(?-u)whsec_[A-Za-z0-9]{10,}").unwrap(),
            ),
            (
                "SECRET_GH_TOKEN",
                BytesRegex::new(r"(?-u)ghp_[A-Za-z0-9]{12,}").unwrap(),
            ),
            (
                "SECRET_AWS_KEY",
                BytesRegex::new(r"(?-u)AKIA[0-9A-Z]{16}").unwrap(),
            ),
            (
                "SECRET_PRIVATE_KEY",
                BytesRegex::new(r"(?-u)-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
            ),
        ]
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn has_der_private_key_or_pkcs12_header(head: &[u8]) -> bool {
    if head.len() < 16 || head[0] != 0x30 {
        return false;
    }
    let len_byte = head[1];
    let content_start = if len_byte < 0x80 {
        2usize
    } else if (0x81..=0x84).contains(&len_byte) {
        2 + (len_byte - 0x80) as usize
    } else {
        return false;
    };
    if head.len() <= content_start + 5 {
        return false;
    }
    let body = &head[content_start..head.len().min(4096)];

    // PKCS#12 / PFX: SEQUENCE { version INTEGER 3, authSafe SEQUENCE { OID 1.2.840.113549.1.7.1 ... } }
    const OID_PKCS7_DATA: &[u8] = &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ];
    const OID_PKCS12_PREFIX: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C];
    if body.starts_with(&[0x02, 0x01, 0x03])
        && (contains_subslice(body, OID_PKCS7_DATA) || contains_subslice(body, OID_PKCS12_PREFIX))
    {
        return true;
    }

    // PKCS#8 PrivateKeyInfo: SEQUENCE { version INTEGER 0, algId SEQUENCE { OID ... }, OCTET STRING }
    const OID_RSA: &[u8] = &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
    ];
    const OID_EC_PUBKEY: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
    const OID_ED448: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x71];
    if body.starts_with(&[0x02, 0x01, 0x00, 0x30])
        && (contains_subslice(body, OID_RSA)
            || contains_subslice(body, OID_EC_PUBKEY)
            || contains_subslice(body, OID_ED25519)
            || contains_subslice(body, OID_ED448))
    {
        return true;
    }

    // PKCS#8 EncryptedPrivateKeyInfo: SEQUENCE { algId SEQUENCE { PBES2 / PKCS#5 / PKCS#12 PBE OID }, ... }
    const OID_PBES2: &[u8] = &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D,
    ];
    const OID_PKCS5_PREFIX: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05];
    if body[0] == 0x30
        && (contains_subslice(body, OID_PBES2)
            || contains_subslice(body, OID_PKCS5_PREFIX)
            || contains_subslice(body, OID_PKCS12_PREFIX))
    {
        return true;
    }

    // SEC1 ECPrivateKey: SEQUENCE { version INTEGER 1, privateKey OCTET STRING, ... }
    const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    const OID_SECP384R1: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    const OID_SECP256K1: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A];
    if body.starts_with(&[0x02, 0x01, 0x01, 0x04])
        && (contains_subslice(body, OID_PRIME256V1)
            || contains_subslice(body, OID_SECP384R1)
            || contains_subslice(body, OID_SECP256K1))
    {
        return true;
    }

    // PKCS#1 RSAPrivateKey: SEQUENCE { version INTEGER 0, modulus INTEGER (long-form len), ... }
    if body.starts_with(&[0x02, 0x01, 0x00, 0x02]) && matches!(body[4], 0x81 | 0x82) {
        return true;
    }

    false
}

fn detect_high_risk_binary_keystore(name: &str, head: &[u8]) -> Option<&'static str> {
    let low = name.to_ascii_lowercase();
    if matches!(low.as_str(), "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa") {
        return Some("检测到高危 SSH 私钥文件（id_rsa / id_ed25519 / id_ecdsa），严禁打入交付包。");
    }
    for ext in [
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".key",
        ".pem",
        ".der",
    ] {
        if low.ends_with(ext) {
            return Some("检测到高危密钥库/证书私钥文件（.p12/.pfx/.jks/.keystore/.kdbx/.key/.pem/.der），严禁打入交付包。");
        }
    }
    if low.ends_with(".crt") && contains_subslice(head, b"PRIVATE KEY-----") {
        return Some("检测到 .crt 文件包含明文私钥块（PRIVATE KEY），严禁打入交付包。");
    }
    // KeePass KDBX / KDB signature
    if head.len() >= 4 && head[..4] == [0x03, 0xD9, 0xA2, 0x9A] {
        return Some("检测到 KeePass 密钥库二进制文件头（KDBX/KDB），严禁打入交付包。");
    }
    // Java KeyStore (JKS / JCEKS) magic
    if head.len() >= 4
        && (head[..4] == [0xFE, 0xED, 0xFE, 0xED] || head[..4] == [0xCE, 0xCE, 0xCE, 0xCE])
    {
        return Some("检测到 Java KeyStore 二进制文件头（JKS/JCEKS），严禁打入交付包。");
    }
    if has_der_private_key_or_pkcs12_header(head) {
        return Some("检测到 DER/PKCS#12/PKCS#8 二进制私钥或密钥库文件头，严禁打入交付包。");
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Utf16Endian {
    Little,
    Big,
}

fn is_utf16_ascii_text_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E)
}

fn detect_utf16_endianness(sample: &[u8]) -> Option<(Utf16Endian, usize)> {
    if sample.len() >= 2 {
        if sample.starts_with(&[0xFF, 0xFE])
            && !(sample.len() >= 4 && sample[2] == 0x00 && sample[3] == 0x00)
        {
            return Some((Utf16Endian::Little, 2));
        }
        if sample.starts_with(&[0xFE, 0xFF]) {
            return Some((Utf16Endian::Big, 2));
        }
    }
    if !sample.contains(&0) {
        return None;
    }
    let inspect_len = sample.len().min(4096) & !1;
    if inspect_len < 8 {
        return None;
    }
    let pairs = inspect_len / 2;
    let mut le_ascii = 0usize;
    let mut be_ascii = 0usize;
    let mut odd_nul = 0usize;
    let mut even_nul = 0usize;
    for pair in sample[..inspect_len].as_chunks::<2>().0 {
        if pair[1] == 0x00 {
            odd_nul += 1;
            if is_utf16_ascii_text_byte(pair[0]) {
                le_ascii += 1;
            }
        }
        if pair[0] == 0x00 {
            even_nul += 1;
            if is_utf16_ascii_text_byte(pair[1]) {
                be_ascii += 1;
            }
        }
    }
    let min_ascii = if pairs < 20 {
        (pairs / 2).max(4)
    } else {
        (pairs / 5).max(8)
    };
    if le_ascii >= min_ascii && le_ascii > be_ascii * 3 && odd_nul > even_nul * 3 {
        return Some((Utf16Endian::Little, 0));
    }
    if be_ascii >= min_ascii && be_ascii > le_ascii * 3 && even_nul > odd_nul * 3 {
        return Some((Utf16Endian::Big, 0));
    }
    None
}

fn decode_utf16_bytes(bytes: &[u8], endian: Utf16Endian) -> String {
    let iter = bytes.as_chunks::<2>().0.iter().map(|&pair| match endian {
        Utf16Endian::Little => u16::from_le_bytes(pair),
        Utf16Endian::Big => u16::from_be_bytes(pair),
    });
    char::decode_utf16(iter)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

fn read_up_to<R: Read>(reader: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        match reader.read(&mut dst[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn scan_file_for_secrets_and_urls(
    path: &Path,
    rel: &str,
    name: &str,
    check_local_urls: bool,
    dist_mode: bool,
    findings: &mut Vec<PreflightFinding>,
) -> Result<(), String> {
    static LOCAL_URL_RE: OnceLock<Regex> = OnceLock::new();
    static LOCAL_URL_BYTES_RE: OnceLock<BytesRegex> = OnceLock::new();

    let secrets = secret_regexes();
    let byte_secrets = secret_byte_regexes();
    let local_url_re = LOCAL_URL_RE
        .get_or_init(|| Regex::new(r"https?://(localhost|127\.0\.0\.1)(:\d+)?").unwrap());
    let local_url_bytes_re = LOCAL_URL_BYTES_RE
        .get_or_init(|| BytesRegex::new(r"(?-u)https?://(localhost|127\.0\.0\.1)(:\d+)?").unwrap());

    let mut file = File::open(path).map_err(|e| format!("读取文件 `{rel}` 失败: {e}"))?;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);

    let mut chunk_buf = vec![0u8; SECRET_SCAN_CHUNK_BYTES];
    let first_n = read_up_to(&mut file, &mut chunk_buf)
        .map_err(|e| format!("读取文件 `{rel}` 内容失败: {e}"))?;
    let first_slice = &chunk_buf[..first_n];

    if let Some(reason) = detect_high_risk_binary_keystore(name, first_slice) {
        findings.push(PreflightFinding {
            severity: "error".to_string(),
            rule: "secret_binary_keystore".to_string(),
            file: rel.to_string(),
            line: None,
            message: reason.to_string(),
        });
        return Ok(());
    }

    let utf16 = detect_utf16_endianness(first_slice);
    let hit_eof_on_first = first_n < SECRET_SCAN_CHUNK_BYTES;
    let is_crt = name.to_ascii_lowercase().ends_with(".crt");
    let secret_msg = if dist_mode {
        "交付静态目录 dist/ 中检测到敏感密钥/私钥明文，已阻止打包。"
    } else {
        "源码中检测到疑似敏感密钥/私钥明文，请抽离至环境变量。"
    };

    // Fast path for normal UTF-8 source files <= 256 KiB without NUL bytes.
    if hit_eof_on_first
        && utf16.is_none()
        && !first_slice.contains(&0)
        && let Ok(content) = std::str::from_utf8(first_slice)
    {
        if dist_mode && name.ends_with(".env") && wpmmcc_env_providers::redact_secrets(content) != content
        {
            findings.push(PreflightFinding {
                severity: "error".to_string(),
                rule: "SECRET_ENV_FILE".to_string(),
                file: rel.to_string(),
                line: None,
                message: "交付静态目录 dist/ 的环境文件包含明文敏感密钥，已阻止打包。".to_string(),
            });
            return Ok(());
        }
        let healthcheck_lines = if check_local_urls
            && matches!(
                name,
                "compose.yml"
                    | "compose.yaml"
                    | "docker-compose.yml"
                    | "docker-compose.yaml"
                    | "docker-compose.prod.yml"
            )
        {
            compose_http_healthcheck_lines(content, local_url_re)
        } else {
            BTreeSet::new()
        };
        for (idx, line) in content.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            for (rule, re) in secrets {
                if re.is_match(line) {
                    let eff_rule = if is_crt && *rule == "SECRET_PRIVATE_KEY" {
                        "secret_binary_keystore"
                    } else {
                        *rule
                    };
                    findings.push(PreflightFinding {
                        severity: "error".to_string(),
                        rule: eff_rule.to_string(),
                        file: rel.to_string(),
                        line: Some(line_no),
                        message: secret_msg.to_string(),
                    });
                }
            }
            if check_local_urls
                && !rel.ends_with(".md")
                && !rel.ends_with(".toml")
                && rel != "wpmmcc.json"
                && local_url_re.is_match(line)
                && !healthcheck_lines.contains(&line_no)
            {
                findings.push(PreflightFinding {
                    severity: "warning".to_string(),
                    rule: "HARDCODED_LOCAL_URL".to_string(),
                    file: rel.to_string(),
                    line: Some(line_no),
                    message: "检测到硬编码本地地址，建议改由环境变量注入以便上线部署。".to_string(),
                });
            }
        }
        return Ok(());
    }

    // Bounded chunked streaming scan (256 KiB chunks, 4 KiB overlap, 32 MiB ceiling)
    // covering non-UTF-8 (GBK / binary), UTF-16LE/BE, and large files without OOM.
    let mut total_read = first_n as u64;
    let mut is_binary = utf16.is_some() || first_slice.contains(&0);
    let mut is_non_utf8 = is_binary || std::str::from_utf8(first_slice).is_err();
    let mut buf = Vec::with_capacity(SECRET_SCAN_CHUNK_BYTES + SECRET_SCAN_OVERLAP_BYTES);
    buf.extend_from_slice(first_slice);
    let mut buf_file_offset: u64 = 0;
    let mut newlines_before_buf: u32 = 0;
    let mut utf16_lines_before_buf: u32 = 0;
    let mut hit_eof = hit_eof_on_first;
    let mut emitted_dist_env_secret = false;
    let mut seen_byte_matches: BTreeSet<(&'static str, u64)> = BTreeSet::new();
    let mut seen_utf16_matches: BTreeSet<(&'static str, u32)> = BTreeSet::new();
    let mut seen_local_url_lines: BTreeSet<u32> = BTreeSet::new();

    loop {
        for (rule, bre) in byte_secrets {
            for m in bre.find_iter(&buf) {
                let abs_start = buf_file_offset + m.start() as u64;
                if seen_byte_matches.insert((*rule, abs_start)) {
                    let line_no = if is_binary {
                        None
                    } else {
                        Some(
                            newlines_before_buf
                                + 1
                                + buf[..m.start()].iter().filter(|&&b| b == b'\n').count() as u32,
                        )
                    };
                    let eff_rule = if is_crt && *rule == "SECRET_PRIVATE_KEY" {
                        "secret_binary_keystore"
                    } else {
                        *rule
                    };
                    findings.push(PreflightFinding {
                        severity: "error".to_string(),
                        rule: eff_rule.to_string(),
                        file: rel.to_string(),
                        line: line_no,
                        message: secret_msg.to_string(),
                    });
                }
            }
        }

        if dist_mode && name.ends_with(".env") && !emitted_dist_env_secret {
            let lossy = String::from_utf8_lossy(&buf);
            if wpmmcc_env_providers::redact_secrets(&lossy) != lossy {
                emitted_dist_env_secret = true;
                findings.push(PreflightFinding {
                    severity: "error".to_string(),
                    rule: "SECRET_ENV_FILE".to_string(),
                    file: rel.to_string(),
                    line: None,
                    message: "交付静态目录 dist/ 的环境文件包含明文敏感密钥，已阻止打包。".to_string(),
                });
            }
        }

        if let Some((endian, bom_offset)) = utf16 {
            let start_off = if buf_file_offset == 0 { bom_offset } else { 0 };
            if buf.len() > start_off {
                let usable_len = (buf.len() - start_off) & !1;
                let decoded = decode_utf16_bytes(&buf[start_off..start_off + usable_len], endian);
                if dist_mode && name.ends_with(".env") && !emitted_dist_env_secret
                    && wpmmcc_env_providers::redact_secrets(&decoded) != decoded
                {
                    emitted_dist_env_secret = true;
                    findings.push(PreflightFinding {
                        severity: "error".to_string(),
                        rule: "SECRET_ENV_FILE".to_string(),
                        file: rel.to_string(),
                        line: None,
                        message: "交付静态目录 dist/ 的环境文件包含明文敏感密钥，已阻止打包。".to_string(),
                    });
                }
                for (idx, line) in decoded.lines().enumerate() {
                    let line_no = utf16_lines_before_buf + (idx as u32) + 1;
                    for (rule, re) in secrets {
                        if re.is_match(line) && seen_utf16_matches.insert((*rule, line_no)) {
                            let eff_rule = if is_crt && *rule == "SECRET_PRIVATE_KEY" {
                                "secret_binary_keystore"
                            } else {
                                *rule
                            };
                            findings.push(PreflightFinding {
                                severity: "error".to_string(),
                                rule: eff_rule.to_string(),
                                file: rel.to_string(),
                                line: Some(line_no),
                                message: secret_msg.to_string(),
                            });
                        }
                    }
                }
            }
        }

        if check_local_urls
            && !is_non_utf8
            && !rel.ends_with(".md")
            && !rel.ends_with(".toml")
            && rel != "wpmmcc.json"
        {
            for m in local_url_bytes_re.find_iter(&buf) {
                let line_no = newlines_before_buf
                    + 1
                    + buf[..m.start()].iter().filter(|&&b| b == b'\n').count() as u32;
                if seen_local_url_lines.insert(line_no) {
                    findings.push(PreflightFinding {
                        severity: "warning".to_string(),
                        rule: "HARDCODED_LOCAL_URL".to_string(),
                        file: rel.to_string(),
                        line: Some(line_no),
                        message: "检测到硬编码本地地址，建议改由环境变量注入以便上线部署。".to_string(),
                    });
                }
            }
        }

        if hit_eof {
            break;
        }

        if total_read >= SECRET_SCAN_MAX_BYTES {
            let mut probe = [0u8; 1];
            let has_more = file_len > total_read
                || matches!(file.read(&mut probe), Ok(n) if n > 0);
            if has_more {
                findings.push(PreflightFinding {
                    severity: "warning".to_string(),
                    rule: "oversized_binary_partial_scan".to_string(),
                    file: rel.to_string(),
                    line: None,
                    message: format!(
                        "文件 `{rel}` 超过 32 MiB 扫描上限（总大小 {} 字节，仅扫描前 32 MiB），请确认其中不包含敏感密钥或凭据。",
                        file_len.max(total_read)
                    ),
                });
            }
            break;
        }

        let keep_overlap = buf.len().min(SECRET_SCAN_OVERLAP_BYTES);
        let mut drop_len = buf.len().saturating_sub(keep_overlap);
        if let Some((endian, bom_offset)) = utf16 {
            let start_off = if buf_file_offset == 0 { bom_offset } else { 0 };
            if drop_len > start_off && (drop_len - start_off) % 2 != 0 {
                drop_len -= 1;
            }
            if drop_len > start_off {
                let dropped_u16_newlines = buf[start_off..drop_len]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .filter(|&&p| {
                        let cu = match endian {
                            Utf16Endian::Little => u16::from_le_bytes(p),
                            Utf16Endian::Big => u16::from_be_bytes(p),
                        };
                        cu == b'\n' as u16
                    })
                    .count() as u32;
                utf16_lines_before_buf = utf16_lines_before_buf.saturating_add(dropped_u16_newlines);
            }
        }
        newlines_before_buf = newlines_before_buf
            .saturating_add(buf[..drop_len].iter().filter(|&&b| b == b'\n').count() as u32);
        buf.drain(..drop_len);
        buf_file_offset += drop_len as u64;

        let remaining = (SECRET_SCAN_MAX_BYTES - total_read) as usize;
        let to_read = remaining.min(SECRET_SCAN_CHUNK_BYTES);
        let n = read_up_to(&mut file, &mut chunk_buf[..to_read])
            .map_err(|e| format!("读取文件 `{rel}` 内容失败: {e}"))?;
        if n == 0 {
            break;
        }
        if n < to_read {
            hit_eof = true;
        }
        let next_slice = &chunk_buf[..n];
        if !is_binary && next_slice.contains(&0) {
            is_binary = true;
            is_non_utf8 = true;
        }
        total_read += n as u64;
        buf.extend_from_slice(next_slice);
    }

    Ok(())
}

fn is_disallowed_dotenv_filename(name: &str) -> bool {
    name == ".env"
        || (name.starts_with(".env.")
            && !name.ends_with(".example")
            && !name.ends_with(".sample"))
}

fn should_skip_dir(root: &Path, parent_dir: &Path, name: &str) -> bool {
    ANY_DEPTH_SKIP_DIRS.contains(&name)
        || (parent_dir == root && ROOT_ONLY_SKIP_DIRS.contains(&name))
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Derive a deterministic, globally collision-free, lowercase ASCII deploy slug (`<= 57` chars)
/// used consistently for Compose `name:`, Docker image prefixes, release archive filenames,
/// `release-manifest.json`, and `DEPLOY.md`.
pub fn effective_deploy_slug(project: &WpmmccProject) -> String {
    let mut clean = String::new();
    let mut last_dash = false;
    for ch in project.slug.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_lowercase() || low.is_ascii_digit() {
            clean.push(low);
            last_dash = false;
        } else if low == '-' && !clean.is_empty() && !last_dash {
            clean.push('-');
            last_dash = true;
        }
    }
    let trimmed_clean = clean.trim_matches('-');
    let base = if trimmed_clean.is_empty() {
        "wpmmcc".to_string()
    } else {
        trimmed_clean.to_string()
    };

    let alnum: String = project
        .project_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let tail8 = if alnum.len() >= 8 {
        &alnum[alnum.len() - 8..]
    } else if !alnum.is_empty() {
        &alnum
    } else {
        "00000000"
    };

    let expected_suffix = format!("-{tail8}");
    if base.ends_with(&expected_suffix) && base.len() <= 64 {
        return base;
    }

    let prefix_slice = if base.len() > 48 {
        &base[..48]
    } else {
        base.as_str()
    };
    let prefix = prefix_slice.trim_matches('-');
    let prefix = if prefix.is_empty() { "wpmmcc" } else { prefix };
    format!("{prefix}-{tail8}")
}

/// Strictly parse a SemVer release directory name (`v<major>.<minor>.<patch>[-prerelease][+build]`).
/// Rejects unrelated directories such as `vendor-tools` or `v1.2`.
pub fn parse_strict_semver_dir(dir_name: &str) -> Option<(u64, u64, u64, String)> {
    let rest = dir_name.strip_prefix('v')?;
    parse_strict_semver_value(rest)
}

fn parse_strict_semver_value(raw: &str) -> Option<(u64, u64, u64, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed.find(['-', '+']);
    let (core, suffix) = match split_idx {
        Some(idx) => (&trimmed[..idx], Some(&trimmed[idx..])),
        None => (trimmed, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for p in &parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = parts[2].parse::<u64>().ok()?;

    if let Some(suf) = suffix {
        let body = &suf[1..];
        if body.is_empty()
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
            || body.starts_with('.')
            || body.ends_with('.')
            || body.contains("..")
        {
            return None;
        }
    }

    Some((major, minor, patch, trimmed.to_string()))
}

fn backup_corrupt_history_file(project_root: &Path, history_path: &Path) -> Result<PathBuf, String> {
    let meta_dir = project_root.join(".wpmmcc-dev");
    fs::create_dir_all(&meta_dir).map_err(|e| format!("创建 .wpmmcc-dev 目录失败: {e}"))?;
    let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
    let mut backup_path = meta_dir.join(format!("export-history.corrupt-{ts}.bak"));
    let mut suffix = 1u32;
    while backup_path.exists() {
        backup_path = meta_dir.join(format!("export-history.corrupt-{ts}-{suffix}.bak"));
        suffix += 1;
    }
    fs::rename(history_path, &backup_path).map_err(|e| {
        format!(
            "备份损坏的导出历史文件至 `{}` 失败: {e}",
            backup_path.display()
        )
    })?;
    Ok(backup_path)
}

fn write_export_history_atomic(
    project_root: &Path,
    records: &[DeployHistoryRecord],
) -> Result<(), String> {
    let meta_dir = project_root.join(".wpmmcc-dev");
    fs::create_dir_all(&meta_dir).map_err(|e| format!("创建 .wpmmcc-dev 目录失败: {e}"))?;
    let history_path = meta_dir.join("export-history.json");
    let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_path = meta_dir.join(format!(".export-history.{ts}.{}.tmp", std::process::id()));
    let payload = serde_json::to_string_pretty(records)
        .map_err(|e| format!("序列化导出历史失败: {e}"))?
        + "\n";
    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("创建导出历史临时文件失败: {e}"))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("写入导出历史临时文件失败: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("落盘导出历史临时文件失败: {e}"))?;
    }
    fs::rename(&tmp_path, &history_path).map_err(|e| format!("原子提交导出历史失败: {e}"))?;
    Ok(())
}

/// Atomically append a local delivery export record to `.wpmmcc-dev/export-history.json`.
/// If the existing JSON file is corrupted, backs it up to `.wpmmcc-dev/export-history.corrupt-<ts>.bak`
/// and returns a recovery warning instead of silently wiping data.
pub fn append_export_history(
    project_root: &Path,
    rec: &DeployHistoryRecord,
) -> Result<Option<String>, String> {
    let history_path = project_root.join(".wpmmcc-dev/export-history.json");
    let mut warning: Option<String> = None;
    let mut records: Vec<DeployHistoryRecord> = if history_path.is_file() {
        match fs::read_to_string(&history_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<DeployHistoryRecord>>(&raw).ok())
        {
            Some(list) => list,
            None => {
                let bak = backup_corrupt_history_file(project_root, &history_path)?;
                warning = Some(format!(
                    "检测到损坏的 .wpmmcc-dev/export-history.json，已自动备份至 `{}` 并重建历史记录",
                    bak.display()
                ));
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    records.push(rec.clone());
    const MAX_HISTORY_RECORDS: usize = 200;
    if records.len() > MAX_HISTORY_RECORDS {
        let drop_n = records.len() - MAX_HISTORY_RECORDS;
        records.drain(0..drop_n);
    }
    write_export_history_atomic(project_root, &records)?;
    Ok(warning)
}

/// Read `.wpmmcc-dev/export-history.json` (with corrupt-file backup recovery) and scan
/// `releases/v*` using strict SemVer filtering to compute `existing_versions` and `suggested_next_version`.
pub fn read_export_history_with_recovery(project_root: &Path) -> DeployHistoryReport {
    let history_path = project_root.join(".wpmmcc-dev/export-history.json");
    let mut corrupt_backup_warning: Option<String> = None;
    let history: Vec<DeployHistoryRecord> = if history_path.is_file() {
        match fs::read_to_string(&history_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<DeployHistoryRecord>>(&raw).ok())
        {
            Some(list) => list,
            None => {
                match backup_corrupt_history_file(project_root, &history_path) {
                    Ok(bak) => {
                        corrupt_backup_warning = Some(format!(
                            "检测到损坏的 .wpmmcc-dev/export-history.json，已备份至 `{}` 并以空历史恢复",
                            bak.display()
                        ));
                    }
                    Err(e) => {
                        corrupt_backup_warning = Some(format!(
                            "检测到损坏的 .wpmmcc-dev/export-history.json（备份失败：{e}）"
                        ));
                    }
                }
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    let mut semver_dirs: Vec<(u64, u64, u64, String)> = Vec::new();
    let releases_root = project_root.join("releases");
    if releases_root.is_dir()
        && let Ok(entries) = fs::read_dir(&releases_root)
    {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(parsed) = parse_strict_semver_dir(&name) {
                semver_dirs.push(parsed);
            }
        }
    }
    semver_dirs.sort_by(|a, b| (a.0, a.1, a.2, &a.3).cmp(&(b.0, b.1, b.2, &b.3)));

    let mut existing_versions = Vec::new();
    let mut seen_versions = BTreeSet::new();
    let mut max_triple: Option<(u64, u64, u64)> = None;

    for (maj, min, pat, ver_str) in &semver_dirs {
        if seen_versions.insert(ver_str.clone()) {
            existing_versions.push(ver_str.clone());
        }
        let triple = (*maj, *min, *pat);
        if max_triple.is_none_or(|cur| triple > cur) {
            max_triple = Some(triple);
        }
    }
    for rec in &history {
        let stripped = rec.version.trim().trim_start_matches('v');
        if let Some((maj, min, pat, _)) = parse_strict_semver_value(stripped) {
            let triple = (maj, min, pat);
            if max_triple.is_none_or(|cur| triple > cur) {
                max_triple = Some(triple);
            }
        }
    }

    let suggested_next_version = match max_triple {
        Some((maj, min, pat)) => format!("{maj}.{min}.{}", pat.saturating_add(1)),
        None => "1.0.0".to_string(),
    };

    DeployHistoryReport {
        history,
        existing_versions,
        suggested_next_version,
        corrupt_backup_warning,
    }
}

/// Run the 5 offline safety checks before producing a production delivery bundle.
pub fn run_release_preflight(project_root: &Path) -> ReleasePreflightReport {
    let mut findings = Vec::new();
    if let Err(err) = validate_delivery_entrypoints(project_root) {
        findings.push(PreflightFinding {
            severity: "error".to_string(),
            rule: "SYMLINK_ENTRYPOINT_REJECTED".to_string(),
            file: ".".to_string(),
            line: None,
            message: err,
        });
    }
    scan_dir(project_root, project_root, &mut findings);
    if ensure_no_symlink_components_and_contained(project_root, "dist/index.html", false).is_ok()
        && project_root.join("dist/index.html").is_file()
    {
        scan_deliverable_dist_dir(project_root, &project_root.join("dist"), &mut findings);
    }
    scan_open_issues_and_board(project_root, &mut findings);

    if ensure_no_symlink_components_and_contained(project_root, ".env.prod.example", false).is_ok()
        && !project_root.join(".env.prod.example").is_file()
    {
        findings.push(PreflightFinding {
            severity: "warning".to_string(),
            rule: "ENV_EXAMPLE_MISSING".to_string(),
            file: ".env.prod.example".to_string(),
            line: None,
            message: "尚未发现 .env.prod.example，打包时将自动生成标准模板。".to_string(),
        });
    }

    let compose_candidate = project_root.join("docker-compose.prod.yml");
    if ensure_no_symlink_components_and_contained(project_root, "docker-compose.prod.yml", false)
        .is_ok()
        && compose_candidate.is_file()
        && let Ok(text) = fs::read_to_string(&compose_candidate)
    {
        if !text.contains("restart:") {
            findings.push(PreflightFinding {
                severity: "warning".to_string(),
                rule: "COMPOSE_MISSING_RESTART".to_string(),
                file: "docker-compose.prod.yml".to_string(),
                line: None,
                message: "建议在生产编排中添加 restart: unless-stopped。".to_string(),
            });
        }
        if !text.contains("healthcheck:") {
            findings.push(PreflightFinding {
                severity: "warning".to_string(),
                rule: "COMPOSE_MISSING_HEALTHCHECK".to_string(),
                file: "docker-compose.prod.yml".to_string(),
                line: None,
                message: "建议在生产编排中声明 healthcheck 探活节点。".to_string(),
            });
        }
    }

    if let Some((compose_rel, compose_path)) = find_source_compose_file(project_root)
        && let Ok(raw) = fs::read_to_string(&compose_path)
        && let Ok(doc) = parse_compose_yaml(&raw)
    {
        for ext in collect_external_shared_resources(&doc) {
            findings.push(PreflightFinding {
                severity: "warning".to_string(),
                rule: "COMPOSE_EXTERNAL_SHARED_RESOURCE".to_string(),
                file: compose_rel.to_string(),
                line: None,
                message: format_external_shared_resource_warning(&ext),
            });
        }
        for (svc_name, image_ref) in collect_registry_build_image_services(&doc) {
            findings.push(PreflightFinding {
                severity: "warning".to_string(),
                rule: "COMPOSE_BUILD_REGISTRY_IMAGE_PRESERVED".to_string(),
                file: compose_rel.to_string(),
                line: None,
                message: format_registry_build_image_warning(&svc_name, &image_ref),
            });
        }
    }

    let error_count = findings.iter().filter(|f| f.severity == "error").count() as u32;
    let warning_count = findings.iter().filter(|f| f.severity == "warning").count() as u32;

    ReleasePreflightReport {
        passed: error_count == 0,
        error_count,
        warning_count,
        findings,
    }
}

/// Generate a standalone `<project>/releases/v<version>/` bundle after passing preflight.
fn extract_compose_declared_images_for_lock(compose_raw: &str) -> Vec<String> {
    let mut images = Vec::new();
    for line in compose_raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("image:") {
            let val = rest
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !val.is_empty() && !val.contains("${") && !images.iter().any(|x| x == val) {
                images.push(val.to_string());
            }
        }
    }
    images
}

fn inspect_local_docker_repo_digests(docker_bin: &Path, image: &str) -> Vec<String> {
    let Ok(out) = Command::new(docker_bin)
        .args(["image", "inspect", image, "--format", "{{json .RepoDigests}}"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    serde_json::from_slice::<Vec<String>>(&out.stdout)
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.contains("@sha256:"))
        .collect()
}

fn resolve_compose_image_digest_entries(
    compose_raw: &str,
    docker_bin: Option<&Path>,
) -> Vec<serde_json::Value> {
    let declared = extract_compose_declared_images_for_lock(compose_raw);
    let fallback_bin = Path::new("docker");
    let effective_docker = docker_bin.unwrap_or(fallback_bin);
    declared
        .into_iter()
        .map(|image| {
            let repo_digests = inspect_local_docker_repo_digests(effective_docker, &image);
            let pinned_digest = repo_digests
                .first()
                .and_then(|d| d.split_once("@sha256:").map(|(_, h)| format!("sha256:{h}")));
            serde_json::json!({
                "image": image,
                "repo_digests": repo_digests,
                "pinned_digest": pinned_digest,
                "pinned": pinned_digest.is_some(),
            })
        })
        .collect()
}

/// Inspect existing releases and construct offline deployment bundle into `releases/v<ver>/`.
pub fn prepare_release_bundle_with_docker(
    project_root: &Path,
    project: &WpmmccProject,
    version: &str,
    docker_bin: Option<&Path>,
) -> Result<serde_json::Value, String> {
    let clean_ver = version.trim().trim_start_matches('v');
    if clean_ver.is_empty()
        || !clean_ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err("无效的发布版本号格式".to_string());
    }

    let preflight = run_release_preflight(project_root);
    if !preflight.passed {
        return Err(format!(
            "发版安全体检未通过（发现 {} 个高危阻断项），请先清理敏感密钥或硬编码地址",
            preflight.error_count
        ));
    }
    validate_delivery_entrypoints(project_root)?;

    let deploy_slug = effective_deploy_slug(project);
    let plan = detect_deployment_plan(project_root, project, clean_ver)?;
    if plan.include_dist_dir {
        let dist_src = project_root.join("dist");
        ensure_no_symlink_components_and_contained(project_root, "dist", false)?;
        if fs::symlink_metadata(&dist_src)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            validate_deliverable_dist_tree(project_root, &dist_src)?;
        }
    }
    let env_vars = scan_required_env_vars(project_root);

    let release_dir = project_root.join("releases").join(format!("v{clean_ver}"));
    let prior_archive = project_root
        .join("releases")
        .join(format!("{deploy_slug}-v{clean_ver}-delivery.tar.gz"));
    let backup_dir = if release_dir.exists() {
        Some(backup_prior_release_bundle(
            project_root,
            &release_dir,
            &prior_archive,
            clean_ver,
        )?)
    } else {
        None
    };

    let deploy_dir = release_dir.join("deploy");
    let app_dir = release_dir.join("app");
    let secrets_dir = release_dir.join("secrets");
    // Only recreate managed paths so extra user-placed files in `releases/v<ver>/` survive!
    if app_dir.exists() {
        fs::remove_dir_all(&app_dir).map_err(|e| e.to_string())?;
    }
    if deploy_dir.exists() {
        fs::remove_dir_all(&deploy_dir).map_err(|e| e.to_string())?;
    }
    if secrets_dir.exists() {
        fs::remove_dir_all(&secrets_dir).map_err(|e| e.to_string())?;
    }
    for managed in [".env.prod.example", "release-manifest.json"] {
        let p = release_dir.join(managed);
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }
    fs::create_dir_all(&deploy_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;

    copy_clean_app_tree(
        project_root,
        project_root,
        &app_dir,
        &plan.excluded_secret_files,
    )?;
    for rel_posix in &plan.explicit_assets {
        if plan.excluded_secret_files.contains(rel_posix) {
            return Err(format!(
                "文件 `{rel_posix}` 已被声明为 Compose secret，禁止同时作为普通资产复制进交付产物 app/"
            ));
        }
        ensure_no_symlink_components_and_contained(project_root, rel_posix, true)?;
        let src = project_root.join(rel_posix);
        let meta = fs::symlink_metadata(&src)
            .map_err(|e| format!("读取声明资产 `{rel_posix}` 失败: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("声明资产 `{rel_posix}` 必须为普通文件且禁止符号链接"));
        }
        let fname = src
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if fname == ".env"
            || (fname.starts_with(".env.")
                && !fname.ends_with(".example")
                && !fname.ends_with(".sample"))
        {
            return Err(format!("禁止将真实密钥环境文件 `{rel_posix}` 复制进交付产物 app/"));
        }
        let dst = app_dir.join(rel_posix);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::copy(&src, &dst).map_err(|e| format!("复制声明资产 `{rel_posix}` 失败: {e}"))?;
    }
    if plan.include_dist_dir {
        let dist_src = project_root.join("dist");
        ensure_no_symlink_components_and_contained(project_root, "dist", false)?;
        if fs::symlink_metadata(&dist_src)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            validate_deliverable_dist_tree(project_root, &dist_src)?;
            let dist_dst = app_dir.join("dist");
            fs::create_dir_all(&dist_dst).map_err(|e| e.to_string())?;
            copy_clean_app_tree(
                project_root,
                &dist_src,
                &app_dir,
                &plan.excluded_secret_files,
            )?;
        }
    }

    if !plan.secret_files.is_empty() {
        fs::create_dir_all(&secrets_dir).map_err(|e| e.to_string())?;
        for sec in &plan.secret_files {
            let example_path = secrets_dir.join(format!("{}.example", sec.safe_name));
            fs::write(&example_path, render_secret_example_placeholder(sec))
                .map_err(|e| e.to_string())?;
        }
    }

    ensure_no_symlink_components_and_contained(project_root, ".env.prod.example", false)?;
    let env_example_src = project_root.join(".env.prod.example");
    if env_example_src.is_file() {
        let existing_env = fs::read_to_string(&env_example_src).map_err(|e| e.to_string())?;
        let merged_env = merge_env_prod_example(&existing_env, &env_vars);
        fs::write(release_dir.join(".env.prod.example"), merged_env).map_err(|e| e.to_string())?;
    } else {
        let env_example = render_env_prod_example(&env_vars);
        fs::write(release_dir.join(".env.prod.example"), env_example)
            .map_err(|e| e.to_string())?;
    }

    if let Some(ref dockerfile) = plan.dockerfile {
        fs::write(deploy_dir.join("Dockerfile"), dockerfile).map_err(|e| e.to_string())?;
    }
    for (filename, content) in &plan.extra_deploy_files {
        fs::write(deploy_dir.join(filename), content).map_err(|e| e.to_string())?;
    }
    fs::write(deploy_dir.join("docker-compose.prod.yml"), &plan.compose_prod)
        .map_err(|e| e.to_string())?;

    let image_digest_entries = resolve_compose_image_digest_entries(&plan.compose_prod, docker_bin);
    let image_digests_lock = serde_json::json!({
        "schema_version": "1.0",
        "generated_at": Utc::now().to_rfc3339(),
        "compose_file": "deploy/docker-compose.prod.yml",
        "images": image_digest_entries,
    });
    fs::write(
        deploy_dir.join("image-digests.lock.json"),
        serde_json::to_string_pretty(&image_digests_lock).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;

    // N-07 / R-06: Generate executable offline secret bootstrap script `deploy/init-env.sh` (`0o755`).
    let init_env_path = deploy_dir.join("init-env.sh");
    fs::write(&init_env_path, render_init_env_sh(&deploy_slug, &plan.secret_files))
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&init_env_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }

    ensure_no_symlink_components_and_contained(project_root, "deploy/Caddyfile", false)?;
    let caddy_src = project_root.join("deploy/Caddyfile");
    if caddy_src.is_file() {
        fs::copy(&caddy_src, deploy_dir.join("Caddyfile")).map_err(|e| e.to_string())?;
    }

    let mut guide_ctx = collect_deploy_guide_context(project_root, plan.runtime_kind, &env_vars);
    if let Some(svc) = extract_primary_compose_service(&plan.compose_prod) {
        guide_ctx.primary_compose_service = Some(svc);
    }
    guide_ctx.external_shared_resources = plan.external_shared_resources.clone();
    guide_ctx.secret_files = plan.secret_files.clone();
    let deploy_md =
        render_deploy_md_with_context(project, clean_ver, plan.health_check_path, &guide_ctx);
    fs::write(release_dir.join("DEPLOY.md"), deploy_md).map_err(|e| e.to_string())?;

    let required_env_json: Vec<serde_json::Value> = env_vars
        .iter()
        .map(|v| {
            serde_json::json!({
                "key": v.key,
                "secret": v.secret
            })
        })
        .collect();
    let required_secrets_json: Vec<serde_json::Value> = plan
        .secret_files
        .iter()
        .map(|s| {
            serde_json::json!({
                "key": s.key,
                "compose_file_path": format!("../secrets/{}", s.safe_name),
                "target_path": format!("secrets/{}", s.safe_name),
                "example_path": format!("secrets/{}.example", s.safe_name),
                "source_ref": s.source_rel
            })
        })
        .collect();
    let external_resources_json: Vec<serde_json::Value> = plan
        .external_shared_resources
        .iter()
        .map(|ext| {
            serde_json::json!({
                "kind": ext.kind,
                "key": ext.key,
                "external_name": ext.external_name
            })
        })
        .collect();
    let mut advisory_warnings: Vec<String> = plan
        .external_shared_resources
        .iter()
        .map(format_external_shared_resource_warning)
        .collect();
    advisory_warnings.extend(plan.extra_advisory_warnings.iter().cloned());

    let manifest = serde_json::json!({
        "schema_version": "1.0",
        "project_id": project.project_id,
        "project_slug": project.slug,
        "deploy_slug": deploy_slug,
        "compose_project_name": deploy_slug,
        "version": clean_ver,
        "profile": project.profile.as_str(),
        "runtime_kind": plan.runtime_kind,
        "created_at": Utc::now().to_rfc3339(),
        "required_env_keys": required_env_json,
        "required_secret_files": required_secrets_json,
        "external_shared_resources": external_resources_json,
        "advisory_warnings": advisory_warnings,
        "image_digests_lock": "deploy/image-digests.lock.json",
        "image_digests": image_digest_entries,
        "deploy_entry": {
            "compose_file": "deploy/docker-compose.prod.yml",
            "init_env_script": "deploy/init-env.sh",
            "up_command": format!(
                "docker compose -p {deploy_slug} --env-file .env -f deploy/docker-compose.prod.yml up -d --build"
            ),
            "health_check_path": plan.health_check_path,
            "expect_status": 200
        }
    });
    let manifest_str = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    let manifest_sha = sha256_hex(manifest_str.as_bytes());
    fs::write(release_dir.join("release-manifest.json"), &manifest_str)
        .map_err(|e| e.to_string())?;

    Ok(serde_json::json!({
        "version": clean_ver,
        "deploy_slug": deploy_slug,
        "compose_project_name": deploy_slug,
        "release_dir": release_dir.to_string_lossy(),
        "manifest_sha256": manifest_sha,
        "runtime_kind": plan.runtime_kind,
        "backup_dir": backup_dir.as_ref().map(|p| p.to_string_lossy().to_string()),
        "advisory_warnings": advisory_warnings,
        "image_digests": image_digest_entries,
        "preflight": preflight
    }))
}

pub fn prepare_release_bundle(
    project_root: &Path,
    project: &WpmmccProject,
    version: &str,
) -> Result<serde_json::Value, String> {
    prepare_release_bundle_with_docker(project_root, project, version, None)
}

/// Enforce release preflight, refresh `releases/v<version>/`, pack it into a standalone
/// `releases/<deploy_slug>-v<version>-delivery.tar.gz` archive with SHA-256 checksum,
/// and atomically record the export in `.wpmmcc-dev/export-history.json`.
pub fn export_release_archive(
    project_root: &Path,
    project: &WpmmccProject,
    version: &str,
) -> Result<serde_json::Value, String> {
    export_release_archive_with_docker(project_root, project, version, None)
}

/// Export standalone offline release archive while querying an explicit `docker` CLI binary
/// (e.g. managed `.wpmmcc-dev/bin/docker`) so `deploy/image-digests.lock.json` captures `RepoDigests`.
pub fn export_release_archive_with_docker(
    project_root: &Path,
    project: &WpmmccProject,
    version: &str,
    docker_bin: Option<&Path>,
) -> Result<serde_json::Value, String> {
    let bundle = prepare_release_bundle_with_docker(project_root, project, version, docker_bin)?;
    let clean_ver = bundle["version"]
        .as_str()
        .unwrap_or_else(|| version.trim().trim_start_matches('v'))
        .to_string();
    let deploy_slug = effective_deploy_slug(project);

    let releases_root = project_root.join("releases");
    let release_dir = releases_root.join(format!("v{clean_ver}"));
    let archive_name = format!("{deploy_slug}-v{clean_ver}-delivery.tar.gz");
    let archive_path = releases_root.join(&archive_name);
    let tmp_path = releases_root.join(format!(".{archive_name}.tmp"));

    {
        let out_file = File::create(&tmp_path).map_err(|e| format!("创建交付归档文件失败: {e}"))?;
        let encoder = GzEncoder::new(out_file, Compression::default());
        let mut builder = tar::Builder::new(encoder);

        for entry in WalkDir::new(&release_dir)
            .follow_links(false)
            .sort_by_file_name()
        {
            let entry = entry.map_err(|e| format!("遍历交付目录失败: {e}"))?;
            if entry.depth() == 0 || entry.file_type().is_symlink() || !entry.file_type().is_file()
            {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            if fname == ".env" || (fname.starts_with(".env.") && !fname.ends_with(".example")) {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&release_dir)
                .map_err(|e| e.to_string())?;
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if rel_posix.starts_with("secrets/") && !rel_posix.ends_with(".example") {
                continue;
            }
            if rel_posix == "deploy/init-env.sh" {
                let data = fs::read(entry.path())
                    .map_err(|e| format!("读取交付脚本 `{rel_posix}` 失败: {e}"))?;
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o755);
                header.set_mtime(Utc::now().timestamp().max(0) as u64);
                header.set_cksum();
                builder
                    .append_data(&mut header, &rel_posix, data.as_slice())
                    .map_err(|e| format!("写入可执行脚本 `{rel_posix}` 失败: {e}"))?;
            } else {
                builder
                    .append_path_with_name(entry.path(), &rel_posix)
                    .map_err(|e| format!("写入交付归档条目 `{rel_posix}` 失败: {e}"))?;
            }
        }

        let encoder = builder
            .into_inner()
            .map_err(|e| format!("封装 tar 交付归档失败: {e}"))?;
        encoder
            .finish()
            .map_err(|e| format!("完成 gzip 交付压缩流失败: {e}"))?;
    }

    fs::rename(&tmp_path, &archive_path).map_err(|e| format!("提交交付归档失败: {e}"))?;
    let (sha256, archive_bytes) = sha256_file_streaming(&archive_path)
        .map_err(|e| format!("计算交付归档 SHA-256 失败: {e}"))?;

    let history_rec = DeployHistoryRecord {
        timestamp: Utc::now().to_rfc3339(),
        version: clean_ver.clone(),
        archive_path: archive_path.to_string_lossy().to_string(),
        sha256: sha256.clone(),
        bundle_dir: release_dir.to_string_lossy().to_string(),
        compose_project_name: deploy_slug.clone(),
    };
    let history_warning = append_export_history(project_root, &history_rec)?;

    Ok(serde_json::json!({
        "version": clean_ver,
        "exported": true,
        "deploy_slug": deploy_slug,
        "compose_project_name": deploy_slug,
        "release_dir": release_dir.to_string_lossy(),
        "archive_path": archive_path.to_string_lossy(),
        "archive_bytes": archive_bytes,
        "sha256": sha256,
        "backup_dir": bundle["backup_dir"],
        "advisory_warnings": bundle["advisory_warnings"],
        "preflight": bundle["preflight"],
        "history_warning": history_warning,
        "note": "L3 人类授权导出已通过"
    }))
}

fn scan_dir(root: &Path, dir: &Path, findings: &mut Vec<PreflightFinding>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if should_skip_dir(root, dir, &name) {
                continue;
            }
            scan_dir(root, &path, findings);
            continue;
        }
        if !ft.is_file() {
            continue;
        }

        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if is_disallowed_dotenv_filename(&name) {
            findings.push(PreflightFinding {
                severity: "error".to_string(),
                rule: "REAL_ENV_FILE_PRESENT".to_string(),
                file: rel,
                line: None,
                message: "检测到真实 .env 文件，打包交付时将自动剥离，请勿将真实密钥写入代码。".to_string(),
            });
            continue;
        }

        if let Err(err) = scan_file_for_secrets_and_urls(&path, &rel, &name, true, false, findings) {
            findings.push(PreflightFinding {
                severity: "warning".to_string(),
                rule: "UNREADABLE_FILE_SKIPPED".to_string(),
                file: rel,
                line: None,
                message: err,
            });
        }
    }
}

fn scan_deliverable_dist_dir(root: &Path, dir: &Path, findings: &mut Vec<PreflightFinding>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if ft.is_symlink() {
            findings.push(PreflightFinding {
                severity: "error".to_string(),
                rule: "SYMLINK_IN_DELIVERABLE_DIST".to_string(),
                file: rel,
                line: None,
                message: "交付静态目录 dist/ 禁止包含符号链接，请清理后再导出。".to_string(),
            });
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            scan_deliverable_dist_dir(root, &path, findings);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        if is_disallowed_dotenv_filename(&name) {
            findings.push(PreflightFinding {
                severity: "error".to_string(),
                rule: "REAL_ENV_FILE_PRESENT".to_string(),
                file: rel,
                line: None,
                message: "交付静态目录 dist/ 检测到真实 .env 文件，禁止打包进静态交付产物。".to_string(),
            });
            continue;
        }
        if let Err(err) = scan_file_for_secrets_and_urls(&path, &rel, &name, false, true, findings) {
            findings.push(PreflightFinding {
                severity: "error".to_string(),
                rule: "UNREADABLE_DIST_FILE".to_string(),
                file: rel,
                line: None,
                message: err,
            });
        }
    }
}

fn validate_deliverable_dist_tree(root: &Path, dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("读取 dist/ 目录失败: {e}"))?;
    for entry in entries.flatten() {
        let ft = entry
            .file_type()
            .map_err(|e| format!("读取 dist/ 文件类型失败: {e}"))?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if ft.is_symlink() {
            return Err(format!("交付目录 dist/ 禁止包含符号链接 `{rel}`"));
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            validate_deliverable_dist_tree(root, &path)?;
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        if is_disallowed_dotenv_filename(&name) {
            return Err(format!("交付目录 dist/ 禁止包含真实环境文件 `{rel}`"));
        }
        let mut file_findings = Vec::new();
        scan_file_for_secrets_and_urls(&path, &rel, &name, false, true, &mut file_findings)?;
        if let Some(err_finding) = file_findings.into_iter().find(|f| f.severity == "error") {
            return Err(format!(
                "交付目录 dist/ 中的文件 `{rel}` 未通过密钥安全门禁（{}）：{}",
                err_finding.rule, err_finding.message
            ));
        }
    }
    Ok(())
}

fn scan_open_issues_and_board(project_root: &Path, findings: &mut Vec<PreflightFinding>) {
    let issues_dir = project_root.join("issues");
    if issues_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&issues_dir)
    {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            let status = val
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("open");
            if !status.eq_ignore_ascii_case("closed") {
                let fname = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("issue.json");
                let issue_id = val
                    .get("issue_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(fname);
                let title = val
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("未命名问题");
                findings.push(PreflightFinding {
                    severity: "warning".to_string(),
                    rule: "OPEN_ISSUES_REMAINING".to_string(),
                    file: format!("issues/{fname}"),
                    line: None,
                    message: format!("仍有未关闭问题 {issue_id}（{status}）：{title}，建议发版前确认验收。"),
                });
            }
        }
    }

    let board_dir = project_root.join("board");
    if board_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&board_dir)
    {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            let column = val
                .get("column")
                .and_then(|v| v.as_str())
                .unwrap_or("todo");
            if !column.eq_ignore_ascii_case("done") {
                let fname = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("card.json");
                let card_id = val
                    .get("card_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(fname);
                let title = val
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("未命名卡片");
                findings.push(PreflightFinding {
                    severity: "warning".to_string(),
                    rule: "UNVERIFIED_BOARD_CARDS".to_string(),
                    file: format!("board/{fname}"),
                    line: None,
                    message: format!("看板任务 {card_id} 尚未完成验收（当前列：{column}）：{title}。"),
                });
            }
        }
    }
}

fn copy_dir_recursive_no_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let Ok(entries) = fs::read_dir(src) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive_no_symlinks(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn backup_prior_release_bundle(
    project_root: &Path,
    release_dir: &Path,
    prior_archive: &Path,
    clean_ver: &str,
) -> Result<PathBuf, String> {
    let backups_root = project_root.join(".wpmmcc-dev/artifacts/release-backups");
    fs::create_dir_all(&backups_root).map_err(|e| e.to_string())?;

    let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
    let mut backup_dir = backups_root.join(format!("v{clean_ver}-{ts}"));
    let mut suffix = 1u32;
    while backup_dir.exists() {
        backup_dir = backups_root.join(format!("v{clean_ver}-{ts}-{suffix}"));
        suffix += 1;
    }
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;

    let prior_manifest: Option<serde_json::Value> =
        fs::read_to_string(release_dir.join("release-manifest.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok());

    copy_dir_recursive_no_symlinks(release_dir, &backup_dir.join("bundle"))?;

    let mut archive_size = 0u64;
    let mut archive_sha256 = None;
    let mut copied_archive_name = None;
    if prior_archive.is_file() && !is_symlink_path(prior_archive) {
        if let Ok((sha, sz)) = sha256_file_streaming(prior_archive) {
            archive_size = sz;
            archive_sha256 = Some(sha);
        }
        if let Some(fname) = prior_archive.file_name().and_then(|s| s.to_str()) {
            fs::copy(prior_archive, backup_dir.join(fname)).map_err(|e| e.to_string())?;
            copied_archive_name = Some(fname.to_string());
        }
    }

    let record = serde_json::json!({
        "schema_version": "1.0",
        "version": clean_ver,
        "backed_up_at": Utc::now().to_rfc3339(),
        "prior_archive_name": copied_archive_name,
        "prior_archive_bytes": archive_size,
        "prior_archive_sha256": archive_sha256,
        "prior_manifest": prior_manifest,
    });
    let payload = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())? + "\n";
    fs::write(backup_dir.join("backup-manifest.json"), payload).map_err(|e| e.to_string())?;

    // Prune older backup directories, retaining only the latest MAX_RELEASE_BACKUPS.
    if let Ok(entries) = fs::read_dir(&backups_root) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                (ft.is_dir() && !ft.is_symlink()).then_some(e.path())
            })
            .collect();
        dirs.sort_by_key(|p| {
            let mtime = fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            (mtime, name)
        });
        if dirs.len() > MAX_RELEASE_BACKUPS {
            for old in &dirs[..dirs.len() - MAX_RELEASE_BACKUPS] {
                let _ = fs::remove_dir_all(old);
            }
        }
    }

    Ok(backup_dir)
}

fn copy_clean_app_tree(
    root: &Path,
    dir: &Path,
    out_app: &Path,
    excluded_rel_files: &BTreeSet<String>,
) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if should_skip_dir(root, dir, &name) {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            fs::create_dir_all(out_app.join(rel)).map_err(|e| e.to_string())?;
            copy_clean_app_tree(root, &path, out_app, excluded_rel_files)?;
        } else if ft.is_file() {
            if SKIP_APP_FILES.contains(&name.as_str())
                || name == ".env"
                || (name.starts_with(".env.") && !name.ends_with(".example"))
            {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if excluded_rel_files.contains(&rel_posix) {
                continue;
            }
            fs::copy(&path, out_app.join(rel)).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Advisory note describing an `external: true` Compose volume or network preserved untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeExternalResourceNote {
    pub kind: String,
    pub key: String,
    pub external_name: String,
}

/// Offline supply-closure record for a Compose `secrets.<key>.file` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeSecretFileEntry {
    pub key: String,
    pub safe_name: String,
    pub source_rel: String,
}

struct DeploymentPlan {
    runtime_kind: &'static str,
    dockerfile: Option<String>,
    extra_deploy_files: Vec<(&'static str, String)>,
    compose_prod: String,
    health_check_path: &'static str,
    include_dist_dir: bool,
    explicit_assets: Vec<String>,
    excluded_secret_files: BTreeSet<String>,
    secret_files: Vec<ComposeSecretFileEntry>,
    external_shared_resources: Vec<ComposeExternalResourceNote>,
    extra_advisory_warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct RequiredEnvVar {
    key: String,
    default_value: Option<String>,
    secret: bool,
}

fn compose_defines_service(raw: &str, service_name: &str) -> bool {
    let target = format!("{service_name}:");
    let mut in_services = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            in_services = trimmed == "services:";
        } else if in_services && indent == 2 && trimmed == target {
            return true;
        }
    }
    false
}

fn extract_compose_env_default(raw: &str, var_name: &str, fallback: &str) -> String {
    let needle = format!("${{{var_name}:-");
    if let Some(start) = raw.find(&needle) {
        let rest = &raw[start + needle.len()..];
        if let Some(end) = rest.find('}') {
            let val = rest[..end].trim();
            if !val.is_empty() && !val.contains("${") {
                return val.to_string();
            }
        }
    }
    fallback.to_string()
}

fn extract_compose_password_var(raw: &str) -> String {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("POSTGRES_PASSWORD:")
            && let Some(start) = trimmed.find("${")
        {
            let rest = &trimmed[start + 2..];
            let var: String = rest
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if !var.is_empty() {
                return var;
            }
        }
    }
    "PG_PASS".to_string()
}

fn find_monorepo_python_api_entry(project_root: &Path) -> Result<Option<String>, String> {
    for candidate in [
        "services/api/server.py",
        "services/api/store_api.py",
        "services/api/main.py",
        "services/api/app.py",
    ] {
        ensure_no_symlink_components_and_contained(project_root, candidate, false)?;
        if project_root.join(candidate).is_file() {
            return Ok(Some(candidate.to_string()));
        }
    }
    ensure_no_symlink_components_and_contained(project_root, "services/api", false)?;
    if let Ok(entries) = fs::read_dir(project_root.join("services/api")) {
        let mut py_files: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if !ft.is_file() || ft.is_symlink() {
                    return None;
                }
                let name = e.file_name().to_string_lossy().to_string();
                name.ends_with(".py").then(|| format!("services/api/{name}"))
            })
            .collect();
        py_files.sort();
        if let Some(first) = py_files.into_iter().next() {
            return Ok(Some(first));
        }
    }
    Ok(None)
}

enum MonorepoApiStack {
    Python,
    Node,
    Go,
}

fn detect_monorepo_api_stack(project_root: &Path) -> Result<MonorepoApiStack, String> {
    ensure_no_symlink_components_and_contained(project_root, "services/api", false)?;
    for rel in [
        "services/api/pyproject.toml",
        "services/api/requirements.txt",
        "services/api/package.json",
        "services/api/go.mod",
    ] {
        ensure_no_symlink_components_and_contained(project_root, rel, false)?;
    }
    let api_dir = project_root.join("services/api");
    let has_py_manifest =
        api_dir.join("pyproject.toml").is_file() || api_dir.join("requirements.txt").is_file();
    if has_py_manifest {
        return Ok(MonorepoApiStack::Python);
    }
    if api_dir.join("package.json").is_file() {
        return Ok(MonorepoApiStack::Node);
    }
    if api_dir.join("go.mod").is_file() {
        return Ok(MonorepoApiStack::Go);
    }
    if find_monorepo_python_api_entry(project_root)?.is_some() {
        return Ok(MonorepoApiStack::Python);
    }
    Err(
        "Monorepo services/api 未检测到受支持的语言依赖或启动入口（package.json / pyproject.toml / requirements.txt / go.mod），请补充后再打包"
            .to_string(),
    )
}

fn build_monorepo_fullstack_plan(
    project_root: &Path,
    project: &WpmmccProject,
    clean_ver: &str,
    existing_compose: &str,
    web_subdir: &str,
) -> Result<DeploymentPlan, String> {
    let stack = detect_monorepo_api_stack(project_root)?;
    let ns = effective_deploy_slug(project);
    let declared_runtimes = extract_workspace_runtimes(project_root);

    let (api_dockerfile, api_healthcheck) = match stack {
        MonorepoApiStack::Python => {
            let python_ver = declared_runtimes
                .get("python")
                .map(String::as_str)
                .unwrap_or("3.12");
            let api_entry = find_monorepo_python_api_entry(project_root)?
                .unwrap_or_else(|| "services/api/server.py".to_string());
            let root_req = project_root.join("requirements.txt").is_file();
            let api_req = project_root.join("services/api/requirements.txt").is_file();
            let root_pyproj = project_root.join("pyproject.toml").is_file();
            let api_pyproj = project_root.join("services/api/pyproject.toml").is_file();

            let deps_text = format!(
                "{}\n{}\n{}\n{}",
                fs::read_to_string(project_root.join("requirements.txt")).unwrap_or_default(),
                fs::read_to_string(project_root.join("services/api/requirements.txt"))
                    .unwrap_or_default(),
                fs::read_to_string(project_root.join("pyproject.toml")).unwrap_or_default(),
                fs::read_to_string(project_root.join("services/api/pyproject.toml"))
                    .unwrap_or_default(),
            )
            .to_ascii_lowercase();
            let is_asgi = deps_text.contains("fastapi") || deps_text.contains("uvicorn");

            let install_step = if root_req {
                "RUN pip install --no-cache-dir -r requirements.txt\n"
            } else if api_req {
                "RUN pip install --no-cache-dir -r services/api/requirements.txt\n"
            } else if root_pyproj {
                "RUN pip install --no-cache-dir .\n"
            } else if api_pyproj {
                "RUN pip install --no-cache-dir ./services/api\n"
            } else {
                ""
            };

            let api_cmd = if is_asgi {
                let asgi_target = derive_asgi_target(project_root, Some(api_entry.as_str()));
                format!(
                    "CMD [\"sh\", \"-c\", \"uvicorn {asgi_target} --host 0.0.0.0 --port ${{PORT:-8080}}\"]"
                )
            } else {
                format!("CMD [\"python3\", {api_entry:?}]")
            };

            let df = format!(
                "# Generated by wpmmcc-dev (monorepo-api-python / {profile})\nFROM python:{python_ver}-slim\nARG PIP_INDEX_URL\n{apt_step}WORKDIR /app\nCOPY app/ /app/\n{install_step}RUN useradd -r -u 10001 -m appuser && chown -R appuser:appuser /app\nENV PYTHONUNBUFFERED=1\nENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\n{api_cmd}\n",
                profile = project.profile.as_str(),
                apt_step = optional_debian_apt_mirror_step(),
            );
            let hc = r#"["CMD-SHELL", "python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)\""]"#;
            (df, hc)
        }
        MonorepoApiStack::Node => {
            let api_dir = project_root.join("services/api");
            let pkg_path = api_dir.join("package.json");
            let pkg: serde_json::Value = fs::read_to_string(&pkg_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| serde_json::json!({}));
            render_js_dockerfile_and_healthcheck(
                project_root,
                &api_dir,
                "app/services/api/",
                &pkg,
                &declared_runtimes,
                "20",
                "monorepo-api-node",
                project.profile.as_str(),
                "/health",
                true,
                false,
            )
        }
        MonorepoApiStack::Go => {
            let build_pkg = if project_root.join("services/api/cmd/api/main.go").is_file() {
                "./cmd/api"
            } else if project_root.join("services/api/cmd/server/main.go").is_file() {
                "./cmd/server"
            } else {
                "."
            };
            let df = format!(
                "# Generated by wpmmcc-dev (monorepo-api-go / {profile})\nFROM golang:1.22-alpine AS builder\nARG GOPROXY\n{alpine_step}WORKDIR /src\nCOPY app/services/api/ /src/\nRUN go mod download && CGO_ENABLED=0 GOOS=linux go build -o /out/api {build_pkg}\n\nFROM alpine:3.20\n{alpine_step}WORKDIR /app\nRUN adduser -D -u 10001 appuser\nCOPY --from=builder /out/api /usr/local/bin/api\nRUN chown -R appuser:appuser /app\nENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\nCMD [\"/usr/local/bin/api\"]\n",
                profile = project.profile.as_str(),
                alpine_step = optional_alpine_apk_mirror_step(),
            );
            let hc = r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:${PORT:-8080}/health >/dev/null 2>&1 || exit 1"]"#;
            (df, hc)
        }
    };

    let nginx_conf = render_fullstack_nginx_conf();
    let web_dockerfile = render_nginx_dockerfile(
        "monorepo-web-nginx",
        project.profile.as_str(),
        &format!("app/{web_subdir}/"),
    );

    let pg_db_default = extract_compose_env_default(existing_compose, "POSTGRES_DB", "app_main");
    let pg_user_default =
        extract_compose_env_default(existing_compose, "POSTGRES_USER", "app_user");
    let pg_pass_var = extract_compose_password_var(existing_compose);

    let compose = format!(
        "name: {ns}\nservices:\n  postgres:\n    image: docker.io/library/postgres:16-alpine\n    restart: unless-stopped\n    environment:\n      POSTGRES_DB: ${{POSTGRES_DB:-{pg_db_default}}}\n      POSTGRES_USER: ${{POSTGRES_USER:-{pg_user_default}}}\n      POSTGRES_PASSWORD: ${{{pg_pass_var}:?configure {pg_pass_var} in .env}}\n    volumes:\n      - postgres_data:/var/lib/postgresql/data\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready -U ${{POSTGRES_USER:-{pg_user_default}}} -d ${{POSTGRES_DB:-{pg_db_default}}}\"]\n      interval: 5s\n      timeout: 3s\n      retries: 8\n  api:\n    image: {ns}-api:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile.api\n    restart: unless-stopped\n    depends_on:\n      postgres:\n        condition: service_healthy\n    environment:\n      HOST: \"0.0.0.0\"\n      BIND_HOST: \"0.0.0.0\"\n      PORT: \"8080\"\n      DATABASE_URL: \"postgresql://${{POSTGRES_USER:-{pg_user_default}}}:${{{pg_pass_var}:?configure {pg_pass_var} in .env}}@postgres:5432/${{POSTGRES_DB:-{pg_db_default}}}\"\n    expose:\n      - \"8080\"\n    healthcheck:\n      test: {api_healthcheck}\n      interval: 30s\n      timeout: 5s\n      retries: 3\n  web:\n    image: {ns}-web:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile.web\n    restart: unless-stopped\n    ports:\n      - \"${{APP_PORT:-8080}}:8080\"\n    depends_on:\n      api:\n        condition: service_healthy\n    healthcheck:\n      test: [\"CMD-SHELL\", \"wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1\"]\n      interval: 30s\n      timeout: 5s\n      retries: 3\nvolumes:\n  postgres_data:\n"
    );

    Ok(DeploymentPlan {
        runtime_kind: "monorepo-fullstack",
        dockerfile: None,
        extra_deploy_files: vec![
            ("Dockerfile.api", api_dockerfile),
            ("Dockerfile.web", web_dockerfile),
            ("nginx.conf", nginx_conf),
        ],
        compose_prod: compose,
        health_check_path: "/health",
        include_dist_dir: false,
        explicit_assets: Vec::new(),
        excluded_secret_files: BTreeSet::new(),
        secret_files: Vec::new(),
        external_shared_resources: Vec::new(),
        extra_advisory_warnings: Vec::new(),
    })
}

fn detect_deployment_plan(
    project_root: &Path,
    project: &WpmmccProject,
    clean_ver: &str,
) -> Result<DeploymentPlan, String> {
    validate_delivery_entrypoints(project_root)?;
    let compose_ns = effective_deploy_slug(project);

    // 1. Existing `deploy/docker-compose.yml` -> upgrade monorepo DB-only compose into full Web+API+Postgres
    //    production bundle (N-13 / R4-04), or adapt project name, build contexts, image tags, and relative mounts.
    ensure_no_symlink_components_and_contained(project_root, "deploy/docker-compose.yml", false)?;
    let deploy_compose = project_root.join("deploy/docker-compose.yml");
    if deploy_compose.is_file() {
        let compose_raw = fs::read_to_string(&deploy_compose).map_err(|e| e.to_string())?;
        ensure_no_symlink_components_and_contained(project_root, "apps/web", false)?;
        ensure_no_symlink_components_and_contained(project_root, "apps/portal", false)?;
        ensure_no_symlink_components_and_contained(project_root, "services/api", false)?;
        let monorepo_web_dir = if project_root.join("apps/web").is_dir() {
            Some("apps/web")
        } else if project_root.join("apps/portal").is_dir() {
            Some("apps/portal")
        } else {
            None
        };
        if let Some(web_dir) = monorepo_web_dir
            && project_root.join("services/api").is_dir()
            && !compose_defines_service(&compose_raw, "web")
            && !compose_defines_service(&compose_raw, "api")
        {
            return build_monorepo_fullstack_plan(
                project_root,
                project,
                clean_ver,
                &compose_raw,
                web_dir,
            );
        }

        let adapted =
            adapt_deploy_compose_for_prod(&compose_raw, project_root, &compose_ns, clean_ver)?;
        let existing_df = read_existing_dockerfile(project_root)?;
        return Ok(DeploymentPlan {
            runtime_kind: "existing-compose",
            dockerfile: existing_df,
            extra_deploy_files: Vec::new(),
            compose_prod: adapted.compose_prod,
            health_check_path: "/",
            include_dist_dir: false,
            explicit_assets: adapted.explicit_assets,
            excluded_secret_files: adapted.excluded_secret_files,
            secret_files: adapted.secret_files,
            external_shared_resources: adapted.external_shared_resources,
            extra_advisory_warnings: adapted.advisory_warnings,
        });
    }

    // 2. Root `docker-compose.yml` / `compose.yml` / `compose.yaml` -> adapt for prod.
    for candidate in ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"] {
        ensure_no_symlink_components_and_contained(project_root, candidate, false)?;
        let path = project_root.join(candidate);
        if path.is_file() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let adapted =
                adapt_root_compose_for_prod(&raw, project_root, &compose_ns, clean_ver)?;
            let existing_df = read_existing_dockerfile(project_root)?;
            return Ok(DeploymentPlan {
                runtime_kind: "root-compose",
                dockerfile: existing_df,
                extra_deploy_files: Vec::new(),
                compose_prod: adapted.compose_prod,
                health_check_path: "/",
                include_dist_dir: false,
                explicit_assets: adapted.explicit_assets,
                excluded_secret_files: adapted.excluded_secret_files,
                secret_files: adapted.secret_files,
                external_shared_resources: adapted.external_shared_resources,
                extra_advisory_warnings: adapted.advisory_warnings,
            });
        }
    }

    // 3. Project provides its own `Dockerfile` / `deploy/Dockerfile`.
    if let Some(df) = read_existing_dockerfile(project_root)? {
        let compose = render_compose_prod(
            project,
            clean_ver,
            "../app",
            "../deploy/Dockerfile",
            8080,
            r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:${APP_PORT:-8080}/health >/dev/null 2>&1 || wget -qO- http://127.0.0.1:${APP_PORT:-8080}/ >/dev/null 2>&1 || curl -fsS http://127.0.0.1:${APP_PORT:-8080}/ >/dev/null 2>&1 || exit 1"]"#,
        );
        return Ok(DeploymentPlan {
            runtime_kind: "custom-dockerfile",
            dockerfile: Some(df),
            extra_deploy_files: Vec::new(),
            compose_prod: compose,
            health_check_path: "/health",
            include_dist_dir: false,
            explicit_assets: Vec::new(),
            excluded_secret_files: BTreeSet::new(),
            secret_files: Vec::new(),
            external_shared_resources: Vec::new(),
            extra_advisory_warnings: Vec::new(),
        });
    }

    let declared_runtimes = extract_workspace_runtimes(project_root);

    // 4. Node.js / Next.js / Astro / Express / Strapi / Fullstack (`package.json`).
    for subdir in ["", "web", "apps/web"] {
        let pkg_rel = if subdir.is_empty() {
            "package.json".to_string()
        } else {
            format!("{subdir}/package.json")
        };
        ensure_no_symlink_components_and_contained(project_root, &pkg_rel, false)?;
        let pkg_path = project_root.join(&pkg_rel);
        if pkg_path.is_file() {
            return Ok(build_node_plan(
                project_root,
                project,
                clean_ver,
                &pkg_path,
                subdir,
                &declared_runtimes,
            ));
        }
    }

    // 5. Python / FastAPI / HTTP service / Script (`pyproject.toml`, `requirements.txt`, or recognized `.py`).
    if let Some(plan) = detect_python_plan(project_root, project, clean_ver, &declared_runtimes)? {
        return Ok(plan);
    }

    // 6. Rust binary (`Cargo.toml`).
    ensure_no_symlink_components_and_contained(project_root, "Cargo.toml", false)?;
    let cargo_toml = project_root.join("Cargo.toml");
    if cargo_toml.is_file() {
        return Ok(build_rust_plan(project, clean_ver, &cargo_toml));
    }

    // 7. Static HTML / Web (`index.html`, `public/index.html`, `web/index.html`, `dist/index.html`, etc.).
    for static_sub in ["", "public", "web", "dist", "apps/web", "apps/portal"] {
        let index_rel = if static_sub.is_empty() {
            "index.html".to_string()
        } else {
            format!("{static_sub}/index.html")
        };
        ensure_no_symlink_components_and_contained(project_root, &index_rel, false)?;
        let index_path = project_root.join(&index_rel);
        if index_path.is_file() {
            return Ok(build_static_nginx_plan(project, clean_ver, static_sub));
        }
    }

    // 8. Honest rejection: NEVER fabricate fake `echo ... running` or `CMD true` bundles!
    Err(
        "项目缺少可执行的生产入口或部署声明（未找到 Dockerfile、docker-compose.yml、package.json、pyproject.toml/requirements.txt/main.py 或 index.html），请先补全应用入口或 deploy/docker-compose.yml 后再生成交付包"
            .to_string(),
    )
}

fn read_existing_dockerfile(project_root: &Path) -> Result<Option<String>, String> {
    for rel in ["deploy/Dockerfile", "Dockerfile"] {
        ensure_no_symlink_components_and_contained(project_root, rel, false)?;
        let p = project_root.join(rel);
        if p.is_file()
            && let Ok(raw) = fs::read_to_string(&p)
            && !raw.trim().is_empty()
        {
            return Ok(Some(raw));
        }
    }
    Ok(None)
}

fn should_rewrite_bind_subpath(project_root: &Path, subpath: &str) -> bool {
    let clean = subpath.trim();
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.starts_with("app/")
        || clean == "app"
        || clean.starts_with("deploy/")
        || clean == "deploy"
        || clean.starts_with(".env")
        || clean.contains("..")
    {
        return false;
    }
    project_root.join(clean).exists()
}

fn normalize_image_service_component(raw_svc_name: &str) -> String {
    let unquoted = raw_svc_name.trim().trim_matches('"').trim_matches('\'');
    let cleaned: String = unquoted
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(*c, '.' | '_' | '-'))
        .collect();
    let trimmed = cleaned.trim_matches(|c| matches!(c, '.' | '_' | '-'));
    if trimmed.is_empty() {
        "service".to_string()
    } else {
        trimmed.to_string()
    }
}

fn short_hash_u16(input: &str) -> u16 {
    let digest = Sha256::digest(input.as_bytes());
    u16::from_be_bytes([digest[0], digest[1]])
}

fn allocate_unique_image_service_name(
    raw_svc_name: &str,
    seen_normalized: &mut BTreeSet<String>,
) -> String {
    let norm = normalize_image_service_component(raw_svc_name);
    if seen_normalized.insert(norm.clone()) {
        return norm;
    }
    let base_hash = short_hash_u16(raw_svc_name);
    let mut candidate = format!("{norm}-{base_hash:04x}");
    let mut attempt = 1u16;
    while !seen_normalized.insert(candidate.clone()) {
        let rehash = short_hash_u16(&format!("{raw_svc_name}#{attempt}"));
        candidate = format!("{norm}-{rehash:04x}");
        attempt = attempt.wrapping_add(1);
    }
    candidate
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum YamlQuote {
    Plain,
    Single,
    Double,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct YamlScalar {
    value: String,
    quote: YamlQuote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum YamlValue {
    Mapping(Vec<(String, YamlValue)>),
    Sequence(Vec<YamlValue>),
    Scalar(YamlScalar),
}

impl YamlValue {
    fn plain(s: impl Into<String>) -> Self {
        Self::Scalar(YamlScalar {
            value: s.into(),
            quote: YamlQuote::Plain,
        })
    }
}

fn compose_http_healthcheck_lines(content: &str, local_url_re: &Regex) -> BTreeSet<u32> {
    let mut exempt = BTreeSet::new();
    let mut parents = Vec::<(usize, String)>::new();
    for (idx, raw) in content.lines().enumerate() {
        let line = strip_yaml_comment(raw).trim_end();
        if line.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        while parents.last().is_some_and(|(depth, _)| *depth >= indent) {
            parents.pop();
        }
        let Some((key, rhs)) = split_yaml_key_val(line) else {
            continue;
        };
        if key == "test"
            && parents.len() == 3
            && parents[0].1 == "services"
            && parents[2].1 == "healthcheck"
            && let Ok(args) = serde_json::from_str::<Vec<String>>(rhs)
            && let [mode, executable, rest @ ..] = args.as_slice()
            && mode == "CMD"
            && matches!(executable.as_str(), "curl" | "wget")
            && rest.iter().all(|arg| {
                local_url_re.find(arg).is_none_or(|m| {
                    m.start() == 0 && (m.end() == arg.len() || arg[m.end()..].starts_with('/'))
                })
            })
        {
            exempt.insert((idx + 1) as u32);
        }
        parents.push((indent, key));
    }
    exempt
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
        } else if b == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_yaml_quoted_scalar(raw: &str) -> Result<YamlScalar, String> {
    let trimmed = raw.trim();
    if let Some(after) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after.chars().peekable();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '"' {
                closed = true;
                break;
            }
            if c == '\\' {
                let Some(esc) = chars.next() else {
                    return Err(format!("Compose YAML 双引号字符串转义未闭合: `{trimmed}`"));
                };
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '/' => out.push('/'),
                    '0' => out.push('\0'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else {
                out.push(c);
            }
        }
        if !closed || !chars.collect::<String>().trim().is_empty() {
            return Err(format!("Compose YAML 双引号字符串格式非法: `{trimmed}`"));
        }
        return Ok(YamlScalar {
            value: out,
            quote: YamlQuote::Double,
        });
    }
    if let Some(after) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = after.chars().peekable();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    closed = true;
                    break;
                }
            } else {
                out.push(c);
            }
        }
        if !closed || !chars.collect::<String>().trim().is_empty() {
            return Err(format!("Compose YAML 单引号字符串格式非法: `{trimmed}`"));
        }
        return Ok(YamlScalar {
            value: out,
            quote: YamlQuote::Single,
        });
    }
    if trimmed.starts_with('&') || trimmed.starts_with('*') {
        return Err(format!(
            "暂不支持在 docker-compose.yml 中使用 YAML 锚点/别名 `{trimmed}`，请展开后再导出"
        ));
    }
    Ok(YamlScalar {
        value: trimmed.to_string(),
        quote: YamlQuote::Plain,
    })
}

fn split_yaml_key_val(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let quote_char = trimmed.chars().next()?;
        let mut i = 1usize;
        let bytes = trimmed.as_bytes();
        while i < bytes.len() {
            if quote_char == '"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == quote_char as u8 {
                if quote_char == '\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                let key_token = &trimmed[..=i];
                let rest = trimmed[i + 1..].trim_start();
                let after_colon = rest.strip_prefix(':')?;
                if after_colon.is_empty()
                    || after_colon.starts_with(' ')
                    || after_colon.starts_with('\t')
                {
                    let parsed = parse_yaml_quoted_scalar(key_token).ok()?;
                    return Some((parsed.value, after_colon.trim()));
                }
                return None;
            }
            i += 1;
        }
        return None;
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let at_end = i + 1 == bytes.len();
            let followed_ws = !at_end && (bytes[i + 1] == b' ' || bytes[i + 1] == b'\t');
            if at_end || followed_ws {
                let key = trimmed[..i].trim().to_string();
                if key.is_empty() {
                    return None;
                }
                let val = trimmed[i + 1..].trim();
                return Some((key, val));
            }
        }
        i += 1;
    }
    None
}

fn flow_balance_delta(text: &str) -> i32 {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut interp_depth = 0i32;
    let mut delta = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            interp_depth += 1;
            i += 2;
            continue;
        } else if b == b'}' && interp_depth > 0 {
            interp_depth -= 1;
        } else if interp_depth == 0 {
            if matches!(b, b'{' | b'[') {
                delta += 1;
            } else if matches!(b, b'}' | b']') {
                delta -= 1;
            }
        }
        i += 1;
    }
    delta
}

fn parse_yaml_flow(raw: &str) -> Result<(YamlValue, &str), String> {
    let s = raw.trim_start();
    if let Some(after_open) = s.strip_prefix('{') {
        let mut rest = after_open.trim_start();
        let mut entries = Vec::new();
        if let Some(after_close) = rest.strip_prefix('}') {
            return Ok((YamlValue::Mapping(entries), after_close));
        }
        loop {
            rest = rest.trim_start();
            if let Some(after_close) = rest.strip_prefix('}') {
                return Ok((YamlValue::Mapping(entries), after_close));
            }
            let (key, after_key) = parse_flow_key(rest)?;
            if key == "<<" {
                return Err(
                    "暂不支持在 docker-compose.yml 中使用 YAML 合并键 `<<:`，请展开后再导出"
                        .to_string(),
                );
            }
            let after_colon = after_key
                .trim_start()
                .strip_prefix(':')
                .ok_or_else(|| format!("Compose YAML flow mapping 缺少 `:`: `{rest}`"))?
                .trim_start();
            let (val, after_val) = parse_yaml_flow(after_colon)?;
            entries.push((key, val));
            rest = after_val.trim_start();
            if let Some(after_comma) = rest.strip_prefix(',') {
                rest = after_comma;
            } else if let Some(after_close) = rest.strip_prefix('}') {
                return Ok((YamlValue::Mapping(entries), after_close));
            } else {
                return Err(format!("Compose YAML flow mapping 缺少 `,` 或 `}}`: `{rest}`"));
            }
        }
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let mut rest = after_open.trim_start();
        let mut items = Vec::new();
        if let Some(after_close) = rest.strip_prefix(']') {
            return Ok((YamlValue::Sequence(items), after_close));
        }
        loop {
            rest = rest.trim_start();
            if let Some(after_close) = rest.strip_prefix(']') {
                return Ok((YamlValue::Sequence(items), after_close));
            }
            let (val, after_val) = parse_yaml_flow(rest)?;
            items.push(val);
            rest = after_val.trim_start();
            if let Some(after_comma) = rest.strip_prefix(',') {
                rest = after_comma;
            } else if let Some(after_close) = rest.strip_prefix(']') {
                return Ok((YamlValue::Sequence(items), after_close));
            } else {
                return Err(format!("Compose YAML flow sequence 缺少 `,` 或 `]`: `{rest}`"));
            }
        }
    }
    if s.starts_with('"') {
        let bytes = s.as_bytes();
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                let scalar = parse_yaml_quoted_scalar(&s[..=i])?;
                return Ok((YamlValue::Scalar(scalar), &s[i + 1..]));
            }
            i += 1;
        }
        return Err(format!("Compose YAML 未闭合双引号字符串: `{s}`"));
    }
    if s.starts_with('\'') {
        let bytes = s.as_bytes();
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                let scalar = parse_yaml_quoted_scalar(&s[..=i])?;
                return Ok((YamlValue::Scalar(scalar), &s[i + 1..]));
            }
            i += 1;
        }
        return Err(format!("Compose YAML 未闭合单引号字符串: `{s}`"));
    }
    // Plain flow scalar until `,`, `}`, `]` outside `${...}`
    let bytes = s.as_bytes();
    let mut interp_depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            interp_depth += 1;
            i += 2;
            continue;
        }
        if b == b'}' && interp_depth > 0 {
            interp_depth -= 1;
            i += 1;
            continue;
        }
        if interp_depth == 0 && matches!(b, b',' | b'}' | b']') {
            break;
        }
        i += 1;
    }
    let token = s[..i].trim();
    if token.starts_with('&') || token.starts_with('*') {
        return Err(format!(
            "暂不支持在 docker-compose.yml 中使用 YAML 锚点/别名 `{token}`，请展开后再导出"
        ));
    }
    Ok((
        YamlValue::Scalar(YamlScalar {
            value: token.to_string(),
            quote: YamlQuote::Plain,
        }),
        &s[i..],
    ))
}

fn parse_flow_key(s: &str) -> Result<(String, &str), String> {
    let trimmed = s.trim_start();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let (val, rest) = parse_yaml_flow(trimmed)?;
        match val {
            YamlValue::Scalar(sc) => Ok((sc.value, rest)),
            _ => Err(format!("Compose YAML flow key 非法: `{trimmed}`")),
        }
    } else {
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b':' {
                let key = trimmed[..i].trim();
                if key.is_empty() {
                    return Err(format!("Compose YAML flow key 为空: `{trimmed}`"));
                }
                return Ok((key.to_string(), &trimmed[i..]));
            }
            i += 1;
        }
        Err(format!("Compose YAML flow key 缺少 `:`: `{trimmed}`"))
    }
}

struct RawYamlLine {
    raw: String,
    line_no: usize,
}

struct ParsedYamlLine {
    indent: usize,
    content: String,
    line_no: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockScalarStyle {
    Literal,
    Folded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockChomping {
    Clip,
    Strip,
    Keep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockScalarHeader {
    style: BlockScalarStyle,
    chomping: BlockChomping,
    explicit_indent: Option<usize>,
}

fn raw_yaml_lines(raw: &str) -> Vec<RawYamlLine> {
    let clean_raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    clean_raw
        .lines()
        .enumerate()
        .map(|(idx, line)| RawYamlLine {
            raw: line.strip_suffix('\r').unwrap_or(line).to_string(),
            line_no: idx + 1,
        })
        .collect()
}

fn peek_yaml_line(
    raw_lines: &[RawYamlLine],
    idx: &mut usize,
) -> Result<Option<ParsedYamlLine>, String> {
    while *idx < raw_lines.len() {
        let line_no = raw_lines[*idx].line_no;
        let line = raw_lines[*idx].raw.as_str();
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            *idx += 1;
            continue;
        }
        let leading_ws = stripped.len() - stripped.trim_start().len();
        if stripped[..leading_ws].contains('\t') {
            return Err(format!(
                "Compose YAML 第 {line_no} 行缩进包含 Tab 字符，请改用空格缩进"
            ));
        }
        if leading_ws == 0 && (trimmed == "---" || trimmed == "...") {
            *idx += 1;
            continue;
        }
        return Ok(Some(ParsedYamlLine {
            indent: leading_ws,
            content: trimmed.to_string(),
            line_no,
        }));
    }
    Ok(None)
}

fn parse_block_scalar_header(rhs: &str) -> Result<Option<BlockScalarHeader>, String> {
    let trimmed = rhs.trim();
    let (style, rest) = if let Some(r) = trimmed.strip_prefix('|') {
        (BlockScalarStyle::Literal, r)
    } else if let Some(r) = trimmed.strip_prefix('>') {
        (BlockScalarStyle::Folded, r)
    } else {
        return Ok(None);
    };

    let mut chomping: Option<BlockChomping> = None;
    let mut explicit_indent: Option<usize> = None;
    for ch in rest.chars() {
        match ch {
            '-' if chomping.is_none() => chomping = Some(BlockChomping::Strip),
            '+' if chomping.is_none() => chomping = Some(BlockChomping::Keep),
            '1'..='9' if explicit_indent.is_none() => {
                explicit_indent = Some((ch as u8 - b'0') as usize);
            }
            _ => {
                return Err(format!("Compose YAML 块标量头格式非法: `{trimmed}`"));
            }
        }
    }

    Ok(Some(BlockScalarHeader {
        style,
        chomping: chomping.unwrap_or(BlockChomping::Clip),
        explicit_indent,
    }))
}

fn count_leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}

fn is_all_spaces(s: &str) -> bool {
    s.bytes().all(|b| b == b' ')
}

fn parse_block_scalar(
    raw_lines: &[RawYamlLine],
    idx: &mut usize,
    header: BlockScalarHeader,
    parent_indent: usize,
) -> Result<YamlScalar, String> {
    enum BlockLine<'a> {
        Empty,
        Content(&'a str),
    }

    let block_indent: Option<usize> = if let Some(m) = header.explicit_indent {
        Some(parent_indent + m)
    } else {
        let mut scan = *idx;
        let mut max_blank_spaces = 0usize;
        let mut detected = None;
        while scan < raw_lines.len() {
            let line = raw_lines[scan].raw.as_str();
            let spaces = count_leading_spaces(line);
            if is_all_spaces(line) {
                if spaces > max_blank_spaces {
                    max_blank_spaces = spaces;
                }
                scan += 1;
                continue;
            }
            if spaces > parent_indent {
                if max_blank_spaces > spaces {
                    return Err(format!(
                        "Compose YAML 第 {} 行块标量前导空行缩进（{}）超过内容缩进（{}）",
                        raw_lines[scan].line_no, max_blank_spaces, spaces
                    ));
                }
                detected = Some(spaces);
            }
            break;
        }
        detected
    };

    let Some(bi) = block_indent else {
        let mut empty_count = 0usize;
        while *idx < raw_lines.len() && is_all_spaces(&raw_lines[*idx].raw) {
            empty_count += 1;
            *idx += 1;
        }
        let value = match header.chomping {
            BlockChomping::Keep => "\n".repeat(empty_count),
            BlockChomping::Clip | BlockChomping::Strip => String::new(),
        };
        return Ok(YamlScalar {
            value,
            quote: YamlQuote::Block,
        });
    };

    let mut collected: Vec<BlockLine<'_>> = Vec::new();
    while *idx < raw_lines.len() {
        let raw = raw_lines[*idx].raw.as_str();
        let spaces = count_leading_spaces(raw);
        if is_all_spaces(raw) {
            if spaces > bi {
                collected.push(BlockLine::Content(&raw[bi..]));
            } else {
                collected.push(BlockLine::Empty);
            }
            *idx += 1;
            continue;
        }
        if spaces <= parent_indent {
            break;
        }
        if spaces < bi {
            return Err(format!(
                "Compose YAML 第 {} 行块标量缩进不足（期望至少 {} 空格，实际 {} 空格）",
                raw_lines[*idx].line_no, bi, spaces
            ));
        }
        collected.push(BlockLine::Content(&raw[bi..]));
        *idx += 1;
    }

    let trailing_empty = collected
        .iter()
        .rev()
        .take_while(|l| matches!(l, BlockLine::Empty))
        .count();
    let body = &collected[..collected.len() - trailing_empty];

    if body.is_empty() {
        let value = match header.chomping {
            BlockChomping::Keep => "\n".repeat(trailing_empty),
            BlockChomping::Clip | BlockChomping::Strip => String::new(),
        };
        return Ok(YamlScalar {
            value,
            quote: YamlQuote::Block,
        });
    }

    let mut out = String::new();
    match header.style {
        BlockScalarStyle::Literal => {
            for (i, line) in body.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                if let BlockLine::Content(s) = line {
                    out.push_str(s);
                }
            }
        }
        BlockScalarStyle::Folded => {
            let mut prev_more_indented: Option<bool> = None;
            let mut pending_empty = 0usize;
            for line in body {
                match line {
                    BlockLine::Empty => {
                        pending_empty += 1;
                    }
                    BlockLine::Content(s) => {
                        let cur_more = s.starts_with(' ') || s.starts_with('\t');
                        match prev_more_indented {
                            None => {
                                for _ in 0..pending_empty {
                                    out.push('\n');
                                }
                            }
                            Some(prev_more) => {
                                if !prev_more && !cur_more {
                                    if pending_empty == 0 {
                                        out.push(' ');
                                    } else {
                                        for _ in 0..pending_empty {
                                            out.push('\n');
                                        }
                                    }
                                } else {
                                    for _ in 0..(pending_empty + 1) {
                                        out.push('\n');
                                    }
                                }
                            }
                        }
                        out.push_str(s);
                        prev_more_indented = Some(cur_more);
                        pending_empty = 0;
                    }
                }
            }
        }
    }

    match header.chomping {
        BlockChomping::Strip => {}
        BlockChomping::Clip => out.push('\n'),
        BlockChomping::Keep => {
            out.push('\n');
            for _ in 0..trailing_empty {
                out.push('\n');
            }
        }
    }

    Ok(YamlScalar {
        value: out,
        quote: YamlQuote::Block,
    })
}

fn is_yaml_seq_dash(content: &str) -> bool {
    content == "-" || content.starts_with("- ")
}

fn collect_flow_text(
    raw_lines: &[RawYamlLine],
    idx: &mut usize,
    initial: &str,
) -> Result<String, String> {
    let mut buf = initial.to_string();
    let mut depth = flow_balance_delta(&buf);
    while depth > 0 {
        let Some(next) = peek_yaml_line(raw_lines, idx)? else {
            return Err(format!("Compose YAML flow 结构未闭合: `{buf}`"));
        };
        buf.push(' ');
        buf.push_str(&next.content);
        depth = flow_balance_delta(&buf);
        *idx += 1;
    }
    Ok(buf)
}

fn parse_inline_yaml_value(
    raw_lines: &[RawYamlLine],
    idx: &mut usize,
    rhs: &str,
    parent_indent: usize,
) -> Result<YamlValue, String> {
    let trimmed = rhs.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let full = collect_flow_text(raw_lines, idx, trimmed)?;
        let (val, rest) = parse_yaml_flow(&full)?;
        if !rest.trim().is_empty() {
            return Err(format!("Compose YAML flow 值后存在多余内容: `{rest}`"));
        }
        return Ok(val);
    }
    if let Some(header) = parse_block_scalar_header(trimmed)? {
        return Ok(YamlValue::Scalar(parse_block_scalar(
            raw_lines,
            idx,
            header,
            parent_indent,
        )?));
    }
    Ok(YamlValue::Scalar(parse_yaml_quoted_scalar(trimmed)?))
}

fn parse_yaml_block(raw_lines: &[RawYamlLine], idx: &mut usize) -> Result<YamlValue, String> {
    let Some(first) = peek_yaml_line(raw_lines, idx)? else {
        return Ok(YamlValue::Mapping(Vec::new()));
    };
    let base_indent = first.indent;
    if is_yaml_seq_dash(&first.content) {
        return parse_yaml_sequence(raw_lines, idx, base_indent);
    }
    parse_yaml_mapping(raw_lines, idx, base_indent)
}

fn parse_yaml_sequence(
    raw_lines: &[RawYamlLine],
    idx: &mut usize,
    base_indent: usize,
) -> Result<YamlValue, String> {
    let mut items = Vec::new();
    while let Some(line) = peek_yaml_line(raw_lines, idx)? {
        if line.indent < base_indent || !is_yaml_seq_dash(&line.content) {
            break;
        }
        if line.indent > base_indent {
            return Err(format!(
                "Compose YAML 第 {} 行序列缩进不一致: `{}`",
                line.line_no, line.content
            ));
        }
        let after_dash = line.content.strip_prefix('-').unwrap_or("").trim_start();
        let first_key_indent = line.indent + (line.content.len() - after_dash.len());
        *idx += 1;

        if after_dash.is_empty() {
            if let Some(next) = peek_yaml_line(raw_lines, idx)?
                && next.indent > base_indent
            {
                items.push(parse_yaml_block(raw_lines, idx)?);
            } else {
                items.push(YamlValue::plain(""));
            }
            continue;
        }
        if after_dash.starts_with('{') || after_dash.starts_with('[') {
            let full = collect_flow_text(raw_lines, idx, after_dash)?;
            let (val, rest) = parse_yaml_flow(&full)?;
            if !rest.trim().is_empty() {
                return Err(format!("Compose YAML flow 序列项后存在多余内容: `{rest}`"));
            }
            items.push(val);
            continue;
        }
        if let Some((first_key, first_rhs)) = split_yaml_key_val(after_dash) {
            if first_key == "<<" {
                return Err(
                    "暂不支持在 docker-compose.yml 中使用 YAML 合并键 `<<:`，请展开后再导出"
                        .to_string(),
                );
            }
            let mut entries = Vec::new();
            let first_val = if first_rhs.is_empty() {
                if let Some(next) = peek_yaml_line(raw_lines, idx)?
                    && (next.indent > first_key_indent
                        || (next.indent == first_key_indent && is_yaml_seq_dash(&next.content)))
                {
                    parse_yaml_block(raw_lines, idx)?
                } else {
                    YamlValue::plain("")
                }
            } else {
                parse_inline_yaml_value(raw_lines, idx, first_rhs, first_key_indent)?
            };
            entries.push((first_key, first_val));

            while let Some(next) = peek_yaml_line(raw_lines, idx)? {
                if next.indent <= base_indent || is_yaml_seq_dash(&next.content) {
                    break;
                }
                let entry_indent = next.indent;
                let Some((k, rhs)) = split_yaml_key_val(&next.content) else {
                    return Err(format!(
                        "Compose YAML 第 {} 行序列映射项语法非法: `{}`",
                        next.line_no, next.content
                    ));
                };
                if k == "<<" {
                    return Err(
                        "暂不支持在 docker-compose.yml 中使用 YAML 合并键 `<<:`，请展开后再导出"
                            .to_string(),
                    );
                }
                *idx += 1;
                let v = if rhs.is_empty() {
                    if let Some(after) = peek_yaml_line(raw_lines, idx)?
                        && (after.indent > entry_indent
                            || (after.indent == entry_indent && is_yaml_seq_dash(&after.content)))
                    {
                        parse_yaml_block(raw_lines, idx)?
                    } else {
                        YamlValue::plain("")
                    }
                } else {
                    parse_inline_yaml_value(raw_lines, idx, rhs, entry_indent)?
                };
                entries.push((k, v));
            }
            items.push(YamlValue::Mapping(entries));
            continue;
        }

        items.push(parse_inline_yaml_value(raw_lines, idx, after_dash, base_indent)?);
    }
    Ok(YamlValue::Sequence(items))
}

fn parse_yaml_mapping(
    raw_lines: &[RawYamlLine],
    idx: &mut usize,
    base_indent: usize,
) -> Result<YamlValue, String> {
    let mut entries = Vec::new();
    while let Some(line) = peek_yaml_line(raw_lines, idx)? {
        if line.indent < base_indent {
            break;
        }
        if line.indent > base_indent {
            return Err(format!(
                "Compose YAML 第 {} 行存在意外缩进: `{}`",
                line.line_no, line.content
            ));
        }
        if is_yaml_seq_dash(&line.content) {
            break;
        }
        let Some((key, rhs)) = split_yaml_key_val(&line.content) else {
            return Err(format!(
                "Compose YAML 第 {} 行映射键值对语法非法: `{}`",
                line.line_no, line.content
            ));
        };
        if key == "<<" {
            return Err(
                "暂不支持在 docker-compose.yml 中使用 YAML 合并键 `<<:`，请展开后再导出"
                    .to_string(),
            );
        }
        *idx += 1;
        let val = if rhs.is_empty() {
            if let Some(next) = peek_yaml_line(raw_lines, idx)?
                && (next.indent > base_indent
                    || (next.indent == base_indent && is_yaml_seq_dash(&next.content)))
            {
                parse_yaml_block(raw_lines, idx)?
            } else {
                YamlValue::plain("")
            }
        } else {
            parse_inline_yaml_value(raw_lines, idx, rhs, base_indent)?
        };
        entries.push((key, val));
    }
    Ok(YamlValue::Mapping(entries))
}

fn parse_compose_yaml(raw: &str) -> Result<YamlValue, String> {
    let raw_lines = raw_yaml_lines(raw);
    let mut idx = 0usize;
    let doc = parse_yaml_block(&raw_lines, &mut idx)?;
    if let Some(rem) = peek_yaml_line(&raw_lines, &mut idx)? {
        return Err(format!(
            "Compose YAML 第 {} 行存在未解析内容: `{}`",
            rem.line_no, rem.content
        ));
    }
    Ok(doc)
}

fn format_yaml_key(key: &str) -> String {
    let safe_plain = !key.is_empty()
        && !key.contains(':')
        && !key.contains('#')
        && !key.contains('\n')
        && !matches!(
            key.chars().next(),
            Some('{' | '[' | '*' | '&' | '!' | '|' | '>' | '\'' | '"' | '%' | '@' | '`' | '-' | '?')
        );
    if safe_plain {
        key.to_string()
    } else {
        serde_json::to_string(key).unwrap_or_else(|_| format!("{key:?}"))
    }
}

fn format_yaml_scalar(s: &YamlScalar) -> String {
    let needs_double = matches!(s.quote, YamlQuote::Double | YamlQuote::Block)
        || s.value.contains('\n')
        || s.value.contains('\r')
        || s.value.contains('\t');
    if needs_double {
        return serde_json::to_string(&s.value).unwrap_or_else(|_| format!("{:?}", s.value));
    }
    if s.quote == YamlQuote::Single {
        return format!("'{}'", s.value.replace('\'', "''"));
    }
    let safe_plain = !s.value.is_empty()
        && !s.value.contains(": ")
        && !s.value.contains(" #")
        && !s.value.starts_with('#')
        && !matches!(
            s.value.chars().next(),
            Some('{' | '[' | '*' | '&' | '!' | '|' | '>' | '\'' | '"' | '%' | '@' | '`')
        );
    if safe_plain {
        s.value.clone()
    } else {
        serde_json::to_string(&s.value).unwrap_or_else(|_| format!("{:?}", s.value))
    }
}

fn can_emit_as_literal_block(value: &str) -> bool {
    if value.is_empty() || value.bytes().all(|b| b == b'\n') {
        return false;
    }
    !value.chars().any(|c| {
        c == '\r' || ((c as u32) < 0x20 && c != '\n' && c != '\t') || c == '\u{007f}'
    })
}

fn emit_block_scalar_with_prefix(
    out: &mut String,
    prefix: &str,
    sc: &YamlScalar,
    parent_indent: usize,
    content_indent: usize,
) {
    if !can_emit_as_literal_block(&sc.value) {
        let quoted = serde_json::to_string(&sc.value).unwrap_or_else(|_| format!("{:?}", sc.value));
        if prefix.trim().is_empty() {
            out.push_str(&format!("{prefix}{quoted}\n"));
        } else {
            out.push_str(&format!("{prefix} {quoted}\n"));
        }
        return;
    }

    let trailing_newlines = sc.value.bytes().rev().take_while(|&b| b == b'\n').count();
    let body = &sc.value[..sc.value.len() - trailing_newlines];
    let chomp = match trailing_newlines {
        0 => "-",
        1 => "",
        _ => "+",
    };
    let content_lines: Vec<&str> = body.split('\n').collect();
    let first_non_empty = content_lines
        .iter()
        .find(|l| !l.is_empty())
        .copied()
        .unwrap_or("");
    let rel_indent = content_indent.saturating_sub(parent_indent).clamp(1, 9);
    let indent_ind = if first_non_empty.starts_with(' ') || first_non_empty.starts_with('\t') {
        rel_indent.to_string()
    } else {
        String::new()
    };

    if prefix.trim().is_empty() {
        out.push_str(&format!("{prefix}|{indent_ind}{chomp}\n"));
    } else {
        out.push_str(&format!("{prefix} |{indent_ind}{chomp}\n"));
    }

    let content_pad = " ".repeat(content_indent);
    for line in content_lines {
        if line.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&content_pad);
            out.push_str(line);
            out.push('\n');
        }
    }
    if trailing_newlines > 1 {
        for _ in 0..(trailing_newlines - 1) {
            out.push('\n');
        }
    }
}

fn emit_yaml_value(val: &YamlValue, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match val {
        YamlValue::Mapping(entries) => {
            if entries.is_empty() {
                out.push_str(&format!("{pad}{{}}\n"));
                return;
            }
            for (k, v) in entries {
                let fk = format_yaml_key(k);
                match v {
                    YamlValue::Scalar(sc) => {
                        if sc.quote == YamlQuote::Block {
                            emit_block_scalar_with_prefix(
                                out,
                                &format!("{pad}{fk}:"),
                                sc,
                                indent,
                                indent + 2,
                            );
                        } else if sc.value.is_empty() && sc.quote == YamlQuote::Plain {
                            out.push_str(&format!("{pad}{fk}:\n"));
                        } else {
                            out.push_str(&format!("{pad}{fk}: {}\n", format_yaml_scalar(sc)));
                        }
                    }
                    YamlValue::Sequence(items) if items.is_empty() => {
                        out.push_str(&format!("{pad}{fk}: []\n"));
                    }
                    YamlValue::Mapping(sub) if sub.is_empty() => {
                        out.push_str(&format!("{pad}{fk}: {{}}\n"));
                    }
                    _ => {
                        out.push_str(&format!("{pad}{fk}:\n"));
                        emit_yaml_value(v, indent + 2, out);
                    }
                }
            }
        }
        YamlValue::Sequence(items) => {
            if items.is_empty() {
                out.push_str(&format!("{pad}[]\n"));
                return;
            }
            for item in items {
                match item {
                    YamlValue::Scalar(sc) => {
                        if sc.quote == YamlQuote::Block {
                            emit_block_scalar_with_prefix(
                                out,
                                &format!("{pad}-"),
                                sc,
                                indent,
                                indent + 2,
                            );
                        } else {
                            out.push_str(&format!("{pad}- {}\n", format_yaml_scalar(sc)));
                        }
                    }
                    YamlValue::Mapping(entries) if !entries.is_empty() => {
                        let (first_k, first_v) = &entries[0];
                        let fk = format_yaml_key(first_k);
                        match first_v {
                            YamlValue::Scalar(sc) => {
                                if sc.quote == YamlQuote::Block {
                                    emit_block_scalar_with_prefix(
                                        out,
                                        &format!("{pad}- {fk}:"),
                                        sc,
                                        indent + 2,
                                        indent + 4,
                                    );
                                } else if sc.value.is_empty() && sc.quote == YamlQuote::Plain {
                                    out.push_str(&format!("{pad}- {fk}:\n"));
                                } else {
                                    out.push_str(&format!(
                                        "{pad}- {fk}: {}\n",
                                        format_yaml_scalar(sc)
                                    ));
                                }
                            }
                            YamlValue::Sequence(sub) if sub.is_empty() => {
                                out.push_str(&format!("{pad}- {fk}: []\n"));
                            }
                            YamlValue::Mapping(sub) if sub.is_empty() => {
                                out.push_str(&format!("{pad}- {fk}: {{}}\n"));
                            }
                            _ => {
                                out.push_str(&format!("{pad}- {fk}:\n"));
                                emit_yaml_value(first_v, indent + 4, out);
                            }
                        }
                        if entries.len() > 1 {
                            let rest_map = YamlValue::Mapping(entries[1..].to_vec());
                            emit_yaml_value(&rest_map, indent + 2, out);
                        }
                    }
                    _ => {
                        out.push_str(&format!("{pad}-\n"));
                        emit_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        YamlValue::Scalar(sc) => {
            if sc.quote == YamlQuote::Block {
                emit_block_scalar_with_prefix(out, &pad, sc, indent, indent + 2);
            } else {
                out.push_str(&format!("{pad}{}\n", format_yaml_scalar(sc)));
            }
        }
    }
}

fn is_external_or_var_compose_ref(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.starts_with("git@")
        || trimmed.starts_with('$')
}

fn is_absolute_host_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
}

fn resolve_rel_segments(base_segs: &[String], raw: &str, label: &str) -> Result<Vec<String>, String> {
    if is_absolute_host_path(raw) {
        return Err(format!("Compose `{label}` 禁止使用绝对路径 `{raw}`"));
    }
    let mut resolved = base_segs.to_vec();
    for seg in raw.trim().split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if resolved.pop().is_none() {
                    return Err(format!(
                        "Compose `{label}` 路径 `{raw}` 越界项目根目录 (`..`)"
                    ));
                }
            }
            other => resolved.push(other.to_string()),
        }
    }
    Ok(resolved)
}

fn compose_rel_dir_segments(compose_rel_dir: &str) -> Vec<String> {
    compose_rel_dir
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(ToString::to_string)
        .collect()
}

fn format_app_rel_from_segments(segs: &[String]) -> String {
    if segs.is_empty() {
        "../app".to_string()
    } else {
        format!("../app/{}", segs.join("/"))
    }
}

fn ensure_no_symlink_components_and_contained(
    project_root: &Path,
    rel_posix: &str,
    require_existing_file: bool,
) -> Result<(), String> {
    if is_absolute_host_path(rel_posix) {
        return Err(format!("Compose 引用路径 `{rel_posix}` 禁止使用绝对路径"));
    }
    let canonical_root = fs::canonicalize(project_root)
        .map_err(|e| format!("无法规范化项目根目录 `{}`: {e}", project_root.display()))?;
    let mut cur = project_root.to_path_buf();
    let mut target_missing = false;

    for seg in rel_posix.trim().split(['/', '\\']) {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(format!("Compose 引用路径 `{rel_posix}` 包含越界组件 `..`"));
            }
            other => {
                cur.push(other);
            }
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Compose 引用路径 `{rel_posix}` 包含符号链接组件 `{}`，已禁止跨目录引用",
                        cur.display()
                    ));
                }
                let canon_cur = fs::canonicalize(&cur).map_err(|e| {
                    format!(
                        "无法规范化 Compose 引用路径 `{rel_posix}` (`{}`): {e}",
                        cur.display()
                    )
                })?;
                if !canon_cur.starts_with(&canonical_root) {
                    return Err(format!(
                        "Compose 引用路径 `{rel_posix}` 解析到项目根目录之外 (`{}`)",
                        canon_cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if require_existing_file {
                    return Err(format!(
                        "Compose 引用文件 `{rel_posix}` 不存在或不可读: {e}"
                    ));
                }
                target_missing = true;
                break;
            }
            Err(e) => {
                return Err(format!(
                    "检查 Compose 引用路径 `{rel_posix}` (`{}`) 失败: {e}",
                    cur.display()
                ));
            }
        }
    }

    if require_existing_file {
        if target_missing {
            return Err(format!("Compose 引用文件 `{rel_posix}` 不存在"));
        }
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| format!("读取声明资产 `{rel_posix}` 失败: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "声明资产 `{rel_posix}` 必须为普通文件且禁止符号链接"
            ));
        }
        let canon_target = fs::canonicalize(&cur)
            .map_err(|e| format!("无法规范化声明资产 `{rel_posix}`: {e}"))?;
        if !canon_target.starts_with(&canonical_root) {
            return Err(format!("声明资产 `{rel_posix}` 越出项目根目录"));
        }
    }

    Ok(())
}

fn record_explicit_asset_if_safe_file(
    project_root: &Path,
    rel_posix: &str,
    explicit_assets: &mut Vec<String>,
) -> Result<(), String> {
    if rel_posix.is_empty() {
        return Ok(());
    }
    ensure_no_symlink_components_and_contained(project_root, rel_posix, false)?;
    let p = project_root.join(rel_posix);
    if let Ok(meta) = fs::symlink_metadata(&p) {
        if meta.file_type().is_symlink() {
            return Err(format!("Compose 引用资产 `{rel_posix}` 禁止使用符号链接"));
        }
        if meta.is_file() && !explicit_assets.iter().any(|x| x == rel_posix) {
            explicit_assets.push(rel_posix.to_string());
        }
    }
    Ok(())
}

fn rewrite_env_file_path(
    raw: &str,
    project_root: &Path,
    base_segs: &[String],
    explicit_assets: &mut Vec<String>,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('$') {
        return Ok(raw.to_string());
    }
    let segs = resolve_rel_segments(base_segs, trimmed, "env_file")?;
    let rel_posix = segs.join("/");
    ensure_no_symlink_components_and_contained(project_root, &rel_posix, false)?;
    let fname = segs.last().map(String::as_str).unwrap_or("");
    let is_example = fname.ends_with(".example") || fname.ends_with(".sample");
    let is_real_dotenv = fname == ".env" || (fname.starts_with(".env.") && !is_example);

    if fname.starts_with(".env") && is_example {
        return Ok("../.env".to_string());
    }
    if is_real_dotenv {
        let disk = project_root.join(&rel_posix);
        if fs::symlink_metadata(&disk).is_ok() {
            return Err(format!(
                "Compose `env_file` 禁止引用真实本地环境文件 `{trimmed}`，请改用 .env.prod.example"
            ));
        }
        return Ok("../.env".to_string());
    }

    ensure_no_symlink_components_and_contained(project_root, &rel_posix, true)?;
    let disk = project_root.join(&rel_posix);
    let meta = fs::symlink_metadata(&disk).map_err(|e| {
        format!("Compose `env_file` 引用的文件 `{trimmed}` (`{rel_posix}`) 不存在或不可读: {e}")
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!("Compose `env_file` `{trimmed}` 禁止使用符号链接"));
    }
    if !meta.is_file() {
        return Err(format!("Compose `env_file` `{trimmed}` 必须是普通文件"));
    }
    let content = fs::read_to_string(&disk)
        .map_err(|e| format!("读取 Compose `env_file` `{trimmed}` 失败: {e}"))?;
    if wpmmcc_env_providers::redact_secrets(&content) != content {
        return Err(format!(
            "Compose `env_file` `{trimmed}` 包含明文密钥，已阻止打包进入交付产物"
        ));
    }
    if !explicit_assets.iter().any(|x| x == &rel_posix) {
        explicit_assets.push(rel_posix.clone());
    }
    Ok(format!("../app/{rel_posix}"))
}

fn rewrite_env_file_value(
    val: &mut YamlValue,
    project_root: &Path,
    base_segs: &[String],
    explicit_assets: &mut Vec<String>,
) -> Result<(), String> {
    match val {
        YamlValue::Scalar(sc) => {
            sc.value = rewrite_env_file_path(&sc.value, project_root, base_segs, explicit_assets)?;
        }
        YamlValue::Sequence(items) => {
            for item in items {
                match item {
                    YamlValue::Scalar(sc) => {
                        sc.value = rewrite_env_file_path(
                            &sc.value,
                            project_root,
                            base_segs,
                            explicit_assets,
                        )?;
                    }
                    YamlValue::Mapping(entries) => {
                        for (k, v) in entries {
                            if k == "path"
                                && let YamlValue::Scalar(sc) = v
                            {
                                sc.value = rewrite_env_file_path(
                                    &sc.value,
                                    project_root,
                                    base_segs,
                                    explicit_assets,
                                )?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn rewrite_build_value(
    val: &mut YamlValue,
    project_root: &Path,
    base_segs: &[String],
    explicit_assets: &mut Vec<String>,
) -> Result<(), String> {
    match val {
        YamlValue::Scalar(sc) => {
            if !is_external_or_var_compose_ref(&sc.value) {
                let segs = resolve_rel_segments(base_segs, &sc.value, "build")?;
                ensure_no_symlink_components_and_contained(project_root, &segs.join("/"), false)?;
                sc.value = format_app_rel_from_segments(&segs);
            }
        }
        YamlValue::Mapping(entries) => {
            let mut effective_ctx_segs = base_segs.to_vec();
            let mut has_context = false;

            for (k, v) in entries.iter_mut() {
                if k == "context"
                    && let YamlValue::Scalar(sc) = v
                {
                    has_context = true;
                    if !is_external_or_var_compose_ref(&sc.value) {
                        let segs = resolve_rel_segments(base_segs, &sc.value, "build.context")?;
                        ensure_no_symlink_components_and_contained(
                            project_root,
                            &segs.join("/"),
                            false,
                        )?;
                        effective_ctx_segs = segs.clone();
                        sc.value = format_app_rel_from_segments(&segs);
                    }
                } else if k == "additional_contexts" {
                    match v {
                        YamlValue::Mapping(ac_map) => {
                            for (_, ac_v) in ac_map.iter_mut() {
                                if let YamlValue::Scalar(sc) = ac_v
                                    && !is_external_or_var_compose_ref(&sc.value)
                                    && !sc.value.starts_with("service:")
                                    && !sc.value.starts_with("target:")
                                    && !sc.value.starts_with("docker-image:")
                                {
                                    let segs = resolve_rel_segments(
                                        base_segs,
                                        &sc.value,
                                        "build.additional_contexts",
                                    )?;
                                    ensure_no_symlink_components_and_contained(
                                        project_root,
                                        &segs.join("/"),
                                        false,
                                    )?;
                                    sc.value = format_app_rel_from_segments(&segs);
                                }
                            }
                        }
                        YamlValue::Sequence(ac_seq) => {
                            for item in ac_seq.iter_mut() {
                                if let YamlValue::Scalar(sc) = item
                                    && let Some((lhs, rhs)) = sc.value.split_once('=')
                                    && !is_external_or_var_compose_ref(rhs)
                                    && !rhs.starts_with("service:")
                                    && !rhs.starts_with("target:")
                                    && !rhs.starts_with("docker-image:")
                                {
                                    let segs = resolve_rel_segments(
                                        base_segs,
                                        rhs,
                                        "build.additional_contexts",
                                    )?;
                                    ensure_no_symlink_components_and_contained(
                                        project_root,
                                        &segs.join("/"),
                                        false,
                                    )?;
                                    sc.value =
                                        format!("{lhs}={}", format_app_rel_from_segments(&segs));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            if !has_context {
                entries.insert(
                    0,
                    (
                        "context".to_string(),
                        YamlValue::plain(format_app_rel_from_segments(base_segs)),
                    ),
                );
            }

            for (k, v) in entries.iter() {
                if k == "dockerfile"
                    && let YamlValue::Scalar(sc) = v
                    && !is_external_or_var_compose_ref(&sc.value)
                {
                    let df_segs =
                        resolve_rel_segments(&effective_ctx_segs, &sc.value, "build.dockerfile")?;
                    record_explicit_asset_if_safe_file(
                        project_root,
                        &df_segs.join("/"),
                        explicit_assets,
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn rewrite_bind_source_path(
    src_raw: &str,
    project_root: &Path,
    base_segs: &[String],
) -> Result<Option<String>, String> {
    let trimmed = src_raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('$')
        || (!trimmed.starts_with('.') && !trimmed.contains('/') && !trimmed.contains('\\'))
    {
        return Ok(None);
    }
    if is_absolute_host_path(trimmed) {
        return Ok(None);
    }
    let segs = resolve_rel_segments(base_segs, trimmed, "volumes")?;
    let rel_posix = segs.join("/");
    ensure_no_symlink_components_and_contained(project_root, &rel_posix, false)?;
    if should_rewrite_bind_subpath(project_root, &rel_posix) {
        Ok(Some(format!("../app/{rel_posix}")))
    } else {
        Ok(None)
    }
}

fn rewrite_volumes_value(
    val: &mut YamlValue,
    project_root: &Path,
    base_segs: &[String],
) -> Result<(), String> {
    let YamlValue::Sequence(items) = val else {
        return Ok(());
    };
    for item in items.iter_mut() {
        match item {
            YamlValue::Scalar(sc) => {
                if let Some((host_part, container_rest)) = sc.value.split_once(':')
                    && let Some(new_src) =
                        rewrite_bind_source_path(host_part, project_root, base_segs)?
                {
                    sc.value = format!("{new_src}:{container_rest}");
                }
            }
            YamlValue::Mapping(entries) => {
                for (k, v) in entries.iter_mut() {
                    if k == "source"
                        && let YamlValue::Scalar(sc) = v
                        && let Some(new_src) =
                            rewrite_bind_source_path(&sc.value, project_root, base_segs)?
                    {
                        sc.value = new_src;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

struct AdaptedComposeOutput {
    compose_prod: String,
    explicit_assets: Vec<String>,
    excluded_secret_files: BTreeSet<String>,
    secret_files: Vec<ComposeSecretFileEntry>,
    external_shared_resources: Vec<ComposeExternalResourceNote>,
    advisory_warnings: Vec<String>,
}

fn image_has_explicit_registry(image: &str) -> bool {
    let trimmed = image.trim();
    let Some((first_seg, _)) = trimmed.split_once('/') else {
        return false;
    };
    let seg = first_seg.trim();
    !seg.is_empty()
        && (seg.contains('.') || seg.contains(':') || seg.eq_ignore_ascii_case("localhost"))
}

fn format_registry_build_image_warning(svc_name: &str, image_ref: &str) -> String {
    format!(
        "Compose 服务 `{svc_name}` 同时声明了 `build` 与带显式远端镜像仓库域名的 `image: {image_ref}`；交付包已原样保留该镜像名称以避免破坏镜像推送流程，请确认目标主机不存在跨项目标签覆盖冲突。"
    )
}

fn collect_registry_build_image_services(doc: &YamlValue) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let YamlValue::Mapping(top_entries) = doc else {
        return out;
    };
    let Some(YamlValue::Mapping(services)) = top_entries
        .iter()
        .find_map(|(k, v)| (k == "services").then_some(v))
    else {
        return out;
    };
    for (svc_name, svc_val) in services {
        let YamlValue::Mapping(entries) = svc_val else {
            continue;
        };
        let has_build = entries.iter().any(|(k, _)| k == "build");
        if !has_build {
            continue;
        }
        if let Some(img) = entries.iter().find_map(|(k, v)| {
            if k == "image"
                && let YamlValue::Scalar(sc) = v
            {
                Some(sc.value.trim())
            } else {
                None
            }
        }) && image_has_explicit_registry(img)
        {
            out.push((svc_name.clone(), img.to_string()));
        }
    }
    out
}

fn set_rewritten_scalar(sc: &mut YamlScalar, new_val: String) {
    sc.value = new_val;
    if sc.quote == YamlQuote::Block {
        sc.quote = YamlQuote::Plain;
    }
}

fn inspect_compose_resource_external(entries: &[(String, YamlValue)], key: &str) -> (bool, String) {
    let explicit_name = entries.iter().find_map(|(k, v)| {
        if k == "name"
            && let YamlValue::Scalar(sc) = v
        {
            let trimmed = sc.value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        None
    });

    for (k, v) in entries {
        if k != "external" {
            continue;
        }
        match v {
            YamlValue::Scalar(sc) => {
                let low = sc.value.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "true" | "yes" | "on") {
                    return (true, explicit_name.unwrap_or_else(|| key.to_string()));
                }
                return (false, explicit_name.unwrap_or_else(|| key.to_string()));
            }
            YamlValue::Mapping(ext_entries) => {
                let legacy_name = ext_entries.iter().find_map(|(ek, ev)| {
                    if ek == "name"
                        && let YamlValue::Scalar(sc) = ev
                    {
                        let trimmed = sc.value.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.to_string());
                        }
                    }
                    None
                });
                return (
                    true,
                    legacy_name
                        .or(explicit_name)
                        .unwrap_or_else(|| key.to_string()),
                );
            }
            _ => {}
        }
    }

    (false, explicit_name.unwrap_or_else(|| key.to_string()))
}

fn collect_external_shared_resources(doc: &YamlValue) -> Vec<ComposeExternalResourceNote> {
    let mut notes = Vec::new();
    let YamlValue::Mapping(top_entries) = doc else {
        return notes;
    };
    for (top_key, top_val) in top_entries {
        let kind = match top_key.as_str() {
            "volumes" => "volume",
            "networks" => "network",
            _ => continue,
        };
        let YamlValue::Mapping(resources) = top_val else {
            continue;
        };
        for (res_key, res_val) in resources {
            if let YamlValue::Mapping(entries) = res_val {
                let (is_ext, ext_name) = inspect_compose_resource_external(entries, res_key);
                if is_ext {
                    notes.push(ComposeExternalResourceNote {
                        kind: kind.to_string(),
                        key: res_key.clone(),
                        external_name: ext_name,
                    });
                }
            }
        }
    }
    notes
}

fn format_external_shared_resource_warning(ext: &ComposeExternalResourceNote) -> String {
    let kind_zh = if ext.kind == "volume" { "数据卷" } else { "网络" };
    format!(
        "Compose 声明了外部共享{kind_zh} `{}`（外部名称 `{}`，external: true）；交付包将原样保留其名称且不会添加项目命名空间，请确认目标主机已预先创建且有意跨项目共享。",
        ext.key, ext.external_name
    )
}

fn allocate_unique_secret_filename(raw_key: &str, seen: &mut BTreeSet<String>) -> String {
    let unquoted = raw_key.trim().trim_matches('"').trim_matches('\'');
    let mut cleaned = String::new();
    for ch in unquoted.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_lowercase() || low.is_ascii_digit() || matches!(low, '-' | '_' | '.') {
            cleaned.push(low);
        } else {
            cleaned.push('_');
        }
    }
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let mut norm = cleaned
        .trim_matches(|c| matches!(c, '.' | '-' | '_'))
        .to_string();
    if norm.is_empty() {
        norm = "secret".to_string();
    }
    if norm.ends_with(".example") || norm.ends_with(".sample") {
        norm.push_str("_secret");
    }
    if norm.len() > 64 {
        norm.truncate(64);
        norm = norm
            .trim_matches(|c| matches!(c, '.' | '-' | '_'))
            .to_string();
        if norm.is_empty() {
            norm = "secret".to_string();
        }
    }
    if seen.insert(norm.clone()) {
        return norm;
    }
    let base_hash = short_hash_u16(raw_key);
    let mut candidate = format!("{norm}-{base_hash:04x}");
    let mut attempt = 1u16;
    while !seen.insert(candidate.clone()) {
        let rehash = short_hash_u16(&format!("{raw_key}#{attempt}"));
        candidate = format!("{norm}-{rehash:04x}");
        attempt = attempt.wrapping_add(1);
    }
    candidate
}

fn validate_and_resolve_compose_secret_file(
    project_root: &Path,
    base_segs: &[String],
    raw_path: &str,
    secret_key: &str,
) -> Result<String, String> {
    let trimmed = raw_path.trim();
    let label = format!("secrets.{secret_key}.file");
    if trimmed.is_empty() {
        return Err(format!("Compose `{label}` 不能为空"));
    }
    if trimmed.contains("://") || trimmed.starts_with("git@") || trimmed.contains('$') {
        return Err(format!(
            "Compose `{label}` 路径 `{trimmed}` 不可静态解析，仅允许项目内相对普通文件路径"
        ));
    }
    if is_absolute_host_path(trimmed) {
        return Err(format!("Compose `{label}` 禁止使用绝对路径 `{trimmed}`"));
    }

    // Walk raw components from the Compose file directory before lexical normalization so
    // intermediate symlink directories or nonexistent directories preceding `..` cannot bypass checks.
    let mut walk_cur = project_root.to_path_buf();
    for bseg in base_segs {
        walk_cur.push(bseg);
        if is_symlink_path(&walk_cur) {
            return Err(format!(
                "Compose `{label}` 基础目录包含符号链接 `{}`",
                walk_cur.display()
            ));
        }
    }
    let mut depth = base_segs.len();
    let mut entered_child = false;
    for seg in trimmed.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if entered_child || depth == 0 {
                    return Err(format!(
                        "Compose `{label}` 路径 `{trimmed}` 包含非法 `..` 路径遍历"
                    ));
                }
                let meta = fs::symlink_metadata(&walk_cur).map_err(|e| {
                    format!(
                        "Compose `{label}` 路径 `{trimmed}` 中间目录 `{}` 不可访问: {e}",
                        walk_cur.display()
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "Compose `{label}` 路径 `{trimmed}` 中间组件 `{}` 非有效目录",
                        walk_cur.display()
                    ));
                }
                depth -= 1;
                walk_cur.pop();
            }
            other => {
                entered_child = true;
                walk_cur.push(other);
                depth += 1;
                if let Ok(meta) = fs::symlink_metadata(&walk_cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(format!(
                        "Compose `{label}` 路径 `{trimmed}` 包含符号链接组件 `{}`，已拒绝打包",
                        walk_cur.display()
                    ));
                }
            }
        }
    }

    let segs = resolve_rel_segments(base_segs, trimmed, &label)?;
    if segs.is_empty() {
        return Err(format!(
            "Compose `{label}` 路径 `{trimmed}` 必须指向具体普通文件而非项目根目录"
        ));
    }
    let rel_posix = segs.join("/");
    ensure_no_symlink_components_and_contained(project_root, &rel_posix, true)?;
    Ok(rel_posix)
}

fn render_secret_example_placeholder(entry: &ComposeSecretFileEntry) -> String {
    format!(
        "# Placeholder template for Docker Compose secret `{key}` (source reference: `{src}`).\n\
         # NEVER commit or bundle real secret values. On the target host, create `secrets/{name}`\n\
         # with the real secret contents and run `chmod 600 secrets/{name}` before `docker compose up`.\n\
         REPLACE_WITH_REAL_SECRET_VALUE\n",
        key = entry.key,
        src = entry.source_rel,
        name = entry.safe_name,
    )
}

fn find_source_compose_file(project_root: &Path) -> Option<(&'static str, PathBuf)> {
    if ensure_no_symlink_components_and_contained(project_root, "deploy/docker-compose.yml", false)
        .is_ok()
    {
        let deploy_compose = project_root.join("deploy/docker-compose.yml");
        if deploy_compose.is_file() {
            let is_monorepo_upgrade = fs::read_to_string(&deploy_compose)
                .ok()
                .is_some_and(|raw| {
                    let has_web = ensure_no_symlink_components_and_contained(
                        project_root,
                        "apps/web",
                        false,
                    )
                    .is_ok()
                        && project_root.join("apps/web").is_dir();
                    let has_portal = ensure_no_symlink_components_and_contained(
                        project_root,
                        "apps/portal",
                        false,
                    )
                    .is_ok()
                        && project_root.join("apps/portal").is_dir();
                    let has_api = ensure_no_symlink_components_and_contained(
                        project_root,
                        "services/api",
                        false,
                    )
                    .is_ok()
                        && project_root.join("services/api").is_dir();
                    (has_web || has_portal)
                        && has_api
                        && !compose_defines_service(&raw, "web")
                        && !compose_defines_service(&raw, "api")
                });
            if !is_monorepo_upgrade {
                return Some(("deploy/docker-compose.yml", deploy_compose));
            }
        }
    }
    for candidate in ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"] {
        if ensure_no_symlink_components_and_contained(project_root, candidate, false).is_ok() {
            let p = project_root.join(candidate);
            if p.is_file() {
                return Some((candidate, p));
            }
        }
    }
    None
}

fn is_infra_compose_service_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "postgres"
            | "postgresql"
            | "pg"
            | "mysql"
            | "mariadb"
            | "redis"
            | "memcached"
            | "mongo"
            | "mongodb"
            | "rabbitmq"
            | "kafka"
            | "minio"
            | "caddy"
            | "nginx"
            | "traefik"
            | "ollama"
            | "db"
            | "database"
            | "cache"
    )
}

fn extract_primary_compose_service(compose_yaml: &str) -> Option<String> {
    let doc = parse_compose_yaml(compose_yaml).ok()?;
    let YamlValue::Mapping(top_entries) = doc else {
        return None;
    };
    let services = top_entries.iter().find_map(|(k, v)| {
        if k == "services"
            && let YamlValue::Mapping(svcs) = v
        {
            Some(svcs)
        } else {
            None
        }
    })?;
    if services.is_empty() {
        return None;
    }
    if let Some((name, _)) = services.iter().find(|(name, val)| {
        !is_infra_compose_service_name(name)
            && matches!(val, YamlValue::Mapping(m) if m.iter().any(|(k, _)| k == "build"))
    }) {
        return Some(name.clone());
    }
    if let Some((name, _)) = services
        .iter()
        .find(|(name, _)| !is_infra_compose_service_name(name))
    {
        return Some(name.clone());
    }
    services.first().map(|(name, _)| name.clone())
}

fn adapt_compose_for_prod(
    raw: &str,
    project_root: &Path,
    compose_ns: &str,
    clean_ver: &str,
    compose_rel_dir: &str,
) -> Result<AdaptedComposeOutput, String> {
    let mut doc = parse_compose_yaml(raw)?;
    let YamlValue::Mapping(ref mut top_entries) = doc else {
        return Err("Compose 文件根节点必须为 YAML 映射对象".to_string());
    };

    let base_segs = compose_rel_dir_segments(compose_rel_dir);
    let mut explicit_assets: Vec<String> = Vec::new();
    let mut excluded_secret_files: BTreeSet<String> = BTreeSet::new();
    let mut secret_files: Vec<ComposeSecretFileEntry> = Vec::new();
    let mut seen_secret_names: BTreeSet<String> = BTreeSet::new();
    let mut external_shared_resources: Vec<ComposeExternalResourceNote> = Vec::new();
    let mut advisory_warnings: Vec<String> = Vec::new();
    let mut seen_image_services: BTreeSet<String> = BTreeSet::new();

    // M-10: Unconditionally override any pre-existing top-level `name:` with `compose_ns`.
    top_entries.retain(|(k, _)| k != "name");
    top_entries.insert(0, ("name".to_string(), YamlValue::plain(compose_ns)));

    for (top_key, top_val) in top_entries.iter_mut() {
        if top_key == "configs"
            && let YamlValue::Mapping(cfgs) = top_val
        {
            for (_, cfg_val) in cfgs.iter_mut() {
                if let YamlValue::Mapping(cfg_entries) = cfg_val {
                    for (ck, cv) in cfg_entries.iter_mut() {
                        if ck == "file"
                            && let YamlValue::Scalar(sc) = cv
                            && !is_external_or_var_compose_ref(&sc.value)
                        {
                            let segs = resolve_rel_segments(&base_segs, &sc.value, "configs.file")?;
                            let rel_posix = segs.join("/");
                            record_explicit_asset_if_safe_file(
                                project_root,
                                &rel_posix,
                                &mut explicit_assets,
                            )?;
                            set_rewritten_scalar(sc, format_app_rel_from_segments(&segs));
                        }
                    }
                }
            }
        } else if (top_key == "volumes" || top_key == "networks")
            && let YamlValue::Mapping(resources) = top_val
        {
            // R-04: Namespace non-external explicit top-level `volumes.<k>.name` and
            // `networks.<k>.name` with `<deploy_slug>-`; preserve `external: true` untouched
            // and record explicit advisory notes.
            let kind = if top_key == "volumes" { "volume" } else { "network" };
            let prefix = format!("{compose_ns}-");
            for (res_key, res_val) in resources.iter_mut() {
                let YamlValue::Mapping(res_entries) = res_val else {
                    continue;
                };
                let (is_ext, ext_name) = inspect_compose_resource_external(res_entries, res_key);
                if is_ext {
                    external_shared_resources.push(ComposeExternalResourceNote {
                        kind: kind.to_string(),
                        key: res_key.clone(),
                        external_name: ext_name,
                    });
                    continue;
                }
                for (rk, rv) in res_entries.iter_mut() {
                    if rk == "name"
                        && let YamlValue::Scalar(sc) = rv
                    {
                        let trimmed = sc.value.trim();
                        if !trimmed.is_empty() && !trimmed.starts_with(&prefix) {
                            set_rewritten_scalar(sc, format!("{compose_ns}-{trimmed}"));
                        }
                    }
                }
            }
        } else if top_key == "secrets"
            && let YamlValue::Mapping(secs) = top_val
        {
            // R-06: Validate `secrets.<k>.file` strictly (fail closed on traversal/absolute/
            // symlink/missing/unresolvable), exclude source files from `app/`, and rewrite to
            // `../secrets/<safe_name>` backed by `secrets/<safe_name>.example` + init instructions.
            for (sec_key, sec_val) in secs.iter_mut() {
                let YamlValue::Mapping(sec_entries) = sec_val else {
                    continue;
                };
                let (is_ext, _) = inspect_compose_resource_external(sec_entries, sec_key);
                let has_file = sec_entries.iter().any(|(k, _)| k == "file");
                if is_ext && has_file {
                    return Err(format!(
                        "Compose `secrets.{sec_key}` 同时声明了 `external` 与 `file`，请保留其一后再导出"
                    ));
                }
                for (sk, sv) in sec_entries.iter_mut() {
                    if sk == "file" {
                        let YamlValue::Scalar(sc) = sv else {
                            return Err(format!(
                                "Compose `secrets.{sec_key}.file` 必须为字符串文件路径"
                            ));
                        };
                        let rel_posix = validate_and_resolve_compose_secret_file(
                            project_root,
                            &base_segs,
                            &sc.value,
                            sec_key,
                        )?;
                        let safe_name =
                            allocate_unique_secret_filename(sec_key, &mut seen_secret_names);
                        set_rewritten_scalar(sc, format!("../secrets/{safe_name}"));
                        excluded_secret_files.insert(rel_posix.clone());
                        secret_files.push(ComposeSecretFileEntry {
                            key: sec_key.clone(),
                            safe_name,
                            source_rel: rel_posix,
                        });
                    }
                }
            }
        } else if top_key == "services"
            && let YamlValue::Mapping(services) = top_val
        {
            // F-01: Map original local image names rewritten on `build + image` services to their
            // new namespaced image tag so image-only sibling services in the same file stay in sync.
            let mut rewritten_local_images: BTreeMap<String, String> = BTreeMap::new();

            for (svc_name, svc_val) in services.iter_mut() {
                let YamlValue::Mapping(svc_entries) = svc_val else {
                    continue;
                };
                let mut image_idx: Option<usize> = None;
                let mut has_build = false;

                for (idx, (sk, sv)) in svc_entries.iter_mut().enumerate() {
                    match sk.as_str() {
                        "image" => image_idx = Some(idx),
                        "build" => {
                            has_build = true;
                            rewrite_build_value(sv, project_root, &base_segs, &mut explicit_assets)?;
                        }
                        "env_file" => {
                            rewrite_env_file_value(
                                sv,
                                project_root,
                                &base_segs,
                                &mut explicit_assets,
                            )?;
                        }
                        "volumes" => {
                            rewrite_volumes_value(sv, project_root, &base_segs)?;
                        }
                        "container_name" => {
                            if let YamlValue::Scalar(sc) = sv {
                                let trimmed = sc.value.trim();
                                let prefix = format!("{compose_ns}-");
                                if !trimmed.is_empty() && !trimmed.starts_with(&prefix) {
                                    set_rewritten_scalar(sc, format!("{compose_ns}-{trimmed}"));
                                }
                            }
                        }
                        "extends" => match sv {
                            YamlValue::Scalar(sc) => {
                                if !is_external_or_var_compose_ref(&sc.value) {
                                    let segs =
                                        resolve_rel_segments(&base_segs, &sc.value, "extends")?;
                                    let rel = segs.join("/");
                                    record_explicit_asset_if_safe_file(
                                        project_root,
                                        &rel,
                                        &mut explicit_assets,
                                    )?;
                                    set_rewritten_scalar(sc, format_app_rel_from_segments(&segs));
                                }
                            }
                            YamlValue::Mapping(ext_entries) => {
                                for (ek, ev) in ext_entries.iter_mut() {
                                    if ek == "file"
                                        && let YamlValue::Scalar(sc) = ev
                                        && !is_external_or_var_compose_ref(&sc.value)
                                    {
                                        let segs = resolve_rel_segments(
                                            &base_segs,
                                            &sc.value,
                                            "extends.file",
                                        )?;
                                        let rel = segs.join("/");
                                        record_explicit_asset_if_safe_file(
                                            project_root,
                                            &rel,
                                            &mut explicit_assets,
                                        )?;
                                        set_rewritten_scalar(
                                            sc,
                                            format_app_rel_from_segments(&segs),
                                        );
                                    }
                                }
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                }

                if has_build && !svc_name.trim().is_empty() {
                    match image_idx {
                        None => {
                            let safe_svc = allocate_unique_image_service_name(
                                svc_name,
                                &mut seen_image_services,
                            );
                            svc_entries.insert(
                                0,
                                (
                                    "image".to_string(),
                                    YamlValue::plain(format!("{compose_ns}-{safe_svc}:{clean_ver}")),
                                ),
                            );
                        }
                        Some(idx) => {
                            if let YamlValue::Scalar(sc) = &mut svc_entries[idx].1 {
                                let orig = sc.value.trim().to_string();
                                if image_has_explicit_registry(&orig) {
                                    advisory_warnings
                                        .push(format_registry_build_image_warning(svc_name, &orig));
                                } else {
                                    let safe_svc = allocate_unique_image_service_name(
                                        svc_name,
                                        &mut seen_image_services,
                                    );
                                    let rewritten = format!("{compose_ns}-{safe_svc}:{clean_ver}");
                                    set_rewritten_scalar(sc, rewritten.clone());
                                    if !orig.is_empty() {
                                        rewritten_local_images.entry(orig).or_insert(rewritten);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if !rewritten_local_images.is_empty() {
                for (_, svc_val) in services.iter_mut() {
                    let YamlValue::Mapping(svc_entries) = svc_val else {
                        continue;
                    };
                    if svc_entries.iter().any(|(k, _)| k == "build") {
                        continue;
                    }
                    for (sk, sv) in svc_entries.iter_mut() {
                        if sk == "image"
                            && let YamlValue::Scalar(sc) = sv
                            && let Some(new_img) = rewritten_local_images.get(sc.value.trim())
                        {
                            set_rewritten_scalar(sc, new_img.clone());
                        }
                    }
                }
            }
        }
    }

    for asset in &explicit_assets {
        if excluded_secret_files.contains(asset) {
            return Err(format!(
                "文件 `{asset}` 已被声明为 Compose secret，禁止同时作为普通资产复制进交付产物 app/"
            ));
        }
    }

    let mut out = String::with_capacity(raw.len() + 192);
    emit_yaml_value(&doc, 0, &mut out);
    Ok(AdaptedComposeOutput {
        compose_prod: out,
        explicit_assets,
        excluded_secret_files,
        secret_files,
        external_shared_resources,
        advisory_warnings,
    })
}

fn adapt_deploy_compose_for_prod(
    raw: &str,
    project_root: &Path,
    compose_ns: &str,
    clean_ver: &str,
) -> Result<AdaptedComposeOutput, String> {
    adapt_compose_for_prod(raw, project_root, compose_ns, clean_ver, "deploy")
}

fn adapt_root_compose_for_prod(
    raw: &str,
    project_root: &Path,
    compose_ns: &str,
    clean_ver: &str,
) -> Result<AdaptedComposeOutput, String> {
    adapt_compose_for_prod(raw, project_root, compose_ns, clean_ver, "")
}

fn is_safe_runtime_image_version(ver: &str) -> bool {
    let trimmed = ver.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string_value(raw: &str) -> Option<&str> {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
}

/// Supported JavaScript/TypeScript package managers detected for generated Dockerfiles (`A9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsPackageManager {
    Pnpm,
    Yarn,
    Bun,
    Npm,
}

impl JsPackageManager {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
            Self::Npm => "npm",
        }
    }
}

fn parse_js_pm_token(raw: &str) -> Option<JsPackageManager> {
    let trimmed = raw.trim();
    let head = trimmed.split('@').next().unwrap_or(trimmed).trim();
    match head.to_ascii_lowercase().as_str() {
        "pnpm" => Some(JsPackageManager::Pnpm),
        "yarn" => Some(JsPackageManager::Yarn),
        "bun" => Some(JsPackageManager::Bun),
        "npm" => Some(JsPackageManager::Npm),
        _ => None,
    }
}

fn inspect_workspace_pm_entry(
    key: &str,
    raw_val: &str,
    explicit_pm: &mut Option<JsPackageManager>,
    runtime_pm: &mut Option<JsPackageManager>,
) {
    let k = key.trim();
    let val = parse_toml_string_value(raw_val);
    if matches!(k, "package_manager" | "packageManager" | "pm") {
        if let Some(pm) = val.and_then(parse_js_pm_token)
            && explicit_pm.is_none()
        {
            *explicit_pm = Some(pm);
        }
    } else if let Some(pm) = parse_js_pm_token(k)
        && val.is_some_and(|v| !v.trim().is_empty())
        && runtime_pm.is_none()
    {
        *runtime_pm = Some(pm);
    }
}

fn extract_workspace_js_pm(project_root: &Path) -> Option<JsPackageManager> {
    if ensure_no_symlink_components_and_contained(project_root, "workspace.toml", false).is_err() {
        return None;
    }
    let raw = fs::read_to_string(project_root.join("workspace.toml")).ok()?;
    let mut in_runtimes_table = false;
    let mut explicit_pm: Option<JsPackageManager> = None;
    let mut runtime_pm: Option<JsPackageManager> = None;
    let mut provider_pm: Option<JsPackageManager> = None;

    for raw_line in raw.lines() {
        let line = strip_toml_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_start_matches('[').trim_end_matches(']').trim();
            in_runtimes_table = header == "runtimes" || header.ends_with(".runtimes");
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if in_runtimes_table {
            inspect_workspace_pm_entry(lhs, rhs, &mut explicit_pm, &mut runtime_pm);
        } else if let Some(rt_key) = lhs.strip_prefix("runtimes.") {
            inspect_workspace_pm_entry(rt_key, rhs, &mut explicit_pm, &mut runtime_pm);
        } else if lhs == "runtimes" && rhs.starts_with('{') && rhs.ends_with('}') {
            let inner = &rhs[1..rhs.len() - 1];
            for entry in inner.split(',') {
                if let Some((ek, ev)) = entry.split_once('=') {
                    inspect_workspace_pm_entry(ek, ev, &mut explicit_pm, &mut runtime_pm);
                }
            }
        } else if matches!(lhs, "package_manager" | "packageManager" | "pm") {
            if let Some(pm) = parse_toml_string_value(rhs).and_then(parse_js_pm_token)
                && explicit_pm.is_none()
            {
                explicit_pm = Some(pm);
            }
        } else if lhs == "provider"
            && let Some(pm) = parse_toml_string_value(rhs).and_then(parse_js_pm_token)
            && provider_pm.is_none()
        {
            provider_pm = Some(pm);
        }
    }

    explicit_pm.or(runtime_pm).or(provider_pm)
}

/// Detect the JS package manager by priority (`A9`):
/// `workspace.toml` declared runtime/pm -> `package.json#packageManager` -> lockfile -> fallback `npm`.
pub fn detect_js_package_manager(
    project_root: &Path,
    pkg_dir: &Path,
    pkg_json: &serde_json::Value,
) -> JsPackageManager {
    if let Some(pm) = extract_workspace_js_pm(project_root) {
        return pm;
    }

    if let Some(pm) = pkg_json
        .get("packageManager")
        .and_then(|v| v.as_str())
        .and_then(parse_js_pm_token)
    {
        return pm;
    }

    if pkg_dir != project_root {
        let root_pkg_path = project_root.join("package.json");
        if !is_symlink_path(&root_pkg_path)
            && root_pkg_path.is_file()
            && let Ok(raw) = fs::read_to_string(&root_pkg_path)
            && let Ok(root_pkg) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(pm) = root_pkg
                .get("packageManager")
                .and_then(|v| v.as_str())
                .and_then(parse_js_pm_token)
        {
            return pm;
        }
    }

    let search_dirs: Vec<&Path> = if pkg_dir != project_root {
        vec![pkg_dir, project_root]
    } else {
        vec![pkg_dir]
    };
    let lock_candidates: &[(&str, JsPackageManager)] = &[
        ("pnpm-lock.yaml", JsPackageManager::Pnpm),
        ("yarn.lock", JsPackageManager::Yarn),
        ("bun.lock", JsPackageManager::Bun),
        ("bun.lockb", JsPackageManager::Bun),
        ("package-lock.json", JsPackageManager::Npm),
    ];
    for dir in search_dirs {
        for (fname, pm) in lock_candidates {
            let p = dir.join(fname);
            if !is_symlink_path(&p) && p.is_file() {
                return *pm;
            }
        }
    }

    JsPackageManager::Npm
}

fn find_lockfile_copy_path(
    project_root: &Path,
    pkg_dir: &Path,
    copy_src: &str,
    candidates: &[&str],
) -> Option<String> {
    for fname in candidates {
        let local = pkg_dir.join(fname);
        if !is_symlink_path(&local) && local.is_file() {
            return Some(format!("{copy_src}{fname}"));
        }
    }
    if pkg_dir != project_root {
        for fname in candidates {
            let root_p = project_root.join(fname);
            if !is_symlink_path(&root_p) && root_p.is_file() {
                return Some(format!("app/{fname}"));
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn render_js_dockerfile_and_healthcheck(
    project_root: &Path,
    pkg_dir: &Path,
    copy_src: &str,
    pkg: &serde_json::Value,
    declared_runtimes: &BTreeMap<String, String>,
    default_node_ver: &str,
    header_kind: &str,
    profile: &str,
    health_path: &str,
    include_bind_host_env: bool,
    allow_preview_fallback: bool,
) -> (String, &'static str) {
    let pm = detect_js_package_manager(project_root, pkg_dir, pkg);
    let scripts = pkg.get("scripts").and_then(|v| v.as_object());
    let has_build = scripts.is_some_and(|s| s.contains_key("build"));
    let has_start = scripts.is_some_and(|s| s.contains_key("start"));
    let has_preview = scripts.is_some_and(|s| s.contains_key("preview"));
    let main_field = pkg
        .get("main")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let found_entry_js = (!allow_preview_fallback).then(|| {
        ["server.js", "index.js", "dist/index.js"]
            .into_iter()
            .find(|rel| pkg_dir.join(rel).is_file())
    }).flatten();

    let node_ver = declared_runtimes
        .get("node")
        .map(String::as_str)
        .unwrap_or(default_node_ver);
    let bun_ver = declared_runtimes
        .get("bun")
        .map(String::as_str)
        .unwrap_or("1");

    let (base_image, user_name, copy_and_install, cmd_line, hc) = match pm {
        JsPackageManager::Pnpm => {
            let lock = find_lockfile_copy_path(project_root, pkg_dir, copy_src, &["pnpm-lock.yaml"]);
            let prod_flag = if has_build { "" } else { " --prod" };
            let install = if let Some(lock_src) = lock {
                format!(
                    "COPY {copy_src}package.json {lock_src} /app/\nRUN corepack enable && pnpm install --frozen-lockfile{prod_flag}\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN pnpm run build\n" } else { "" }
                )
            } else {
                format!(
                    "COPY {copy_src}package.json /app/\nRUN corepack enable && if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile{prod_flag}; else pnpm install{prod_flag}; fi\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN pnpm run build\n" } else { "" }
                )
            };
            let cmd = if has_start {
                "CMD [\"pnpm\", \"run\", \"start\"]".to_string()
            } else if let Some(main_js) = main_field {
                format!("CMD [\"node\", {main_js:?}]")
            } else if let Some(found_js) = found_entry_js {
                format!("CMD [\"node\", {found_js:?}]")
            } else if allow_preview_fallback && has_preview {
                "CMD [\"pnpm\", \"run\", \"preview\", \"--\", \"--host\", \"0.0.0.0\", \"--port\", \"8080\"]"
                    .to_string()
            } else {
                "CMD [\"pnpm\", \"start\"]".to_string()
            };
            let hc = if health_path == "/health" {
                r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/health').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            } else {
                r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            };
            (format!("node:{node_ver}-alpine"), "node", install, cmd, hc)
        }
        JsPackageManager::Yarn => {
            let lock = find_lockfile_copy_path(project_root, pkg_dir, copy_src, &["yarn.lock"]);
            let prod_flag = if has_build { "" } else { " --production" };
            let install = if let Some(lock_src) = lock {
                format!(
                    "COPY {copy_src}package.json {lock_src} /app/\nRUN corepack enable && yarn install --frozen-lockfile{prod_flag}\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN yarn build\n" } else { "" }
                )
            } else {
                format!(
                    "COPY {copy_src}package.json /app/\nRUN corepack enable && if [ -f yarn.lock ]; then yarn install --frozen-lockfile{prod_flag}; else yarn install{prod_flag}; fi\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN yarn build\n" } else { "" }
                )
            };
            let cmd = if has_start {
                "CMD [\"yarn\", \"start\"]".to_string()
            } else if let Some(main_js) = main_field {
                format!("CMD [\"node\", {main_js:?}]")
            } else if let Some(found_js) = found_entry_js {
                format!("CMD [\"node\", {found_js:?}]")
            } else if allow_preview_fallback && has_preview {
                "CMD [\"yarn\", \"preview\", \"--host\", \"0.0.0.0\", \"--port\", \"8080\"]"
                    .to_string()
            } else {
                "CMD [\"yarn\", \"start\"]".to_string()
            };
            let hc = if health_path == "/health" {
                r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/health').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            } else {
                r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            };
            (format!("node:{node_ver}-alpine"), "node", install, cmd, hc)
        }
        JsPackageManager::Bun => {
            let lock = find_lockfile_copy_path(
                project_root,
                pkg_dir,
                copy_src,
                &["bun.lock", "bun.lockb"],
            );
            let prod_flag = if has_build { "" } else { " --production" };
            let install = if let Some(lock_src) = lock {
                format!(
                    "COPY {copy_src}package.json {lock_src} /app/\nRUN bun install --frozen-lockfile{prod_flag}\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN bun run build\n" } else { "" }
                )
            } else {
                format!(
                    "COPY {copy_src}package.json /app/\nRUN if [ -f bun.lock ] || [ -f bun.lockb ]; then bun install --frozen-lockfile{prod_flag}; else bun install{prod_flag}; fi\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN bun run build\n" } else { "" }
                )
            };
            let cmd = if has_start {
                "CMD [\"bun\", \"run\", \"start\"]".to_string()
            } else if let Some(main_js) = main_field {
                format!("CMD [\"bun\", \"run\", {main_js:?}]")
            } else if let Some(found_js) = found_entry_js {
                format!("CMD [\"bun\", \"run\", {found_js:?}]")
            } else if allow_preview_fallback && has_preview {
                "CMD [\"bun\", \"run\", \"preview\", \"--\", \"--host\", \"0.0.0.0\", \"--port\", \"8080\"]"
                    .to_string()
            } else {
                "CMD [\"bun\", \"start\"]".to_string()
            };
            let hc = if health_path == "/health" {
                r#"["CMD-SHELL", "bun -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/health').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            } else {
                r#"["CMD-SHELL", "bun -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            };
            (format!("oven/bun:{bun_ver}-alpine"), "bun", install, cmd, hc)
        }
        JsPackageManager::Npm => {
            let lock =
                find_lockfile_copy_path(project_root, pkg_dir, copy_src, &["package-lock.json"]);
            let prod_flag = if has_build { "" } else { " --omit=dev" };
            let install = if let Some(lock_src) = lock {
                format!(
                    "COPY {copy_src}package.json {lock_src} /app/\nRUN npm ci{prod_flag}\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN npm run build\n" } else { "" }
                )
            } else {
                format!(
                    "COPY {copy_src}package.json /app/\nRUN if [ -f package-lock.json ]; then npm ci{prod_flag}; else npm install{prod_flag}; fi\nCOPY {copy_src} /app/\n{}",
                    if has_build { "RUN npm run build\n" } else { "" }
                )
            };
            let cmd = if has_start {
                "CMD [\"npm\", \"run\", \"start\"]".to_string()
            } else if let Some(main_js) = main_field {
                format!("CMD [\"node\", {main_js:?}]")
            } else if let Some(found_js) = found_entry_js {
                format!("CMD [\"node\", {found_js:?}]")
            } else if allow_preview_fallback && has_preview {
                "CMD [\"npm\", \"run\", \"preview\", \"--\", \"--host\", \"0.0.0.0\", \"--port\", \"8080\"]"
                    .to_string()
            } else {
                "CMD [\"npm\", \"start\"]".to_string()
            };
            let hc = if health_path == "/health" {
                r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/health').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            } else {
                r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#
            };
            (format!("node:{node_ver}-alpine"), "node", install, cmd, hc)
        }
    };

    let host_env = if include_bind_host_env {
        "ENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\n"
    } else {
        ""
    };
    let df = format!(
        "# Generated by wpmmcc-dev ({header_kind} / {profile} / pm={pm_name})\nFROM {base_image}\nARG NPM_CONFIG_REGISTRY\n{alpine_step}WORKDIR /app\n{copy_and_install}RUN chown -R {user_name}:{user_name} /app\nENV NODE_ENV=production\n{host_env}ENV PORT=8080\nEXPOSE 8080\nUSER {user_name}\n{cmd_line}\n",
        pm_name = pm.as_str(),
        alpine_step = optional_alpine_apk_mirror_step(),
    );
    (df, hc)
}

fn extract_workspace_runtimes(project_root: &Path) -> BTreeMap<String, String> {
    let mut runtimes = BTreeMap::new();
    if ensure_no_symlink_components_and_contained(project_root, "workspace.toml", false).is_err() {
        return runtimes;
    }
    let Ok(raw) = fs::read_to_string(project_root.join("workspace.toml")) else {
        return runtimes;
    };

    let mut record = |key: &str, raw_val: &str| {
        let k = key.trim();
        if !matches!(k, "python" | "node" | "bun") {
            return;
        }
        if let Some(val) = parse_toml_string_value(raw_val)
            && is_safe_runtime_image_version(val)
        {
            runtimes
                .entry(k.to_string())
                .or_insert_with(|| val.trim().to_string());
        }
    };

    let mut in_runtimes_table = false;
    for raw_line in raw.lines() {
        let line = strip_toml_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_start_matches('[').trim_end_matches(']').trim();
            in_runtimes_table = header == "runtimes" || header.ends_with(".runtimes");
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if in_runtimes_table {
            record(lhs, rhs);
        } else if let Some(rt_key) = lhs.strip_prefix("runtimes.") {
            record(rt_key, rhs);
        } else if lhs == "runtimes" && rhs.starts_with('{') && rhs.ends_with('}') {
            let inner = &rhs[1..rhs.len() - 1];
            for entry in inner.split(',') {
                if let Some((ek, ev)) = entry.split_once('=') {
                    record(ek, ev);
                }
            }
        }
    }

    runtimes
}

fn build_node_plan(
    project_root: &Path,
    project: &WpmmccProject,
    clean_ver: &str,
    pkg_path: &Path,
    subdir: &str,
    declared_runtimes: &BTreeMap<String, String>,
) -> DeploymentPlan {
    let pkg: serde_json::Value = fs::read_to_string(pkg_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    let pkg_dir = pkg_path.parent().unwrap_or(project_root);
    let copy_src = if subdir.is_empty() {
        "app/".to_string()
    } else {
        format!("app/{subdir}/")
    };

    let (dockerfile, healthcheck) = render_js_dockerfile_and_healthcheck(
        project_root,
        pkg_dir,
        &copy_src,
        &pkg,
        declared_runtimes,
        "22",
        "node",
        project.profile.as_str(),
        "/",
        false,
        true,
    );

    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        healthcheck,
    );

    DeploymentPlan {
        runtime_kind: "node",
        dockerfile: Some(dockerfile),
        extra_deploy_files: Vec::new(),
        compose_prod: compose,
        health_check_path: "/",
        include_dist_dir: false,
        explicit_assets: Vec::new(),
        excluded_secret_files: BTreeSet::new(),
        secret_files: Vec::new(),
        external_shared_resources: Vec::new(),
        extra_advisory_warnings: Vec::new(),
    }
}

fn derive_asgi_target(project_root: &Path, found_entry: Option<&str>) -> String {
    static ASGI_APP_RE: OnceLock<Regex> = OnceLock::new();
    let re = ASGI_APP_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(?:FastAPI|Starlette)\s*\(")
            .unwrap()
    });

    let Some(entry) = found_entry else {
        return "main:app".to_string();
    };
    let module_path = entry
        .trim()
        .strip_suffix(".py")
        .unwrap_or(entry.trim())
        .replace(['/', '\\'], ".");
    let module_path = if module_path.is_empty() {
        "main".to_string()
    } else {
        module_path
    };
    let app_var = fs::read_to_string(project_root.join(entry))
        .ok()
        .and_then(|src| re.captures(&src).map(|c| c[1].to_string()))
        .unwrap_or_else(|| "app".to_string());
    format!("{module_path}:{app_var}")
}

fn render_fullstack_nginx_conf() -> String {
    r#"server {
    listen 8080;
    server_name _;

    root /usr/share/nginx/html;
    index index.html;

    location = /health {
        proxy_pass http://api:8080/health;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /api/ {
        proxy_pass http://api:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location / {
        try_files $uri $uri/ /index.html;
    }
}
"#
    .to_string()
}

fn optional_debian_apt_mirror_step() -> &'static str {
    "ARG APT_MIRROR\n\
     RUN if [ -n \"$APT_MIRROR\" ]; then M=\"$(printf '%s' \"$APT_MIRROR\" | sed 's|https\\?://||; s|/.*||')\"; find /etc/apt -name '*.list' -o -name '*.sources' 2>/dev/null | xargs -r sed -i \"s|deb.debian.org|${M}|g; s|security.debian.org|${M}|g; s|archive.ubuntu.com|${M}|g; s|security.ubuntu.com|${M}|g; s|ports.ubuntu.com|${M}|g\"; fi\n"
}

fn optional_alpine_apk_mirror_step() -> &'static str {
    "ARG ALPINE_MIRROR\n\
     RUN if [ -n \"$ALPINE_MIRROR\" ]; then M=\"$(printf '%s' \"$ALPINE_MIRROR\" | sed 's|https\\?://||; s|/.*||')\"; sed -i \"s|dl-cdn.alpinelinux.org|${M}|g\" /etc/apk/repositories; fi\n"
}

fn render_nginx_dockerfile(kind: &str, profile: &str, assets: &str) -> String {
    format!(
        "# Generated by wpmmcc-dev ({kind} / {profile})\n\
         FROM nginx:1.27-alpine\n\
         RUN sed -i 's|/run/nginx.pid|/tmp/nginx.pid|g' /etc/nginx/nginx.conf && chown -R nginx:nginx /var/cache/nginx /var/log/nginx /etc/nginx/conf.d /usr/share/nginx/html\n\
         COPY --chown=nginx:nginx deploy/nginx.conf /etc/nginx/conf.d/default.conf\n\
         COPY --chown=nginx:nginx {assets} /usr/share/nginx/html/\n\
         EXPOSE 8080\n\
         USER nginx\n",
    )
}

fn render_static_nginx_conf() -> String {
    r#"server {
    listen 8080;
    server_name _;

    root /usr/share/nginx/html;
    index index.html;

    location / {
        try_files $uri $uri/ /index.html;
    }
}
"#
    .to_string()
}

fn detect_python_plan(
    project_root: &Path,
    project: &WpmmccProject,
    clean_ver: &str,
    declared_runtimes: &BTreeMap<String, String>,
) -> Result<Option<DeploymentPlan>, String> {
    ensure_no_symlink_components_and_contained(project_root, "pyproject.toml", false)?;
    ensure_no_symlink_components_and_contained(project_root, "requirements.txt", false)?;
    let has_pyproject = project_root.join("pyproject.toml").is_file();
    let has_requirements = project_root.join("requirements.txt").is_file();
    let entry_candidates = [
        "main.py",
        "app.py",
        "server.py",
        "api/server.py",
        "api/admin_api.py",
        "services/api/server.py",
        "services/api/store_api.py",
        "src/main.py",
        "src/app.py",
        "src/mcp_tool_server.py",
        "src/rag_demo.py",
        "src/etl.py",
    ];
    for rel in &entry_candidates {
        ensure_no_symlink_components_and_contained(project_root, rel, false)?;
    }
    let found_entry = entry_candidates
        .iter()
        .copied()
        .find(|rel| project_root.join(rel).is_file());

    if !has_pyproject && !has_requirements && found_entry.is_none() {
        return Ok(None);
    }

    let deps_text = format!(
        "{}\n{}",
        fs::read_to_string(project_root.join("requirements.txt")).unwrap_or_default(),
        fs::read_to_string(project_root.join("pyproject.toml")).unwrap_or_default()
    )
    .to_ascii_lowercase();
    let is_asgi = deps_text.contains("fastapi") || deps_text.contains("uvicorn");

    let install_step = if has_requirements {
        "RUN pip install --no-cache-dir -r requirements.txt\n"
    } else if has_pyproject {
        "RUN pip install --no-cache-dir .\n"
    } else {
        ""
    };

    let (cmd_line, is_http, health_path) = if is_asgi {
        let asgi_target = derive_asgi_target(project_root, found_entry);
        (
            format!(
                "CMD [\"sh\", \"-c\", \"uvicorn {asgi_target} --host 0.0.0.0 --port ${{PORT:-8080}}\"]"
            ),
            true,
            "/health",
        )
    } else {
        let entry = found_entry.unwrap_or("main.py");
        let looks_http = entry.contains("server")
            || entry.contains("api")
            || entry == "app.py"
            || fs::read_to_string(project_root.join(entry))
                .map(|s| s.contains("HTTPServer") || s.contains("uvicorn") || s.contains("Flask"))
                .unwrap_or(false);
        (
            format!("CMD [\"python3\", {entry:?}]"),
            looks_http,
            if looks_http { "/health" } else { "/" },
        )
    };

    let python_ver = declared_runtimes
        .get("python")
        .map(String::as_str)
        .unwrap_or("3.12");
    let dockerfile = format!(
        "# Generated by wpmmcc-dev (python / {profile})\nFROM python:{python_ver}-slim\nARG PIP_INDEX_URL\n{apt_step}WORKDIR /app\nCOPY app/ /app/\n{install_step}RUN useradd -r -u 10001 -m appuser && chown -R appuser:appuser /app\nENV PYTHONUNBUFFERED=1\nENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\n{cmd_line}\n",
        profile = project.profile.as_str(),
        apt_step = optional_debian_apt_mirror_step(),
    );

    let healthcheck = if is_http {
        if health_path == "/health" {
            r#"["CMD-SHELL", "python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)\" || python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/', timeout=3)\""]"#.to_string()
        } else {
            r#"["CMD-SHELL", "python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/', timeout=3)\""]"#.to_string()
        }
    } else {
        let entry = found_entry.unwrap_or("main.py");
        format!(
            r#"["CMD-SHELL", "python3 -c \"import pathlib, sys; sys.exit(0 if pathlib.Path('/app/{entry}').is_file() else 1)\""]"#
        )
    };

    ensure_no_symlink_components_and_contained(project_root, "web/index.html", false)?;
    let has_fullstack_web = project_root.join("web/index.html").is_file()
        && found_entry.is_some_and(|e| e.starts_with("api/") || e.starts_with("services/api/"));
    if has_fullstack_web {
        let nginx_conf = render_fullstack_nginx_conf();
        let web_dockerfile =
            render_nginx_dockerfile("fullstack-web-nginx", project.profile.as_str(), "app/web/");
        let ns = effective_deploy_slug(project);
        let compose = format!(
            "name: {ns}\nservices:\n  web:\n    image: {ns}-web:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile.web\n    restart: unless-stopped\n    env_file:\n      - ../.env\n    ports:\n      - \"${{APP_PORT:-8080}}:8080\"\n    depends_on:\n      api:\n        condition: service_healthy\n    healthcheck:\n      test: [\"CMD-SHELL\", \"wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1\"]\n      interval: 30s\n      timeout: 5s\n      retries: 3\n  api:\n    image: {ns}-api:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile\n    restart: unless-stopped\n    env_file:\n      - ../.env\n    environment:\n      PORT: \"8080\"\n      APP_PORT: \"8080\"\n    expose:\n      - \"8080\"\n    healthcheck:\n      test: {healthcheck}\n      interval: 30s\n      timeout: 5s\n      retries: 3\n"
        );
        return Ok(Some(DeploymentPlan {
            runtime_kind: "python-fullstack",
            dockerfile: Some(dockerfile),
            extra_deploy_files: vec![
                ("nginx.conf", nginx_conf),
                ("Dockerfile.web", web_dockerfile),
            ],
            compose_prod: compose,
            health_check_path: "/health",
            include_dist_dir: false,
            explicit_assets: Vec::new(),
            excluded_secret_files: BTreeSet::new(),
            secret_files: Vec::new(),
            external_shared_resources: Vec::new(),
            extra_advisory_warnings: Vec::new(),
        }));
    }

    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        &healthcheck,
    );

    Ok(Some(DeploymentPlan {
        runtime_kind: if is_asgi { "python-asgi" } else { "python" },
        dockerfile: Some(dockerfile),
        extra_deploy_files: Vec::new(),
        compose_prod: compose,
        health_check_path: health_path,
        include_dist_dir: false,
        explicit_assets: Vec::new(),
        excluded_secret_files: BTreeSet::new(),
        secret_files: Vec::new(),
        external_shared_resources: Vec::new(),
        extra_advisory_warnings: Vec::new(),
    }))
}

fn build_rust_plan(
    project: &WpmmccProject,
    clean_ver: &str,
    cargo_toml: &Path,
) -> DeploymentPlan {
    let raw = fs::read_to_string(cargo_toml).unwrap_or_default();
    let bin_name = extract_cargo_pkg_name(&raw).unwrap_or_else(|| project.slug.clone());

    let dockerfile = format!(
        "# Generated by wpmmcc-dev (rust / {profile})\nFROM rust:1-slim AS builder\nARG CARGO_REGISTRIES_CRATES_IO_PROTOCOL\nARG CARGO_REGISTRIES_CRATES_IO_INDEX\n{apt_step}WORKDIR /src\nCOPY app/ /src/\nRUN cargo build --release\n\nFROM debian:bookworm-slim\n{apt_step}WORKDIR /app\nCOPY --from=builder /src/target/release/{bin_name} /usr/local/bin/{bin_name}\nRUN useradd -r -u 10001 -m appuser && chown -R appuser:appuser /app\nENV APP_ENV=production\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\nCMD [\"/usr/local/bin/{bin_name}\"]\n",
        profile = project.profile.as_str(),
        apt_step = optional_debian_apt_mirror_step(),
    );
    let healthcheck =
        r#"["CMD-SHELL", "bash -c 'exec 3<>/dev/tcp/127.0.0.1/${PORT:-8080}' || exit 1"]"#;
    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        healthcheck,
    );

    DeploymentPlan {
        runtime_kind: "rust",
        dockerfile: Some(dockerfile),
        extra_deploy_files: Vec::new(),
        compose_prod: compose,
        health_check_path: "/health",
        include_dist_dir: false,
        explicit_assets: Vec::new(),
        excluded_secret_files: BTreeSet::new(),
        secret_files: Vec::new(),
        external_shared_resources: Vec::new(),
        extra_advisory_warnings: Vec::new(),
    }
}

fn extract_cargo_pkg_name(cargo_toml: &str) -> Option<String> {
    static NAME_RE: OnceLock<Regex> = OnceLock::new();
    let re = NAME_RE.get_or_init(|| Regex::new(r#"(?m)^\s*name\s*=\s*"([A-Za-z0-9_-]+)""#).unwrap());
    re.captures(cargo_toml).map(|c| c[1].to_string())
}

fn build_static_nginx_plan(
    project: &WpmmccProject,
    clean_ver: &str,
    static_sub: &str,
) -> DeploymentPlan {
    let copy_src = if static_sub.is_empty() {
        "app/".to_string()
    } else {
        format!("app/{static_sub}/")
    };
    let nginx_conf = render_static_nginx_conf();
    let dockerfile = render_nginx_dockerfile("static-nginx", project.profile.as_str(), &copy_src);
    let healthcheck =
        r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1"]"#;
    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        healthcheck,
    );

    DeploymentPlan {
        runtime_kind: "static-nginx",
        dockerfile: Some(dockerfile),
        extra_deploy_files: vec![("nginx.conf", nginx_conf)],
        compose_prod: compose,
        health_check_path: "/",
        include_dist_dir: static_sub == "dist",
        explicit_assets: Vec::new(),
        excluded_secret_files: BTreeSet::new(),
        secret_files: Vec::new(),
        external_shared_resources: Vec::new(),
        extra_advisory_warnings: Vec::new(),
    }
}

fn render_compose_prod(
    project: &WpmmccProject,
    clean_ver: &str,
    context: &str,
    dockerfile: &str,
    container_port: u16,
    healthcheck_test: &str,
) -> String {
    let ns = effective_deploy_slug(project);
    format!(
        "name: {ns}\nservices:\n  {ns}:\n    image: {ns}:{clean_ver}\n    build:\n      context: {context}\n      dockerfile: {dockerfile}\n    restart: unless-stopped\n    env_file:\n      - ../.env\n    ports:\n      - \"${{APP_PORT:-8080}}:{container_port}\"\n    healthcheck:\n      test: {healthcheck_test}\n      interval: 30s\n      timeout: 5s\n      retries: 3\n"
    )
}

fn default_value_for_env_key(key: &str) -> Option<String> {
    match key {
        "PORT" | "APP_PORT" => Some("8080".to_string()),
        "APP_ENV" => Some("production".to_string()),
        _ => None,
    }
}

fn scan_required_env_vars(project_root: &Path) -> Vec<RequiredEnvVar> {
    static COMPOSE_VAR_RE: OnceLock<Regex> = OnceLock::new();
    static SRC_ENV_RE: OnceLock<Vec<Regex>> = OnceLock::new();

    let compose_re = COMPOSE_VAR_RE.get_or_init(|| {
        Regex::new(r"\$\{([A-Z][A-Z0-9_]{1,})(?:(:-|:\?)([^}]*))?\}").unwrap()
    });
    let src_res = SRC_ENV_RE.get_or_init(|| {
        vec![
            Regex::new(r#"os\.environ\.get\(\s*["']([A-Z][A-Z0-9_]{1,})["']"#).unwrap(),
            Regex::new(r#"os\.environ\[\s*["']([A-Z][A-Z0-9_]{1,})["']\s*\]"#).unwrap(),
            Regex::new(r#"os\.getenv\(\s*["']([A-Z][A-Z0-9_]{1,})["']"#).unwrap(),
            Regex::new(r#"process\.env\.([A-Z][A-Z0-9_]{1,})"#).unwrap(),
            Regex::new(r#"process\.env\[\s*["']([A-Z][A-Z0-9_]{1,})["']\s*\]"#).unwrap(),
            Regex::new(r#"env::var\(\s*"([A-Z][A-Z0-9_]{1,})""#).unwrap(),
        ]
    });

    let mut map: BTreeMap<String, RequiredEnvVar> = BTreeMap::new();
    let mut record = |key: &str, default_val: Option<String>| {
        if key.starts_with("WPMMCC_PORT_")
            || key == "WPMMCC_PORT"
            || key == "BIND_HOST"
            || key == "PORT"
        {
            return;
        }
        let secret = is_likely_secret_key(key);
        let eff_default = if secret {
            None
        } else {
            default_val.or_else(|| default_value_for_env_key(key))
        };
        map.entry(key.to_string())
            .and_modify(|existing| {
                if existing.default_value.is_none() && !secret {
                    existing.default_value = eff_default.clone();
                }
            })
            .or_insert_with(|| RequiredEnvVar {
                key: key.to_string(),
                default_value: eff_default,
                secret,
            });
    };

    // 1. Existing `.env.prod.example` / `.env.example` (skipping symlinks & escaping paths)
    for env_file in [".env.prod.example", ".env.example"] {
        let p = project_root.join(env_file);
        if ensure_no_symlink_components_and_contained(project_root, env_file, false).is_ok()
            && let Ok(raw) = fs::read_to_string(&p)
        {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = t.split_once('=') {
                    let key = k.trim();
                    if !key.is_empty()
                        && key
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    {
                        let val = v.trim();
                        record(key, (!val.is_empty()).then(|| val.to_string()));
                    }
                }
            }
        }
    }

    // 2. Compose files (skipping symlinks & escaping paths)
    for compose_rel in [
        "deploy/docker-compose.yml",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ] {
        let p = project_root.join(compose_rel);
        if ensure_no_symlink_components_and_contained(project_root, compose_rel, false).is_ok()
            && let Ok(raw) = fs::read_to_string(&p)
        {
            for cap in compose_re.captures_iter(&raw) {
                let key = &cap[1];
                let op = cap.get(2).map(|m| m.as_str());
                let def = if op == Some(":-") {
                    cap.get(3)
                        .map(|m| m.as_str().trim())
                        .filter(|s| !s.is_empty() && !s.contains("${"))
                        .map(ToString::to_string)
                } else {
                    None
                };
                record(key, def);
            }
        }
    }

    // 3. Project source files (skipping all symlinks & skipping governance dirs only at project root)
    for entry in WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_symlink() {
                return false;
            }
            if e.depth() > 0 && e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if ANY_DEPTH_SKIP_DIRS.contains(&name.as_ref()) {
                    return false;
                }
                if e.depth() == 1 && ROOT_ONLY_SKIP_DIRS.contains(&name.as_ref()) {
                    return false;
                }
            }
            true
        })
    {
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !matches!(ext, "py" | "js" | "ts" | "tsx" | "jsx" | "mjs" | "cjs" | "rs") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(entry.path()) {
            for re in src_res {
                for cap in re.captures_iter(&raw) {
                    record(&cap[1], None);
                }
            }
        }
    }

    record("APP_ENV", Some("production".to_string()));
    record("APP_PORT", Some("8080".to_string()));

    map.into_values().collect()
}

fn is_likely_secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if matches!(upper.as_str(), "APP_ENV" | "APP_PORT" | "PORT" | "PUBLIC_URL" | "SITE_BASE_URL") {
        return false;
    }
    upper.contains("PASS")
        || upper.contains("SECRET")
        || upper.contains("KEY")
        || upper.contains("TOKEN")
        || upper.contains("AUTH")
        || upper.contains("PRIVATE")
        || upper.contains("CREDENTIAL")
}

fn merge_env_prod_example(existing: &str, vars: &[RequiredEnvVar]) -> String {
    let mut present_keys: BTreeSet<String> = BTreeSet::new();
    for line in existing.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, _)) = t.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                present_keys.insert(key.to_string());
            }
        }
    }

    let mut out = existing.to_string();
    let mut appended_header = false;
    for var in vars {
        if present_keys.contains(&var.key) {
            continue;
        }
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !appended_header {
            out.push_str("# 以下必填变量由 wpmmcc-dev 发版扫描自动补齐\n");
            appended_header = true;
        }
        if var.secret {
            out.push_str(&format!(
                "# {} 为敏感凭据，请在部署环境安全填写\n{}=\n",
                var.key, var.key
            ));
        } else {
            let val = var.default_value.as_deref().unwrap_or("");
            out.push_str(&format!("{}={val}\n", var.key));
        }
    }
    out
}

fn render_env_prod_example(vars: &[RequiredEnvVar]) -> String {
    let mut out = String::from(
        "# 生产环境变量模板（请复制为 .env 并填写真实值后部署，绝勿提交真实密钥到 Git）\n",
    );
    for var in vars {
        if var.secret {
            out.push_str(&format!("# {} 为敏感凭据，请在部署环境安全填写\n{}=\n", var.key, var.key));
        } else {
            let val = var.default_value.as_deref().unwrap_or("");
            out.push_str(&format!("{}={val}\n", var.key));
        }
    }
    out
}

fn render_init_env_sh(compose_ns: &str, secret_files: &[ComposeSecretFileEntry]) -> String {
    let secret_check_block = if secret_files.is_empty() {
        String::new()
    } else {
        let names = secret_files
            .iter()
            .map(|s| s.safe_name.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            r#"
mkdir -p secrets
chmod 700 secrets
for sec_name in {names}; do
  sec_path="secrets/$sec_name"
  sec_example="secrets/$sec_name.example"
  if [ ! -f "$sec_path" ] || [ ! -s "$sec_path" ] || grep -Fq "REPLACE_WITH_REAL_SECRET_VALUE" "$sec_path"; then
    if [ -z "$PENDING_SECRETS" ]; then
      PENDING_SECRETS="$sec_path"
    else
      PENDING_SECRETS="$PENDING_SECRETS, $sec_path"
    fi
    echo "[action] 缺少或尚未替换 Compose 密钥文件: ${{sec_path}}（占位模板: ${{sec_example}}）"
    echo "  请执行: cp ${{sec_example}} ${{sec_path}} && chmod 600 ${{sec_path}}"
    echo "  然后编辑 ${{sec_path}} 写入真实密钥内容后再启动容器"
  else
    chmod 600 "$sec_path"
    echo "[ok] Compose 密钥文件已就绪并收紧权限为 600: ${{sec_path}}"
  fi
done
"#
        )
    };

    format!(
        r#"#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BUNDLE_DIR="$(dirname -- "$SCRIPT_DIR")"
cd "$BUNDLE_DIR"

if [ ! -f ".env" ]; then
  if [ ! -f ".env.prod.example" ]; then
    echo "[error] 缺少 .env.prod.example 模板文件" >&2
    exit 1
  fi
  cp .env.prod.example .env
  echo "[init] 已从 .env.prod.example 复制生成 .env"
else
  echo "[init] 检测到已有 .env，将保留已填写的值并仅补齐空的内部随机密钥"
fi

chmod 600 .env

gen_secret() {{
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 16
  elif [ -r /dev/urandom ]; then
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
  else
    date +%s%N 2>/dev/null || date +%s
  fi
}}

is_auto_internal_secret() {{
  case "$1" in
    *_PASS|*_PASSWORD|JWT_SECRET|SESSION_SECRET)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}}

TMP_ENV=".env.init.tmp.$$"
: > "$TMP_ENV"
chmod 600 "$TMP_ENV"

PENDING_KEYS=""
PENDING_SECRETS=""
AUTO_FILLED=0

while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    ""|\#*)
      printf '%s\n' "$line" >> "$TMP_ENV"
      ;;
    *=*)
      key="${{line%%=*}}"
      val="${{line#*=}}"
      clean_key="$(printf '%s' "$key" | tr -d ' \t\r')"
      clean_val="$(printf '%s' "$val" | tr -d ' \t\r')"
      if [ -z "$clean_val" ]; then
        if is_auto_internal_secret "$clean_key"; then
          secret_val="$(gen_secret)"
          printf '%s=%s\n' "$clean_key" "$secret_val" >> "$TMP_ENV"
          echo "[auto] 已生成随机内部密钥: $clean_key"
          AUTO_FILLED=$((AUTO_FILLED + 1))
        else
          printf '%s=\n' "$clean_key" >> "$TMP_ENV"
          if [ -z "$PENDING_KEYS" ]; then
            PENDING_KEYS="$clean_key"
          else
            PENDING_KEYS="$PENDING_KEYS, $clean_key"
          fi
        fi
      else
        printf '%s\n' "$line" >> "$TMP_ENV"
      fi
      ;;
    *)
      printf '%s\n' "$line" >> "$TMP_ENV"
      ;;
  esac
done < .env

mv "$TMP_ENV" .env
chmod 600 .env

echo "[ok] .env 权限已收紧为 600（自动生成内部密钥 ${{AUTO_FILLED}} 项）"{secret_check_block}
if [ -n "$PENDING_KEYS" ] || [ -n "$PENDING_SECRETS" ]; then
  if [ -n "$PENDING_KEYS" ]; then
    echo "[action] 以下外部密钥仍为空，请先编辑 .env 填写后再启动容器："
    echo "  $PENDING_KEYS"
  fi
  if [ -n "$PENDING_SECRETS" ]; then
    echo "[action] 以下 Compose 密钥文件尚未提供真实内容，请先按占位模板准备并执行 chmod 600："
    echo "  $PENDING_SECRETS"
  fi
  echo "填写完成后执行："
  echo "  docker compose -p {compose_ns} -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
else
  echo "[ready] 所有必填环境变量已就绪，可执行以下命令启动服务："
  echo "  docker compose -p {compose_ns} -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
fi
"#
    )
}

/// Domain & workspace metadata used to tailor `DEPLOY.md` per `ProjectProfile` and `WorkspaceRecipe`.
#[derive(Debug, Clone, Default)]
pub struct DeployGuideContext {
    pub recipe: Option<wpmmcc_env_providers::WorkspaceRecipe>,
    pub runtime_kind: String,
    pub has_models_lock: bool,
    pub has_schedule_example: bool,
    pub has_firmware_dir: bool,
    pub has_platformio_ini: bool,
    pub has_run_json: bool,
    pub has_pubspec: bool,
    pub has_tauri_conf: bool,
    pub env_keys: Vec<String>,
    pub primary_compose_service: Option<String>,
    pub external_shared_resources: Vec<ComposeExternalResourceNote>,
    pub secret_files: Vec<ComposeSecretFileEntry>,
}

fn safe_rel_exists(project_root: &Path, rel: &str, expect_dir: bool) -> bool {
    if ensure_no_symlink_components_and_contained(project_root, rel, false).is_err() {
        return false;
    }
    let p = project_root.join(rel);
    if expect_dir { p.is_dir() } else { p.is_file() }
}

fn collect_deploy_guide_context(
    project_root: &Path,
    runtime_kind: &str,
    env_vars: &[RequiredEnvVar],
) -> DeployGuideContext {
    let recipe = if safe_rel_exists(project_root, "workspace.toml", false) {
        wpmmcc_env_providers::load_workspace_recipe(project_root).ok()
    } else {
        None
    };
    let source_compose_doc = find_source_compose_file(project_root)
        .and_then(|(_, path)| fs::read_to_string(path).ok())
        .and_then(|raw| parse_compose_yaml(&raw).ok().map(|doc| (raw, doc)));
    let primary_compose_service = source_compose_doc
        .as_ref()
        .and_then(|(raw, _)| extract_primary_compose_service(raw));
    let external_shared_resources = source_compose_doc
        .as_ref()
        .map(|(_, doc)| collect_external_shared_resources(doc))
        .unwrap_or_default();
    DeployGuideContext {
        recipe,
        runtime_kind: runtime_kind.to_string(),
        has_models_lock: safe_rel_exists(project_root, "models.lock", false)
            || safe_rel_exists(project_root, "deploy/models.lock", false),
        has_schedule_example: safe_rel_exists(project_root, "schedule.example", false)
            || safe_rel_exists(project_root, "deploy/schedule.example", false),
        has_firmware_dir: safe_rel_exists(project_root, "deploy/firmware", true),
        has_platformio_ini: safe_rel_exists(project_root, "platformio.ini", false),
        has_run_json: safe_rel_exists(project_root, "run.json", false),
        has_pubspec: safe_rel_exists(project_root, "pubspec.yaml", false),
        has_tauri_conf: safe_rel_exists(project_root, "src-tauri/tauri.conf.json", false)
            || safe_rel_exists(project_root, "apps/desktop/src-tauri/tauri.conf.json", false),
        env_keys: env_vars.iter().map(|v| v.key.clone()).collect(),
        primary_compose_service,
        external_shared_resources,
        secret_files: Vec::new(),
    }
}

fn collect_recipe_ports(ctx: &DeployGuideContext) -> Vec<u32> {
    let mut ports = BTreeSet::new();
    if let Some(ref r) = ctx.recipe {
        for svc in &r.services {
            if let Some(p) = svc.port {
                ports.insert(p);
            }
        }
    }
    ports.into_iter().collect()
}

fn collect_recipe_models(ctx: &DeployGuideContext) -> Vec<String> {
    let mut models = BTreeSet::new();
    if let Some(ref r) = ctx.recipe {
        for svc in &r.services {
            for m in &svc.models {
                let clean = m.trim();
                if !clean.is_empty() {
                    models.insert(clean.to_string());
                }
            }
        }
    }
    models.into_iter().collect()
}

fn lookup_ext_str<V: serde::Serialize>(
    exts: &BTreeMap<String, V>,
    keys: &[&str],
) -> Option<String> {
    let json_map = serde_json::to_value(exts).ok()?;
    let obj = json_map.as_object()?;
    for k in keys {
        if let Some(v) = obj.get(*k) {
            match v {
                serde_json::Value::String(s) if !s.trim().is_empty() => {
                    return Some(s.trim().to_string());
                }
                serde_json::Value::Number(n) => return Some(n.to_string()),
                serde_json::Value::Array(arr) => {
                    let parts: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
                        .map(ToString::to_string)
                        .collect();
                    if !parts.is_empty() {
                        return Some(parts.join(" / "));
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn collect_ext_hint(ctx: &DeployGuideContext, keys: &[&str]) -> Option<String> {
    if let Some(ref r) = ctx.recipe {
        if let Some(v) = lookup_ext_str(&r.extensions, keys) {
            return Some(v);
        }
        for svc in &r.services {
            if let Some(v) = lookup_ext_str(&svc.extensions, keys) {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(test)]
#[allow(dead_code)]
fn render_deploy_md(project: &WpmmccProject, version: &str, health_check_path: &str) -> String {
    render_deploy_md_with_context(
        project,
        version,
        health_check_path,
        &DeployGuideContext::default(),
    )
}

/// Render strictly offline, 6-section `DEPLOY.md` tailored by `ProjectProfile` & `DeployGuideContext`.
pub fn render_deploy_md_with_context(
    project: &WpmmccProject,
    version: &str,
    health_check_path: &str,
    ctx: &DeployGuideContext,
) -> String {
    let ns = effective_deploy_slug(project);
    let health_path = if health_check_path.starts_with('/') {
        health_check_path.to_string()
    } else {
        format!("/{health_check_path}")
    };
    let effective_profile = ctx
        .recipe
        .as_ref()
        .map(|r| r.profile)
        .unwrap_or(project.profile);

    let declared_ports = collect_recipe_ports(ctx);
    let ports_display = if declared_ports.is_empty() {
        match effective_profile {
            ProjectProfile::Web | ProjectProfile::Monorepo => "80 / 443 / 8080".to_string(),
            ProjectProfile::AiLlm => "8080 / 11434 (Ollama)".to_string(),
            ProjectProfile::Script => "无强制入站端口（按需暴露监控端口 8080）".to_string(),
            ProjectProfile::App => "按发行通道而定（本地构建/更新源无需入站端口）".to_string(),
            ProjectProfile::Hardware => "USB-UART 串口设备（按需 8080 遥测端口）".to_string(),
        }
    } else {
        declared_ports
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" / ")
    };
    let primary_port = declared_ports.first().copied().unwrap_or(8080);

    let models = collect_recipe_models(ctx);
    let vram_hint = collect_ext_hint(ctx, &["min_vram_gb", "vram_gb", "vram"]);
    let gpu_hint = collect_ext_hint(ctx, &["gpu_backends", "gpu", "accelerator"]);
    let schedule_hint = collect_ext_hint(ctx, &["schedule", "cron", "systemd_timer"]);
    let fqbn_hint = collect_ext_hint(ctx, &["fqbn", "board", "mcu"]);
    let baud_hint = collect_ext_hint(ctx, &["baud", "baud_rate"]);
    let abi_hint = collect_ext_hint(ctx, &["abi", "targets", "platforms"]);

    let services_block = match ctx.recipe.as_ref().filter(|r| !r.services.is_empty()) {
        Some(r) => {
            let mut lines = Vec::new();
            for svc in &r.services {
                let port_s = svc
                    .port
                    .map(|p| format!("端口 `{p}`"))
                    .unwrap_or_else(|| "无独立端口".to_string());
                let health_s = svc
                    .health_url
                    .as_deref()
                    .map(|u| format!("，健康探针 `{u}`"))
                    .unwrap_or_default();
                let opt_s = if svc.optional { "（可选）" } else { "" };
                let models_s = if svc.models.is_empty() {
                    String::new()
                } else {
                    format!("，模型 `{}`", svc.models.join(", "))
                };
                lines.push(format!(
                    "- 服务 `{id}` ({label}) [{provider}]{opt_s}：{port_s}{health_s}{models_s}",
                    id = svc.id,
                    label = svc.label,
                    provider = svc.provider,
                ));
            }
            lines.join("\n")
        }
        None => String::new(),
    };

    let primary_compose_service = ctx
        .primary_compose_service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&ns);
    let safe_cron_service = if primary_compose_service
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        primary_compose_service.to_string()
    } else {
        format!("'{}'", primary_compose_service.replace('\'', "'\\''"))
    };

    let (sec1_extra, sec2_extra, sec3_extra, sec4_extra, sec5_extra, sec6_extra) = match effective_profile {
        ProjectProfile::Web => (
            format!(
                "- 项目形态：`web`（Web 全栈 / 站点）；运行时：`{rt}`。\n\
                 - CPU：1 核及以上；内存：1 GB 及以上（含数据库建议 2 GB+）；开放端口：{ports_display}。\n\
                 - 需准备域名与反向代理（内置 `deploy/Caddyfile` 或 Nginx/Caddy 自动签发 HTTPS）。",
                rt = if ctx.runtime_kind.is_empty() { "web-container" } else { &ctx.runtime_kind }
            ),
            "- 若使用独立域名上线，请检查 `deploy/Caddyfile` 与 `.env` 中的 `APP_PORT` / 数据库连接串（切勿硬编码 `localhost`）。".to_string(),
            String::new(),
            format!(
                "- 执行 HTTP 健康检查确认返回 `200 OK`：\n\
                 ```bash\n\
                 curl -i \"http://127.0.0.1:${{APP_PORT:-{primary_port}}}{health_path}\"\n\
                 ```\n\
                 - 通过浏览器访问 `{health_path}`，确认静态资源加载正常且控制台无报错。"
            ),
            "- 升级前请先备份 `.env` 与数据库/持久化数据卷（如 `postgres_data`、`uploads`）；".to_string(),
            format!(
                "- 端口被占用：修改 `.env` 中的 `APP_PORT` 后重新执行 `docker compose -p {ns} --env-file .env -f deploy/docker-compose.prod.yml up -d`。\n\
                 - 反向代理 502 Bad Gateway：检查上游容器是否处于健康状态（`docker compose -p {ns} ps`）以及 `Caddyfile` 端口是否与 `.env` 一致。\n\
                 - 缺少必填环境变量：重新执行 `sh deploy/init-env.sh` 查看尚未填写的外部密钥项。"
            ),
        ),
        ProjectProfile::Script => (
            format!(
                "- 项目形态：`script`（自动化脚本 / 定时任务）；运行时：`{rt}`。\n\
                 - CPU：1 核及以上；内存：512 MB–1 GB；网络/端口：{ports_display}。\n\
                 - 宿主机或容器需支持定时调度（`cron` / `systemd` timer）或持久化容器重启策略。",
                rt = if ctx.runtime_kind.is_empty() { "python/cli" } else { &ctx.runtime_kind }
            ),
            format!(
                "- 检查脚本参数与环境变量（严禁在脚本中硬编码宿主机绝对路径）；\n\
                 {sched}{run_note}",
                sched = if ctx.has_schedule_example || schedule_hint.is_some() {
                    format!(
                        "- 已检测到调度模板（`schedule.example`{hint}），请按需调整执行周期与超时阈值；\n",
                        hint = schedule_hint
                            .as_deref()
                            .map(|s| format!(" / `{s}`"))
                            .unwrap_or_default()
                    )
                } else {
                    "- 如需定时运行，请在导入后配置 `cron` 或 `systemd` timer（或使用 Compose 常驻调度）；\n".to_string()
                },
                run_note = if ctx.has_run_json {
                    "- 交付前请确认 `run.json` 中的测试/自检目标可无交互通过。"
                } else {
                    "- 确认入口脚本支持 `--self-check` 或无交互单次运行模式。"
                }
            ),
            format!(
                "### 3.5 离线调度示例（cron / systemd timer）\n\
                 若目标环境不使用常驻容器，也可在激活隔离虚拟环境后挂载定时任务：\n\
                 ```cron\n\
                 {cron_expr} cd /srv/{ns}/releases/v{version} && docker compose -p {ns} --env-file .env -f deploy/docker-compose.prod.yml run --rm {safe_cron_service} --self-check >> /var/log/{ns}.log 2>&1\n\
                 ```",
                cron_expr = schedule_hint.as_deref().unwrap_or("0 * * * *")
            ),
            format!(
                "- 运行一次性自检并确认退出码为 `0`（若配置了 HTTP 健康端点则同步探活）：\n\
                 ```bash\n\
                 docker compose -p {ns} --env-file .env -f deploy/docker-compose.prod.yml ps\n\
                 curl -fsS \"http://127.0.0.1:${{APP_PORT:-{primary_port}}}{health_path}\" || true\n\
                 ```\n\
                 - 检查调度日志输出目录已正常写入且无路径权限错误。"
            ),
            "- 升级前请先备份 `.env`、脚本输出数据目录及 `cron` / `systemd` 调度配置；".to_string(),
            format!(
                "- 虚拟环境或命令未找到：确认通过项目隔离虚拟环境（`.venv` / `uv` / 容器入口）执行，勿依赖系统全局 `python`。\n\
                 - `cron` 任务未生效：检查 `.env` 是否被显式加载以及工作目录是否为 `/srv/{ns}/releases/v{version}`。\n\
                 - 缺少必填环境变量：重新执行 `sh deploy/init-env.sh` 查看尚未填写的外部密钥项。"
            ),
        ),
        ProjectProfile::AiLlm => {
            let model_list = if models.is_empty() {
                "请在 `workspace.toml` / `models.lock` 中确认所需模型标签".to_string()
            } else {
                models.join(", ")
            };
            let vram_s = vram_hint.as_deref().unwrap_or("6 GB+（纯 CPU 推理建议 16 GB+ 系统内存）");
            let gpu_s = gpu_hint.as_deref().unwrap_or("cuda / metal / cpu-fallback");
            let pull_cmds = if models.is_empty() {
                "ollama pull <model-tag>".to_string()
            } else {
                models
                    .iter()
                    .map(|m| format!("ollama pull {m}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            (
                format!(
                    "- 项目形态：`ai-llm`（AI / 大模型应用）；运行时：`{rt}`。\n\
                     - CPU：4 核及以上；系统内存：16 GB 及以上；显存（VRAM）：{vram_s}；加速后端：{gpu_s}。\n\
                     - 开放端口：{ports_display}；预留至少 15–30 GB 磁盘空间用于本地模型权重缓存（模型权重严禁打入源码交付包）。",
                    rt = if ctx.runtime_kind.is_empty() { "ai-llm" } else { &ctx.runtime_kind }
                ),
                format!(
                    "- 确认本地推理服务（如 Ollama）与模型清单：`{model_list}`{lock_note}；\n\
                     - 离线部署前请在目标机预先准备或导入模型权重并执行拉取校验：\n\
                     ```bash\n\
                     {pull_cmds}\n\
                     ```\n\
                     - 严禁在应用日志中打印外部大模型 API Key（统一通过 `.env` 注入）。",
                    lock_note = if ctx.has_models_lock { "（已检测到 `models.lock` 清单）" } else { "" }
                ),
                String::new(),
                format!(
                    "- 验证推理引擎与模型列表接口及应用健康状态：\n\
                     ```bash\n\
                     curl -fsS http://127.0.0.1:11434/api/tags || true\n\
                     curl -i \"http://127.0.0.1:${{APP_PORT:-{primary_port}}}{health_path}\"\n\
                     ```\n\
                     - 发送一条轻量推理/评测样本，确认首字延迟（TTFT）与响应状态正常。"
                ),
                "- 升级前请先备份 `.env`、向量库持久化卷（如 Chroma/Qdrant/PGVector）及 `models.lock` 版本记录（保留模型权重卷避免重复下载）；".to_string(),
                "- 模型 OOM 或显存不足：切换更小量化版本（如 `q4_K_M`）或回退至 CPU/混合推理，并检查 `min_vram_gb` 要求。\n\
                     - Ollama 连接失败：确认 Ollama 服务正在运行且容器内通过 `OLLAMA_HOST` / 服务名可达（勿在容器内写死 `127.0.0.1`）。\n\
                     - 缺少 API Key 或环境变量：重新执行 `sh deploy/init-env.sh` 检查 `.env` 中第三方模型密钥。"
                    .to_string(),
            )
        }
        ProjectProfile::App => {
            let abi_s = abi_hint.as_deref().unwrap_or("x86_64 / arm64（按目标桌面或移动平台 ABI 矩阵构建）");
            let stack_hint = if ctx.has_tauri_conf {
                "Tauri 2 桌面端"
            } else if ctx.has_pubspec {
                "Flutter 跨端应用"
            } else {
                "桌面 / 移动客户端构建交付"
            };
            (
                format!(
                    "- 项目形态：`app`（{stack_hint}）；运行时：`{rt}`。\n\
                     - 构建机要求：4 核 CPU / 8 GB+ 内存 / 20 GB+ 磁盘；目标架构与 ABI：{abi_s}。\n\
                     - 端口说明：{ports_display}（离线构建包主要交付编译产物与签名流水线配置）。",
                    rt = if ctx.runtime_kind.is_empty() { "app-toolchain" } else { &ctx.runtime_kind }
                ),
                "- 提前在构建机离线配置目标平台 SDK（如 Flutter / Android SDK / Xcode / Rust 工具链）；\n\
                 - 准备正式签名证书或 Keystore（**生产签名私钥与测试签名密钥绝不随源码交付包分发**，仅在本地或 CI 密钥库注入）。".to_string(),
                "### 3.5 离线构建与制品签名校验\n\
                 若本包用于桌面/移动客户端离线打包或 CI 发布流水线，请在目标构建机执行：\n\
                 ```bash\n\
                 shasum -a 256 -c *.sha256 2>/dev/null || sha256sum -c *.sha256\n\
                 ```".to_string(),
                format!(
                    "- 校验构建制品 SHA-256 摘要，并在对应平台模拟器或干净测试机完成冷启动冒烟验证；\n\
                     - 如伴随本地服务，可执行健康探活：\n\
                     ```bash\n\
                     curl -i \"http://127.0.0.1:${{APP_PORT:-{primary_port}}}{health_path}\"\n\
                     ```"
                ),
                "- 升级前请备份 `.env`、正式签名 Keystore/证书指纹及各版本离线制品校验清单；回滚时重新分发上一版本已签名的离线安装包（`v<prev>`）。".to_string(),
                "- ABI / 架构不匹配：核对构建目标 `--target`（`x64` / `arm64`）与目标终端设备架构是否一致。\n\
                 - 签名校验失败：确认构建环境已注入正式签名环境变量，严禁将测试私钥写入 `tauri.conf.json`。\n\
                 - 缺少运行配置：重新执行 `sh deploy/init-env.sh` 补齐构建与端侧所需公开配置。".to_string(),
            )
        }
        ProjectProfile::Hardware => {
            let fqbn_s = fqbn_hint.as_deref().unwrap_or("请在 workspace.toml / platformio.ini 中锁定目标板卡 FQBN");
            let baud_s = baud_hint.as_deref().unwrap_or("115200");
            let fw_note = if ctx.has_firmware_dir {
                "已包含 `deploy/firmware/` 固件目录"
            } else if ctx.has_platformio_ini {
                "已检测到 `platformio.ini` 工程配置"
            } else {
                "请先导出 `.bin`/`.hex` 固件产物至 `deploy/firmware/`"
            };
            (
                format!(
                    "- 项目形态：`hardware`（智能硬件 / IoT 固件与上位机）；运行时：`{rt}`。\n\
                     - 开发/烧录主机：1 核及以上 CPU、1 GB+ 内存、可用 USB-UART 串口；目标板卡：{fqbn_s}；串口波特率：`{baud_s}`。\n\
                     - Linux 主机需具备串口访问权限（`dialout` / `uucp` 用户组或配置 `udev` 规则）。",
                    rt = if ctx.runtime_kind.is_empty() { "platformio/arduino" } else { &ctx.runtime_kind }
                ),
                format!(
                    "- 核对板卡型号（FQBN）、引脚映射表与供电电压，确认 {fw_note}；\n\
                     - Linux 宿主机如提示串口权限不足，请将当前用户加入 `dialout` 组或配置 `udev` 规则后再连接硬件。"
                ),
                "### 3.5 离线固件烧录（PlatformIO / Arduino CLI）\n\
                     除容器化上位机/遥测服务外，离线烧录已校验的 `.bin` / `.hex` 固件：\n\
                     ```bash\n\
                     # PlatformIO 本地烧录\n\
                     pio run -t upload\n\
                     # 或使用 Arduino CLI 指定端口与 FQBN 烧录\n\
                     arduino-cli upload -p /dev/ttyUSB0 --fqbn <FQBN> deploy/firmware\n\
                     ```"
                    .to_string(),
                format!(
                    "- 烧录完成后核对 Flash / RAM 占用无溢出，并按波特率 `{baud_s}` 打开串口监视器确认启动心跳报文正常：\n\
                     ```bash\n\
                     pio device monitor --baud {baud_s}\n\
                     curl -i \"http://127.0.0.1:${{APP_PORT:-{primary_port}}}{health_path}\" || true\n\
                     ```"
                ),
                "- 升级前请保留上一稳定版本 `.bin`/`.hex` 固件备份及 `.env` 配置；若新固件异常，使用上一版本镜像重新执行烧录即可回滚：".to_string(),
                format!(
                    "- 串口权限被拒绝（Permission denied）：检查 `/dev/ttyUSB*` 或 `/dev/ttyACM*` 权限并配置 `udev` / `dialout` 组。\n\
                     - 串口输出乱码：确认上位机监视波特率与固件配置 `{baud_s}` 完全一致。\n\
                     - 烧录端口被占用：先关闭已打开的串口监视器或诊断读取进程再重试烧录。"
                ),
            )
        }
        ProjectProfile::Monorepo => (
            format!(
                "- 项目形态：`monorepo`（多服务复合工作台）；运行时：`{rt}`。\n\
                 - CPU：2 核及以上；内存：2 GB–4 GB 及以上（按子服务总和预留）；开放端口：{ports_display}。\n\
                 - 已安装 Docker Engine + Docker Compose v2 插件（或 1Panel / 宝塔面板 / Coolify / Dokploy）。",
                rt = if ctx.runtime_kind.is_empty() { "multi-service" } else { &ctx.runtime_kind }
            ),
            "- 多服务联动前请检查各子服务的端口矩阵与共享 `.env` 变量，确认基础依赖服务（数据库/缓存）先于后端 API 与前端 Web 就绪。".to_string(),
            String::new(),
            format!(
                "- 确认所有编排子服务状态均处于 `healthy` / `running`，并逐一探活健康检查端点：\n\
                 ```bash\n\
                 docker compose -p {ns} --env-file .env -f deploy/docker-compose.prod.yml ps\n\
                 curl -i \"http://127.0.0.1:${{APP_PORT:-{primary_port}}}{health_path}\"\n\
                 ```"
            ),
            "- 升级前请先备份 `.env` 与全部跨服务共享数据卷（数据库、缓存与静态文件卷），多服务必须按同一发布版本号联合回滚：".to_string(),
            format!(
                "- 子服务启动依赖竞争：在 `docker-compose.prod.yml` 中确认 `depends_on` 与 `healthcheck` 就绪后重启失败服务。\n\
                 - 多服务端口冲突：核对 `.env` 中各服务端口映射不重叠后执行 `docker compose -p {ns} --env-file .env -f deploy/docker-compose.prod.yml up -d`。\n\
                 - 跨服务代理或 CORS 异常：检查反向代理路由前缀与内部服务域名（勿在容器内互连写 `127.0.0.1`）。"
            ),
        ),
    };

    let services_section = if services_block.is_empty() {
        String::new()
    } else {
        format!("\n### 已声明服务清单（来自 `workspace.toml`）\n{services_block}\n")
    };
    let secret_files_section = if ctx.secret_files.is_empty() {
        String::new()
    } else {
        let mut lines = vec![
            String::new(),
            "### 离线 Compose 密钥文件供给清单（`secrets/*.example` -> `secrets/*`）".to_string(),
            "- 为确保真实密钥绝不进入 `app/` 或离线压缩包，编排文件 `deploy/docker-compose.prod.yml` 已将 `secrets.<key>.file` 统一改写为 `../secrets/<safe_name>`，并仅随包提供占位模板 `secrets/<safe_name>.example`。".to_string(),
            "- 请在目标主机创建真实密钥文件并收紧权限为 `600`（可运行 `sh deploy/init-env.sh` 核对缺口）：".to_string(),
        ];
        let mut cp_cmds = Vec::new();
        for sec in &ctx.secret_files {
            lines.push(format!(
                "  - Secret `{key}`：供给路径 `secrets/{name}`（占位模板 `secrets/{name}.example`，源声明 `{src}`）",
                key = sec.key,
                name = sec.safe_name,
                src = sec.source_rel
            ));
            cp_cmds.push(format!(
                "cp secrets/{name}.example secrets/{name} && chmod 600 secrets/{name}",
                name = sec.safe_name
            ));
        }
        lines.push("```bash".to_string());
        lines.push("chmod 700 secrets".to_string());
        lines.extend(cp_cmds);
        lines.push("```".to_string());
        lines.join("\n")
    };
    let external_resources_section = if ctx.external_shared_resources.is_empty() {
        String::new()
    } else {
        let mut lines = vec![
            String::new(),
            "### 外部共享卷/网络提示（`external: true`）".to_string(),
            format!(
                "- 本编排包含显式标记为 `external: true` 的外部资源；交付包已原样保留其宿主机名称（未添加 `{ns}-` 项目命名空间），请确认目标主机已预先创建且有意跨项目共享："
            ),
        ];
        for ext in &ctx.external_shared_resources {
            let (kind_zh, create_cmd) = if ext.kind == "volume" {
                ("数据卷", format!("docker volume create {}", ext.external_name))
            } else {
                ("网络", format!("docker network create {}", ext.external_name))
            };
            lines.push(format!(
                "  - 外部{kind_zh} `{key}` -> 宿主机名称 `{ext_name}`（若尚未存在可先执行 `{create_cmd}`）",
                key = ext.key,
                ext_name = ext.external_name
            ));
        }
        lines.join("\n")
    };
    let secret_backup_note = if ctx.secret_files.is_empty() {
        String::new()
    } else {
        "\n- 请同步离线备份目标主机上的 `secrets/` 真实密钥文件（权限保持 `600`），勿将其重新打入源码或交付归档。".to_string()
    };
    let extra_start_block = if sec3_extra.is_empty() {
        String::new()
    } else {
        format!("\n{sec3_extra}\n")
    };

    format!(
        "# {name} (v{version}) 部署与运行指南\n\n\
## 1. 服务器最低要求\n\
{sec1_extra}\n\
- 已安装 Docker Engine + Docker Compose v2 插件（或 1Panel / 宝塔面板 / Coolify / Dokploy）。\n\
{services_section}\n\
## 2. 上线前准备清单\n\
- 在交付包解压目录下优先运行离线密钥初始化脚本（自动生成 `.env`、收紧 `chmod 600 .env` 并为内部数据库/缓存/JWT 密码生成高熵随机值）：\n\
```bash\n\
sh deploy/init-env.sh\n\
```\n\
- 若需手动初始化，也可执行以下备用命令并填写真实密钥：\n\
```bash\n\
cp .env.prod.example .env && chmod 600 .env\n\
```\n\
- 若 `init-env.sh` 提示仍有未填写的外部第三方 API Key，请编辑 `.env` 补齐后再启动。\n\
{sec2_extra}{secret_files_section}{external_resources_section}\n\n\
## 3. 快速启动命令（标准 Linux Docker Compose / 1Panel / 宝塔面板 / Coolify / Dokploy）\n\
### 3.1 标准 Linux Docker Compose\n\
1. 上传并解压离线交付包 `{ns}-v{version}-delivery.tar.gz` 至服务器目录（例如 `/srv/{ns}/releases/v{version}`）；\n\
2. 运行 `sh deploy/init-env.sh` 初始化 `.env`，确认外部密钥已填写完整；\n\
3. 启动并构建容器：\n\
```bash\n\
docker compose -p {ns} --env-file .env -f deploy/docker-compose.prod.yml up -d --build\n\
```\n\
- **国内受限网络可选构建镜像加速**（默认不改写海外构建；仅按需通过 `--build-arg` 注入）：\n\
```bash\n\
docker compose -p {ns} --env-file .env -f deploy/docker-compose.prod.yml build \\\n\
  --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple \\\n\
  --build-arg NPM_CONFIG_REGISTRY=https://registry.npmmirror.com \\\n\
  --build-arg GOPROXY=https://goproxy.cn,direct \\\n\
  --build-arg APT_MIRROR=mirrors.tuna.tsinghua.edu.cn \\\n\
  --build-arg ALPINE_MIRROR=mirrors.tuna.tsinghua.edu.cn\n\
```\n\
### 3.2 1Panel 面板离线导入\n\
1. 在 1Panel「主机 -> 文件」上传 `{ns}-v{version}-delivery.tar.gz` 并解压至 `/opt/1panel/apps/{ns}/v{version}`；\n\
2. 打开面板终端进入解压目录执行 `sh deploy/init-env.sh`；\n\
3. 进入「容器 -> 编排 -> 创建编排」，选择路径模式指向 `deploy/docker-compose.prod.yml`，加载同级 `.env` 后启动。\n\
### 3.3 宝塔面板离线导入\n\
1. 在宝塔面板「文件」上传并解压 `{ns}-v{version}-delivery.tar.gz` 至 `/www/wwwroot/{ns}/v{version}`；\n\
2. 在终端执行 `sh deploy/init-env.sh` 生成并检查 `.env`；\n\
3. 进入「Docker -> Compose -> 添加 Compose 项目」，选择 `deploy/docker-compose.prod.yml` 并启动服务。\n\
### 3.4 Coolify / Dokploy 导入\n\
1. 新建 Docker Compose 类型应用，上传/同步本交付目录并指定编排文件路径为 `deploy/docker-compose.prod.yml`；\n\
2. 将 `.env.prod.example` 中的变量（或本地 `sh deploy/init-env.sh` 生成的值）粘贴至面板 Environment Variables；\n\
3. 点击 Deploy 完成离线构建与上线。\n\
{extra_start_block}\n\
## 4. 首次运行验证方法\n\
{sec4_extra}\n\n\
## 5. 数据备份与版本回滚\n\
{sec5_extra}{secret_backup_note}\n\
- 本次发布镜像已按统一部署标识 `{ns}` 与版本号打标（`{ns}:{version}` 或 `{ns}-<service>:{version}`），如需回滚至上一版本 `<prev>`，切换回上一版编排文件重新拉起即可：\n\
```bash\n\
docker compose -p {ns} --env-file .env -f releases/v<prev>/deploy/docker-compose.prod.yml up -d\n\
```\n\n\
## 6. 常见报错速查\n\
{sec6_extra}\n",
        name = project.name,
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha256_file_streaming(path: &Path) -> Result<(String, u64), String> {
    let file = File::open(path).map_err(|e| format!("打开文件失败: {e}"))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("流式读取文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((hex, total_bytes))
}

fn collect_export_manifest_entries(
    root: &Path,
    dir: &Path,
    total_files: &mut u32,
    total_bytes: &mut u64,
    entries_out: &mut Vec<ReleaseExportFileEntry>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("遍历项目目录失败: {e}"))?;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if should_skip_dir(root, dir, &name) {
                continue;
            }
            collect_export_manifest_entries(root, &path, total_files, total_bytes, entries_out)?;
        } else if ft.is_file() {
            if SKIP_APP_FILES.contains(&name.as_str())
                || name == ".env"
                || (name.starts_with(".env.") && !name.ends_with(".example"))
            {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
            *total_files = total_files.saturating_add(1);
            *total_bytes = total_bytes.saturating_add(bytes);
            entries_out.push(ReleaseExportFileEntry {
                path: rel_posix,
                bytes,
            });
        }
    }
    Ok(())
}

/// Compute a pre-export content size manifest (`total_files`, `total_bytes`, top-10 `largest_files`)
/// respecting clean app tree exclusions (`A11`).
pub fn build_release_export_manifest(project_root: &Path) -> Result<ReleaseExportManifest, String> {
    if !project_root.is_dir() {
        return Err(format!("项目目录不存在: {}", project_root.display()));
    }
    let mut total_files: u32 = 0;
    let mut total_bytes: u64 = 0;
    let mut files: Vec<ReleaseExportFileEntry> = Vec::new();
    collect_export_manifest_entries(
        project_root,
        project_root,
        &mut total_files,
        &mut total_bytes,
        &mut files,
    )?;
    files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    files.truncate(10);
    Ok(ReleaseExportManifest {
        total_files,
        total_bytes,
        largest_files: files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use wpmmcc_protocol::{ProjectMode, ProjectProfile};

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-del-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn sample_project() -> WpmmccProject {
        WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_del".into(),
            slug: "shop-web".into(),
            name: "电商演示".into(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: true,
            code_baseline: None,
        }
    }

    #[test]
    fn preflight_detects_secret_and_local_url_and_blocks_bundle() {
        let dir = temp_dir("dirty");
        fs::write(
            dir.join("app.py"),
            "API_KEY = 'sk-testsecretkey1234567890abcd'\nURL = 'http://localhost:8080'\n",
        )
        .unwrap();

        let report = run_release_preflight(&dir);
        assert!(!report.passed);
        assert_eq!(report.error_count, 1);
        assert!(report.findings.iter().any(|f| f.rule == "SECRET_API_KEY"));
        assert!(report.findings.iter().any(|f| f.rule == "HARDCODED_LOCAL_URL"));

        let err = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap_err();
        assert!(err.contains("未通过"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn preflight_distinguishes_compose_http_healthcheck_from_application_urls() {
        let dir = temp_dir("compose-local-urls");
        fs::write(dir.join(".env.prod.example"), "PUBLIC_URL=\n").unwrap();
        fs::write(
            dir.join("compose.yaml"),
            r#"services:
  app:
    image: nginx:1.27-alpine
    environment:
      REDIRECT_URL: http://localhost:8080/
      test: '["CMD", "curl", "http://127.0.0.1:8090/"]'
    healthcheck:
      test: ["CMD", "curl", "-f", "http://127.0.0.1:8080/health"]
"#,
        )
        .unwrap();
        let report = run_release_preflight(&dir);
        let warnings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == "HARDCODED_LOCAL_URL")
            .map(|f| f.line)
            .collect();
        assert_eq!(warnings, [Some(5), Some(6)]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clean_project_builds_standard_bundle_and_excludes_secrets_dir() {
        let dir = temp_dir("clean");
        fs::write(dir.join("index.html"), "<h1>Clean App</h1>").unwrap();
        fs::write(dir.join(".env.prod.example"), "APP_PORT=8080\n").unwrap();
        fs::create_dir_all(dir.join(".wpmmcc-dev")).unwrap();
        fs::write(dir.join(".wpmmcc-dev/internal.txt"), "internal").unwrap();

        let bundle = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        assert!(bundle["manifest_sha256"].as_str().is_some());

        let rel = dir.join("releases/v1.0.0");
        assert!(rel.join("release-manifest.json").is_file());
        assert!(rel.join("DEPLOY.md").is_file());
        assert!(rel.join("deploy/docker-compose.prod.yml").is_file());
        assert!(rel.join("app/index.html").is_file());
        assert!(!rel.join("app/.wpmmcc-dev").exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn export_release_archive_creates_valid_tar_gz_and_preserves_custom_compose() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let dir = temp_dir("export-tgz");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::create_dir_all(dir.join("wp-content/themes/wpmmcc-starter")).unwrap();
        fs::create_dir_all(dir.join("wp-content/plugins")).unwrap();
        fs::write(
            dir.join("wp-content/themes/wpmmcc-starter/index.php"),
            "<?php echo 'hello';\n",
        )
        .unwrap();
        let custom_compose = "services:\n  wordpress:\n    image: docker.io/library/wordpress:php8.3-apache\n    restart: unless-stopped\n    environment:\n      WORDPRESS_DB_PASSWORD: ${WP_DB_PASS:?missing WP_DB_PASS}\n    volumes:\n      - ../wp-content/themes/wpmmcc-starter:/var/www/html/wp-content/themes/wpmmcc-starter\n      - ../wp-content/plugins:/var/www/html/wp-content/plugins\n      - wp_uploads:/var/www/html/wp-content/uploads\n  mariadb:\n    image: docker.io/library/mariadb:11\n    restart: unless-stopped\n    environment:\n      MARIADB_ROOT_PASSWORD: ${WP_DB_ROOT_PASS:?missing WP_DB_ROOT_PASS}\n";
        let custom_caddy = ":8080 {\n  reverse_proxy wordpress:80\n}\n";
        let custom_env = "APP_ENV=production\nWORDPRESS_DB_NAME=custom_wp\n";
        fs::write(dir.join("deploy/docker-compose.yml"), custom_compose).unwrap();
        fs::write(dir.join("deploy/Caddyfile"), custom_caddy).unwrap();
        fs::write(dir.join(".env.prod.example"), custom_env).unwrap();

        let res = export_release_archive(&dir, &sample_project(), "v2.1.0").unwrap();
        assert_eq!(res["version"], "2.1.0");
        assert_eq!(res["exported"], true);
        assert_eq!(res["note"], "L3 人类授权导出已通过");
        assert!(res["archive_bytes"].as_u64().unwrap() > 0);
        assert_eq!(res["sha256"].as_str().unwrap().len(), 64);

        let archive_path = PathBuf::from(res["archive_path"].as_str().unwrap());
        assert!(archive_path.is_file());
        assert!(
            archive_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("shop-web-projdel-v2.1.0-delivery.tar.gz")
        );

        let file = File::open(&archive_path).unwrap();
        let mut archive = tar::Archive::new(GzDecoder::new(file));
        let mut entries = std::collections::BTreeMap::new();
        let mut modes = std::collections::BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let mut e = entry.unwrap();
            let path = e.path().unwrap().to_string_lossy().to_string();
            let mode = e.header().mode().unwrap_or(0);
            modes.insert(path.clone(), mode);
            let mut body = String::new();
            let _ = e.read_to_string(&mut body);
            entries.insert(path, body);
        }

        let adapted_compose = entries
            .get("deploy/docker-compose.prod.yml")
            .expect("docker-compose.prod.yml missing");
        assert!(
            adapted_compose.starts_with("name: shop-web-projdel\n"),
            "missing project name: {adapted_compose}"
        );
        // N-07: init-env.sh must exist in tar with executable 0o755 mode
        assert!(entries.contains_key("deploy/init-env.sh"));
        assert_eq!(modes.get("deploy/init-env.sh").copied(), Some(0o755));
        // N-12: Do NOT blanket-inject `env_file: ../.env` into WordPress/MariaDB services so WP never receives WP_DB_ROOT_PASS!
        assert!(
            !adapted_compose.contains("env_file:"),
            "must not blanket-inject env_file into compose services: {adapted_compose}"
        );
        assert!(
            adapted_compose.contains(
                "- ../app/wp-content/themes/wpmmcc-starter:/var/www/html/wp-content/themes/wpmmcc-starter"
            ),
            "expected rewritten theme bind mount: {adapted_compose}"
        );
        assert!(
            adapted_compose.contains("- ../app/wp-content/plugins:/var/www/html/wp-content/plugins"),
            "expected rewritten plugins bind mount: {adapted_compose}"
        );
        assert!(
            adapted_compose.contains("- wp_uploads:/var/www/html/wp-content/uploads"),
            "named volume must stay unchanged: {adapted_compose}"
        );
        assert_eq!(
            entries.get("deploy/Caddyfile").map(String::as_str),
            Some(custom_caddy)
        );
        let merged_env = entries
            .get(".env.prod.example")
            .expect(".env.prod.example missing");
        assert!(merged_env.contains("APP_ENV=production"));
        assert!(merged_env.contains("WORDPRESS_DB_NAME=custom_wp"));
        assert!(merged_env.contains("WP_DB_PASS="), "merged_env={merged_env}");
        assert!(
            merged_env.contains("WP_DB_ROOT_PASS="),
            "merged_env={merged_env}"
        );
        assert!(entries.contains_key("release-manifest.json"));
        assert!(entries.contains_key("DEPLOY.md"));
        assert!(entries.contains_key("app/wp-content/themes/wpmmcc-starter/index.php"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn empty_project_init_skeleton_is_honestly_rejected_without_fake_dockerfile() {
        let dir = temp_dir("empty-skeleton");
        fs::write(dir.join("wpmmcc.json"), "{\"schema_version\":\"1.0\"}").unwrap();
        fs::write(dir.join("workspace.toml"), "schema_version = \"1.0\"\nprofile = \"web\"\n").unwrap();
        fs::write(dir.join("run.json"), "{\"schema_version\":\"1.0\",\"targets\":[]}").unwrap();
        fs::write(dir.join(".env.prod.example"), "APP_PORT=8080\n").unwrap();
        fs::write(dir.join("AGENTS.md"), "# AGENTS\n").unwrap();

        let err = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap_err();
        assert!(
            err.contains("项目缺少可执行的生产入口或部署声明"),
            "unexpected error: {err}"
        );
        assert!(!dir.join("releases/v1.0.0").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn node_project_generates_real_dockerfile_env_file_and_healthcheck() {
        let dir = temp_dir("node-app");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"shop-web","scripts":{"build":"vite build","start":"node server.js"}}"#,
        )
        .unwrap();
        fs::write(
            dir.join("server.js"),
            "const db = process.env.DATABASE_URL;\nconst sec = process.env.JWT_SECRET;\nconsole.log(Boolean(db), Boolean(sec));\n",
        )
        .unwrap();

        let res = prepare_release_bundle(&dir, &sample_project(), "1.2.0").unwrap();
        assert_eq!(res["runtime_kind"], "node");

        let rel = dir.join("releases/v1.2.0");
        let df = fs::read_to_string(rel.join("deploy/Dockerfile")).unwrap();
        assert!(df.contains("FROM node:22-alpine"), "df={df}");
        assert!(df.contains("RUN npm run build"), "df={df}");
        assert!(df.contains("CMD [\"npm\", \"run\", \"start\"]"), "df={df}");
        assert!(!df.contains("echo shop-web running"));
        assert!(!df.contains("COPY ../app"));

        let compose = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.contains("- ../.env\n"), "compose={compose}");
        assert!(!compose.contains(".env.prod.example"), "compose={compose}");
        assert!(!compose.contains("[\"CMD\", \"true\"]"), "compose={compose}");
        assert!(compose.contains("node -e"), "compose={compose}");

        let env_example = fs::read_to_string(rel.join(".env.prod.example")).unwrap();
        assert!(env_example.contains("DATABASE_URL="), "env={env_example}");
        assert!(env_example.contains("JWT_SECRET="), "env={env_example}");

        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(rel.join("release-manifest.json")).unwrap())
                .unwrap();
        let keys = manifest["required_env_keys"].as_array().unwrap();
        assert!(keys.iter().any(|k| k["key"] == "JWT_SECRET" && k["secret"] == true));
        assert!(keys.iter().any(|k| k["key"] == "DATABASE_URL"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn python_fastapi_static_nginx_rust_and_root_compose_generate_real_bundles() {
        // 1. Python FastAPI
        let py_dir = temp_dir("py-fastapi");
        fs::write(py_dir.join("requirements.txt"), "fastapi==0.115.0\nuvicorn==0.32.0\n").unwrap();
        fs::write(
            py_dir.join("main.py"),
            "import os\nKEY = os.environ.get('OPENAI_API_KEY')\n",
        )
        .unwrap();
        let py_res = prepare_release_bundle(&py_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(py_res["runtime_kind"], "python-asgi");
        let py_df = fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(py_df.contains("FROM python:3.12-slim"));
        assert!(py_df.contains("pip install --no-cache-dir -r requirements.txt"));
        assert!(py_df.contains("uvicorn main:app"));
        let py_compose =
            fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(py_compose.contains("- ../.env\n"));
        assert!(py_compose.contains("urllib.request.urlopen"));
        assert!(!py_compose.contains("[\"CMD\", \"true\"]"));
        let py_env = fs::read_to_string(py_dir.join("releases/v1.0.0/.env.prod.example")).unwrap();
        assert!(py_env.contains("OPENAI_API_KEY="));
        let _ = fs::remove_dir_all(py_dir);

        // 2. Static HTML (nginx)
        let st_dir = temp_dir("static-html");
        fs::write(st_dir.join("index.html"), "<h1>Hello</h1>").unwrap();
        let st_res = prepare_release_bundle(&st_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(st_res["runtime_kind"], "static-nginx");
        let st_df = fs::read_to_string(st_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(st_df.contains("FROM nginx:1.27-alpine"));
        assert!(st_df.contains("COPY --chown=nginx:nginx app/ /usr/share/nginx/html/"));
        let st_compose =
            fs::read_to_string(st_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(st_compose.contains("- ../.env\n"));
        assert!(st_compose.contains("wget -qO-"));
        assert!(!st_compose.contains("[\"CMD\", \"true\"]"));
        let _ = fs::remove_dir_all(st_dir);

        // 3. Rust multi-stage
        let rs_dir = temp_dir("rust-app");
        fs::write(
            rs_dir.join("Cargo.toml"),
            "[package]\nname = \"my-service\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir_all(rs_dir.join("src")).unwrap();
        fs::write(rs_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        let rs_res = prepare_release_bundle(&rs_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(rs_res["runtime_kind"], "rust");
        let rs_df = fs::read_to_string(rs_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(rs_df.contains("FROM rust:1-slim AS builder"));
        assert!(rs_df.contains("FROM debian:bookworm-slim"));
        assert!(rs_df.contains("/usr/local/bin/my-service"));
        let _ = fs::remove_dir_all(rs_dir);

        // 4. Root docker-compose.yml (N-12: preserves explicit env_file rewrite without blanket injection)
        let rc_dir = temp_dir("root-compose");
        fs::write(
            rc_dir.join("docker-compose.yml"),
            "services:\n  api:\n    image: nginx:1.27-alpine\n    env_file:\n      - .env.prod.example\n    environment:\n      API_TOKEN: ${API_TOKEN:?missing}\n",
        )
        .unwrap();
        let rc_res = prepare_release_bundle(&rc_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(rc_res["runtime_kind"], "root-compose");
        let rc_compose =
            fs::read_to_string(rc_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(rc_compose.contains("env_file:\n      - ../.env\n"), "rc_compose={rc_compose}");
        let rc_env = fs::read_to_string(rc_dir.join("releases/v1.0.0/.env.prod.example")).unwrap();
        assert!(rc_env.contains("API_TOKEN="), "rc_env={rc_env}");
        let _ = fs::remove_dir_all(rc_dir);
    }

    #[test]
    fn r17_dockerfile_honors_declared_workspace_runtimes_and_rejects_unsafe_versions() {
        // 1. Python declared via `[services.runtimes]` table -> FROM python:3.11-slim
        let py_dir = temp_dir("r17-py-ver");
        fs::write(
            py_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"api\"\n\n[[services]]\nid = \"api\"\nlabel = \"API\"\nprovider = \"uv\"\n\n[services.runtimes]\npython = \"3.11\"\n",
        )
        .unwrap();
        fs::write(py_dir.join("main.py"), "print('ok')\n").unwrap();
        prepare_release_bundle(&py_dir, &sample_project(), "1.0.0").unwrap();
        let py_df = fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(py_df.contains("FROM python:3.11-slim\n"), "py_df={py_df}");
        let _ = fs::remove_dir_all(py_dir);

        // 2. Node declared via inline `runtimes = { node = "20" }` -> FROM node:20-alpine
        let node_dir = temp_dir("r17-node-ver");
        fs::write(
            node_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nruntimes = { node = \"20\" }\n",
        )
        .unwrap();
        fs::write(
            node_dir.join("package.json"),
            r#"{"name":"web","scripts":{"start":"node index.js"}}"#,
        )
        .unwrap();
        prepare_release_bundle(&node_dir, &sample_project(), "1.0.0").unwrap();
        let node_df =
            fs::read_to_string(node_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(node_df.contains("FROM node:20-alpine\n"), "node_df={node_df}");
        let _ = fs::remove_dir_all(node_dir);

        // 3. Unsafe version string in workspace.toml -> ignored, falls back to safe default 3.12
        let bad_dir = temp_dir("r17-unsafe-ver");
        fs::write(
            bad_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"script\"\n\n[[services]]\nid = \"s\"\nlabel = \"S\"\nprovider = \"uv\"\nruntimes.python = \"3.11-slim; rm -rf /\"\n",
        )
        .unwrap();
        fs::write(bad_dir.join("main.py"), "print('ok')\n").unwrap();
        prepare_release_bundle(&bad_dir, &sample_project(), "1.0.0").unwrap();
        let bad_df = fs::read_to_string(bad_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(bad_df.contains("FROM python:3.12-slim\n"), "bad_df={bad_df}");
        let _ = fs::remove_dir_all(bad_dir);
    }

    #[test]
    fn d1_d3_d8_d9_d10_fullstack_governance_exclusions_preflight_and_backup() {
        // 1. Fullstack web/index.html + services/api/server.py with custom FastAPI variable
        let fs_dir = temp_dir("d3-fullstack");
        fs::create_dir_all(fs_dir.join("web")).unwrap();
        fs::create_dir_all(fs_dir.join("services/api")).unwrap();
        fs::write(fs_dir.join("web/index.html"), "<h1>Fullstack UI</h1>").unwrap();
        fs::write(fs_dir.join("requirements.txt"), "fastapi==0.115.0\nuvicorn==0.32.0\n").unwrap();
        fs::write(
            fs_dir.join("services/api/server.py"),
            "from fastapi import FastAPI\napi_app = FastAPI(title='Demo')\n",
        )
        .unwrap();

        // Add governance dirs & files that must be excluded from app/ (D9)
        for gdir in [
            "issues",
            "board",
            "decisions",
            "knowledge",
            "specs",
            "changes",
            ".agents",
        ] {
            fs::create_dir_all(fs_dir.join(gdir)).unwrap();
            fs::write(fs_dir.join(gdir).join("meta.txt"), "meta").unwrap();
        }
        fs::write(
            fs_dir.join("issues/ISS-001.json"),
            r#"{"issue_id":"ISS-001","status":"open","title":"Fix bug"}"#,
        )
        .unwrap();
        fs::write(
            fs_dir.join("issues/ISS-002.json"),
            r#"{"issue_id":"ISS-002","status":"closed","title":"Done bug"}"#,
        )
        .unwrap();
        fs::write(
            fs_dir.join("board/TASK-001.json"),
            r#"{"card_id":"TASK-001","column":"testing","title":"Pending card"}"#,
        )
        .unwrap();
        fs::write(
            fs_dir.join("board/TASK-002.json"),
            r#"{"card_id":"TASK-002","column":"done","title":"Done card"}"#,
        )
        .unwrap();
        for gfile in ["wpmmcc.json", ".template-lock.json", ".syncignore", "AGENTS.md"] {
            fs::write(fs_dir.join(gfile), "governance").unwrap();
        }

        // Preflight warns on open issues and unverified board cards without blocking
        let preflight = run_release_preflight(&fs_dir);
        assert!(preflight.passed);
        assert!(
            preflight
                .findings
                .iter()
                .any(|f| f.rule == "OPEN_ISSUES_REMAINING" && f.file == "issues/ISS-001.json")
        );
        assert!(
            !preflight
                .findings
                .iter()
                .any(|f| f.file == "issues/ISS-002.json")
        );
        assert!(
            preflight
                .findings
                .iter()
                .any(|f| f.rule == "UNVERIFIED_BOARD_CARDS" && f.file == "board/TASK-001.json")
        );
        assert!(
            !preflight
                .findings
                .iter()
                .any(|f| f.file == "board/TASK-002.json")
        );

        let res = prepare_release_bundle(&fs_dir, &sample_project(), "2.0.0").unwrap();
        assert_eq!(res["runtime_kind"], "python-fullstack");

        let rel = fs_dir.join("releases/v2.0.0");
        let api_df = fs::read_to_string(rel.join("deploy/Dockerfile")).unwrap();
        assert!(
            api_df.contains("uvicorn services.api.server:api_app"),
            "api_df={api_df}"
        );
        let web_df = fs::read_to_string(rel.join("deploy/Dockerfile.web")).unwrap();
        assert!(web_df.contains("FROM nginx:1.27-alpine"));
        assert!(web_df.contains("USER nginx"));
        assert!(
            web_df.contains("COPY --chown=nginx:nginx deploy/nginx.conf /etc/nginx/conf.d/default.conf")
        );
        assert!(web_df.contains("COPY --chown=nginx:nginx app/web/ /usr/share/nginx/html/"));
        let nginx_conf = fs::read_to_string(rel.join("deploy/nginx.conf")).unwrap();
        assert!(nginx_conf.contains("proxy_pass http://api:8080/health"));
        assert!(nginx_conf.contains("proxy_pass http://api:8080;"));

        let compose = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.starts_with("name: shop-web-projdel\n"), "compose={compose}");
        assert!(compose.contains("image: shop-web-projdel-web:2.0.0"), "compose={compose}");
        assert!(compose.contains("image: shop-web-projdel-api:2.0.0"), "compose={compose}");
        assert!(compose.contains("dockerfile: deploy/Dockerfile.web"));
        assert!(compose.contains("dockerfile: deploy/Dockerfile"));
        assert!(compose.contains("/health"), "compose={compose}");

        let deploy_md = fs::read_to_string(rel.join("DEPLOY.md")).unwrap();
        assert!(deploy_md.contains("sh deploy/init-env.sh"));
        assert!(deploy_md.contains("cp .env.prod.example .env"));
        assert!(deploy_md.contains("1Panel") && deploy_md.contains("宝塔面板") && deploy_md.contains("Coolify") && deploy_md.contains("Dokploy"));
        assert!(deploy_md.contains("docker compose -p shop-web-projdel --env-file .env -f deploy/docker-compose.prod.yml up -d --build"));
        assert!(deploy_md.contains("/health"));
        assert!(deploy_md.contains("releases/v<prev>/deploy/docker-compose.prod.yml"));

        // Verify governance dirs/files excluded from app/ (D9)
        for gdir in [
            "issues",
            "board",
            "decisions",
            "knowledge",
            "specs",
            "changes",
            ".agents",
        ] {
            assert!(!rel.join("app").join(gdir).exists(), "{gdir} leaked into app/");
        }
        for gfile in ["wpmmcc.json", ".template-lock.json", ".syncignore", "AGENTS.md"] {
            assert!(!rel.join("app").join(gfile).exists(), "{gfile} leaked into app/");
        }

        // N-14: Place a user-owned file in releases/v2.0.0/, export archive, then re-prepare same version:
        // user file survives, export includes preflight, and real tree + archive backup is created!
        let user_note = rel.join("custom-ops-note.txt");
        fs::write(&user_note, "keep me across rebuilds").unwrap();

        let exp = export_release_archive(&fs_dir, &sample_project(), "2.0.0").unwrap();
        assert_eq!(exp["exported"], true);
        assert_eq!(exp["preflight"]["passed"], true);
        assert_eq!(
            fs::read_to_string(&user_note).unwrap(),
            "keep me across rebuilds",
            "user file in releases/v2.0.0/ must survive export"
        );

        let re_prep = prepare_release_bundle(&fs_dir, &sample_project(), "2.0.0").unwrap();
        assert_eq!(
            fs::read_to_string(&user_note).unwrap(),
            "keep me across rebuilds",
            "user file in releases/v2.0.0/ must survive same-version re-prepare"
        );
        let bk_dir_str = re_prep["backup_dir"]
            .as_str()
            .expect("re-prepare must record backup_dir");
        let bk_dir = PathBuf::from(bk_dir_str);
        assert!(bk_dir.is_dir());
        assert!(bk_dir.join("bundle/release-manifest.json").is_file());
        assert!(bk_dir.join("shop-web-projdel-v2.0.0-delivery.tar.gz").is_file());
        let bk_raw = fs::read_to_string(bk_dir.join("backup-manifest.json")).unwrap();
        assert!(bk_raw.contains("\"version\": \"2.0.0\""));
        assert!(bk_raw.contains("prior_archive_sha256"));
        let _ = fs::remove_dir_all(fs_dir);

        // 2. Vite preview node app passes `--port 8080` and tags image (D1 & D10)
        let vite_dir = temp_dir("d10-vite");
        fs::write(
            vite_dir.join("package.json"),
            r#"{"name":"vite-app","scripts":{"build":"vite build","preview":"vite preview"}}"#,
        )
        .unwrap();
        prepare_release_bundle(&vite_dir, &sample_project(), "1.5.0").unwrap();
        let vite_df = fs::read_to_string(vite_dir.join("releases/v1.5.0/deploy/Dockerfile")).unwrap();
        assert!(
            vite_df.contains(
                r#"CMD ["npm", "run", "preview", "--", "--host", "0.0.0.0", "--port", "8080"]"#
            ),
            "vite_df={vite_df}"
        );
        let vite_compose =
            fs::read_to_string(vite_dir.join("releases/v1.5.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(vite_compose.starts_with("name: shop-web-projdel\n"));
        assert!(vite_compose.contains("image: shop-web-projdel:1.5.0"));
        let _ = fs::remove_dir_all(vite_dir);

        // 3. Root compose rewrites `./<subpath>:/...` -> `../app/<subpath>:/...` and adds `name:` (D2)
        let rc_dir = temp_dir("d2-root-compose");
        fs::create_dir_all(rc_dir.join("static")).unwrap();
        fs::write(rc_dir.join("static/hello.txt"), "hi").unwrap();
        fs::write(
            rc_dir.join("docker-compose.yml"),
            "services:\n  web:\n    image: nginx:1.27-alpine\n    volumes:\n      - ./static:/usr/share/nginx/html:ro\n",
        )
        .unwrap();
        prepare_release_bundle(&rc_dir, &sample_project(), "1.0.0").unwrap();
        let rc_compose =
            fs::read_to_string(rc_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(rc_compose.starts_with("name: shop-web-projdel\n"), "rc_compose={rc_compose}");
        assert!(
            rc_compose.contains("- ../app/static:/usr/share/nginx/html:ro"),
            "rc_compose={rc_compose}"
        );
        let _ = fs::remove_dir_all(rc_dir);
    }

    #[test]
    fn n11_chinese_fallback_slug_derives_unique_compose_namespace_from_project_id() {
        let mut p1 = sample_project();
        p1.slug = "纯中文项目".into();
        p1.project_id = "proj_0192abcd1234".into();

        let mut p2 = sample_project();
        p2.slug = "纯中文项目".into();
        p2.project_id = "proj_0192abcd5678".into();

        let ns1 = effective_deploy_slug(&p1);
        let ns2 = effective_deploy_slug(&p2);
        assert_eq!(ns1, "wpmmcc-abcd1234");
        assert_eq!(ns2, "wpmmcc-abcd5678");
        assert_ne!(ns1, ns2);

        let dir = temp_dir("n11-ns");
        fs::write(dir.join("index.html"), "<h1>你好</h1>").unwrap();
        prepare_release_bundle(&dir, &p1, "1.0.0").unwrap();
        let compose =
            fs::read_to_string(dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.starts_with("name: wpmmcc-abcd1234\n"), "compose={compose}");
        assert!(compose.contains("image: wpmmcc-abcd1234:1.0.0"), "compose={compose}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn n13_monorepo_db_only_compose_generates_complete_web_api_postgres_prod_bundle() {
        let dir = temp_dir("n13-monorepo");
        fs::create_dir_all(dir.join("apps/web")).unwrap();
        fs::create_dir_all(dir.join("services/api")).unwrap();
        fs::create_dir_all(dir.join("deploy")).unwrap();

        fs::write(dir.join("apps/web/index.html"), "<h1>Monorepo Web</h1>").unwrap();
        fs::write(
            dir.join("services/api/server.py"),
            "import http.server, os\nPORT = int(os.environ.get('PORT', '8080'))\nHOST = os.environ.get('BIND_HOST', '127.0.0.1')\n",
        )
        .unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  postgres:\n    image: docker.io/library/postgres:16-alpine\n    environment:\n      POSTGRES_DB: ${POSTGRES_DB:-app_main}\n      POSTGRES_USER: ${POSTGRES_USER:-app_user}\n      POSTGRES_PASSWORD: ${PG_PASS:?missing PG_PASS}\n",
        )
        .unwrap();

        let res = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(res["runtime_kind"], "monorepo-fullstack");

        let rel = dir.join("releases/v1.0.0");
        let compose = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.starts_with("name: shop-web-projdel\n"), "compose={compose}");
        assert!(compose.contains("  postgres:\n"), "compose={compose}");
        assert!(compose.contains("  api:\n"), "compose={compose}");
        assert!(compose.contains("  web:\n"), "compose={compose}");
        assert!(compose.contains("postgres_data:/var/lib/postgresql/data"), "compose={compose}");
        assert!(compose.contains("dockerfile: deploy/Dockerfile.api"), "compose={compose}");
        assert!(compose.contains("dockerfile: deploy/Dockerfile.web"), "compose={compose}");
        assert!(compose.contains("\"${APP_PORT:-8080}:8080\""), "compose={compose}");
        assert!(!compose.contains("env_file:"), "postgres must not receive blanket env_file");

        let api_df = fs::read_to_string(rel.join("deploy/Dockerfile.api")).unwrap();
        assert!(api_df.contains("FROM python:3.12-slim"));
        assert!(api_df.contains("USER appuser"));
        assert!(api_df.contains("ENV HOST=0.0.0.0"));
        assert!(api_df.contains("ENV BIND_HOST=0.0.0.0"));
        assert!(api_df.contains("ENV PORT=8080"));
        assert!(api_df.contains("CMD [\"python3\", \"services/api/server.py\"]"));

        let web_df = fs::read_to_string(rel.join("deploy/Dockerfile.web")).unwrap();
        assert!(web_df.contains("FROM nginx:1.27-alpine"));
        assert!(web_df.contains("USER nginx"));
        assert!(web_df.contains("EXPOSE 8080"));
        assert!(web_df.contains("COPY --chown=nginx:nginx app/apps/web/ /usr/share/nginx/html/"));

        let nginx_conf = fs::read_to_string(rel.join("deploy/nginx.conf")).unwrap();
        assert!(nginx_conf.contains("listen 8080;"));
        assert!(nginx_conf.contains("proxy_pass http://api:8080/health;"));
        assert!(nginx_conf.contains("proxy_pass http://api:8080;"));

        // N-19: `PORT` referenced in server.py MUST NOT emit an empty `PORT=` line!
        let env_example = fs::read_to_string(rel.join(".env.prod.example")).unwrap();
        assert!(
            !env_example.lines().any(|l| l.trim() == "PORT="),
            "must never emit empty PORT= in .env.prod.example:\n{env_example}"
        );
        assert!(env_example.contains("PG_PASS="));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn n14_n18_n19_n25_n28_n30_backup_pruning_nested_dirs_symlinks_build_rewrite_and_non_root_users()
    {
        // 1. N-14: Backup pruning retains at most 5 backups
        let bk_dir = temp_dir("n14-prune");
        fs::write(bk_dir.join("index.html"), "<h1>Hi</h1>").unwrap();
        for _ in 0..8 {
            prepare_release_bundle(&bk_dir, &sample_project(), "1.0.0").unwrap();
        }
        let backups: Vec<_> = fs::read_dir(bk_dir.join(".wpmmcc-dev/artifacts/release-backups"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(backups.len(), MAX_RELEASE_BACKUPS, "must prune to 5 backups");
        let _ = fs::remove_dir_all(bk_dir);

        // 2. N-18 & N-25: Nested `src/board/`, `src/issues/`, `src/specs/`, `src/dist/` MUST be copied,
        //    while root governance dirs and ALL symlinks are skipped!
        let tree_dir = temp_dir("n18-n25-tree");
        let outside_secret = temp_dir("n25-outside");
        fs::write(outside_secret.join("secret.txt"), "API_KEY = 'sk-outside1234567890abcd'\n")
            .unwrap();
        fs::create_dir_all(tree_dir.join("src/board")).unwrap();
        fs::create_dir_all(tree_dir.join("src/issues")).unwrap();
        fs::create_dir_all(tree_dir.join("src/specs")).unwrap();
        fs::create_dir_all(tree_dir.join("src/dist")).unwrap();
        fs::create_dir_all(tree_dir.join("board")).unwrap();
        fs::write(tree_dir.join("board/TASK-1.json"), "{}").unwrap();
        fs::write(tree_dir.join("src/board/kanban.js"), "export const x = process.env.PORT;\n")
            .unwrap();
        fs::write(tree_dir.join("src/issues/list.js"), "export const y = 1;\n").unwrap();
        fs::write(tree_dir.join("src/specs/schema.js"), "export const z = 2;\n").unwrap();
        fs::write(tree_dir.join("src/dist/bundle.js"), "console.log(1);\n").unwrap();
        fs::write(tree_dir.join("index.html"), "<h1>App</h1>").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside_secret.join("secret.txt"),
                tree_dir.join("leaked_link.py"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&outside_secret, tree_dir.join("outside_dir_link")).unwrap();
        }

        // Preflight & bundle MUST NOT follow symlinks to outside_secret!
        let pf = run_release_preflight(&tree_dir);
        assert!(pf.passed, "symlinked external secret must not be followed: {:?}", pf.findings);
        prepare_release_bundle(&tree_dir, &sample_project(), "1.0.0").unwrap();

        let app_out = tree_dir.join("releases/v1.0.0/app");
        assert!(app_out.join("src/board/kanban.js").is_file());
        assert!(app_out.join("src/issues/list.js").is_file());
        assert!(app_out.join("src/specs/schema.js").is_file());
        assert!(app_out.join("src/dist/bundle.js").is_file());
        assert!(!app_out.join("board").exists(), "root board/ must still be skipped");
        assert!(!app_out.join("leaked_link.py").exists(), "file symlink must be skipped");
        assert!(!app_out.join("outside_dir_link").exists(), "dir symlink must be skipped");

        // N-19: default_value_for_env_key("PORT") == Some("8080") and no empty PORT= emitted
        assert_eq!(default_value_for_env_key("PORT").as_deref(), Some("8080"));
        let env_txt = fs::read_to_string(tree_dir.join("releases/v1.0.0/.env.prod.example")).unwrap();
        assert!(!env_txt.lines().any(|l| l.trim() == "PORT="));

        // N-30: static-nginx Dockerfile uses unprivileged USER nginx on port 8080
        let st_df = fs::read_to_string(tree_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(st_df.contains("USER nginx"));
        assert!(st_df.contains("EXPOSE 8080"));
        let st_ng = fs::read_to_string(tree_dir.join("releases/v1.0.0/deploy/nginx.conf")).unwrap();
        assert!(st_ng.contains("listen 8080;"));
        let st_cmp =
            fs::read_to_string(tree_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(st_cmp.contains("\"${APP_PORT:-8080}:8080\""));
        assert!(st_cmp.contains("http://127.0.0.1:8080/"));

        let _ = fs::remove_dir_all(tree_dir);
        let _ = fs::remove_dir_all(outside_secret);

        // 3. N-28: adapt_compose_for_prod rewrites `build:` / `context:` and adds versioned `image:` tags
        let bdir = temp_dir("n28-build");
        fs::write(
            bdir.join("docker-compose.yml"),
            "services:\n  api:\n    build: .\n  worker:\n    build: ./worker\n  web:\n    build:\n      context: ./web\n      dockerfile: Dockerfile\n  db:\n    image: postgres:16-alpine\n",
        )
        .unwrap();
        prepare_release_bundle(&bdir, &sample_project(), "3.2.1").unwrap();
        let adapted =
            fs::read_to_string(bdir.join("releases/v3.2.1/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(adapted.contains("    image: shop-web-projdel-api:3.2.1\n"), "adapted={adapted}");
        assert!(adapted.contains("    build: ../app\n"), "adapted={adapted}");
        assert!(adapted.contains("    image: shop-web-projdel-worker:3.2.1\n"), "adapted={adapted}");
        assert!(adapted.contains("    build: ../app/worker\n"), "adapted={adapted}");
        assert!(adapted.contains("    image: shop-web-projdel-web:3.2.1\n"), "adapted={adapted}");
        assert!(adapted.contains("      context: ../app/web\n"), "adapted={adapted}");
        assert!(!adapted.contains("shop-web-projdel-db:3.2.1"), "db already has image:");
        let _ = fs::remove_dir_all(bdir);

        // 4. N-30: Node, Python, and Rust generated Dockerfiles all drop root privileges via USER
        let node_dir = temp_dir("n30-node");
        fs::write(node_dir.join("package.json"), r#"{"name":"n","scripts":{"start":"node a.js"}}"#)
            .unwrap();
        prepare_release_bundle(&node_dir, &sample_project(), "1.0.0").unwrap();
        let node_df = fs::read_to_string(node_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(node_df.contains("chown -R node:node /app") && node_df.contains("USER node"));
        let _ = fs::remove_dir_all(node_dir);

        let py_dir = temp_dir("n30-py");
        fs::write(py_dir.join("main.py"), "print('ok')\n").unwrap();
        prepare_release_bundle(&py_dir, &sample_project(), "1.0.0").unwrap();
        let py_df = fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(py_df.contains("useradd -r -u 10001 -m appuser") && py_df.contains("USER appuser"));
        let _ = fs::remove_dir_all(py_dir);

        let rs_dir = temp_dir("n30-rs");
        fs::write(
            rs_dir.join("Cargo.toml"),
            "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        prepare_release_bundle(&rs_dir, &sample_project(), "1.0.0").unwrap();
        let rs_df = fs::read_to_string(rs_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(rs_df.contains("useradd -r -u 10001 -m appuser") && rs_df.contains("USER appuser"));
        let _ = fs::remove_dir_all(rs_dir);
    }

    #[test]
    fn r4_01_05_09_effective_deploy_slug_is_lowercase_bounded_idempotent_and_globally_unique() {
        let mk = |slug: &str, pid: &str| {
            let mut p = sample_project();
            p.slug = slug.to_string();
            p.project_id = pid.to_string();
            p
        };

        let s_upper = effective_deploy_slug(&mk("Shop", "proj_0192abcd1111"));
        let s_lower = effective_deploy_slug(&mk("shop", "proj_0192abcd2222"));
        assert_eq!(s_upper, "shop-abcd1111");
        assert_eq!(s_lower, "shop-abcd2222");
        assert_ne!(s_upper, s_lower);

        let s_cn_num = effective_deploy_slug(&mk("项目123", "proj_0192abcd3333"));
        let s_num = effective_deploy_slug(&mk("123", "proj_0192abcd4444"));
        assert_eq!(s_cn_num, "123-abcd3333");
        assert_eq!(s_num, "123-abcd4444");
        assert_ne!(s_cn_num, s_num);

        // Idempotent when already ends with -{tail8} and <= 64 chars
        let already = effective_deploy_slug(&mk("shop-abcd1111", "proj_0192abcd1111"));
        assert_eq!(already, "shop-abcd1111");

        // Long slug truncated to <= 57 chars
        let long_slug = "a".repeat(80);
        let bounded = effective_deploy_slug(&mk(&long_slug, "proj_0192abcd9999"));
        assert!(bounded.len() <= 57, "len={} val={bounded}", bounded.len());
        assert!(bounded.ends_with("-abcd9999"));
        assert!(bounded
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));

        // Empty project_id fallback to 00000000
        let empty_id = effective_deploy_slug(&mk("中文", "---"));
        assert_eq!(empty_id, "wpmmcc-00000000");
    }

    #[test]
    fn r4_02_03_deploy_compose_build_context_rewrite_and_collision_safe_lowercase_images() {
        let dir = temp_dir("r4-02-03");
        fs::create_dir_all(dir.join("deploy/api")).unwrap();
        fs::create_dir_all(dir.join("services/api")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            concat!(
                "services:\n",
                "  MyApi:\n",
                "    build: ./api\n",
                "  myapi:\n",
                "    build:\n",
                "      context: ../services/api\n",
                "  DeploySelf:\n",
                "    build: .\n",
                "  RootApp:\n",
                "    build: ..\n",
            ),
        )
        .unwrap();

        prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        let prod =
            fs::read_to_string(dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();

        // R4-02 relative paths resolved from app/deploy/ relative to releases/v1.0.0/deploy/
        assert!(prod.contains("    build: ../app/deploy/api\n"), "prod={prod}");
        assert!(prod.contains("      context: ../app/services/api\n"), "prod={prod}");
        assert!(prod.contains("    build: ../app/deploy\n"), "prod={prod}");
        assert!(prod.contains("    build: ../app\n"), "prod={prod}");

        // R4-03 lowercase & collision-free image tags for MyApi vs myapi
        let images: Vec<&str> = prod
            .lines()
            .filter_map(|l| l.trim().strip_prefix("image:").map(str::trim))
            .collect();
        assert_eq!(images.len(), 4, "images={images:?}");
        let unique: BTreeSet<&str> = images.iter().copied().collect();
        assert_eq!(unique.len(), 4, "image tags MUST be collision-free: {images:?}");
        for img in &images {
            let repo = img.split(':').next().unwrap();
            assert!(
                repo.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'_' | b'-')),
                "image repo must be strictly lowercase: {img}"
            );
        }
        assert!(images[0].starts_with("shop-web-projdel-myapi:"));
        assert!(
            images[1].starts_with("shop-web-projdel-myapi-") && images[1] != images[0],
            "second colliding service must get 4-hex suffix: {images:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn r4_04_language_aware_monorepo_handles_node_go_and_rejects_unknown_stack() {
        let db_compose = "services:\n  postgres:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_PASSWORD: ${PG_PASS:?missing}\n";

        // 1. Node/TS monorepo API -> node:20-alpine + USER node
        let node_mono = temp_dir("r4-04-node");
        fs::create_dir_all(node_mono.join("apps/web")).unwrap();
        fs::create_dir_all(node_mono.join("services/api")).unwrap();
        fs::create_dir_all(node_mono.join("deploy")).unwrap();
        fs::write(node_mono.join("apps/web/index.html"), "<h1>Web</h1>").unwrap();
        fs::write(node_mono.join("deploy/docker-compose.yml"), db_compose).unwrap();
        fs::write(
            node_mono.join("services/api/package.json"),
            r#"{"name":"api","scripts":{"build":"tsc","start":"node dist/index.js"}}"#,
        )
        .unwrap();
        prepare_release_bundle(&node_mono, &sample_project(), "1.0.0").unwrap();
        let node_df =
            fs::read_to_string(node_mono.join("releases/v1.0.0/deploy/Dockerfile.api")).unwrap();
        assert!(node_df.contains("FROM node:20-alpine"), "node_df={node_df}");
        assert!(node_df.contains("USER node"), "node_df={node_df}");
        assert!(node_df.contains("CMD [\"npm\", \"run\", \"start\"]"), "node_df={node_df}");
        let _ = fs::remove_dir_all(node_mono);

        // 2. Go monorepo API -> multi-stage golang + alpine non-root
        let go_mono = temp_dir("r4-04-go");
        fs::create_dir_all(go_mono.join("apps/web")).unwrap();
        fs::create_dir_all(go_mono.join("services/api")).unwrap();
        fs::create_dir_all(go_mono.join("deploy")).unwrap();
        fs::write(go_mono.join("apps/web/index.html"), "<h1>Web</h1>").unwrap();
        fs::write(go_mono.join("deploy/docker-compose.yml"), db_compose).unwrap();
        fs::write(go_mono.join("services/api/go.mod"), "module example.com/api\n\ngo 1.22\n")
            .unwrap();
        fs::write(go_mono.join("services/api/main.go"), "package main\nfunc main() {}\n").unwrap();
        prepare_release_bundle(&go_mono, &sample_project(), "1.0.0").unwrap();
        let go_df =
            fs::read_to_string(go_mono.join("releases/v1.0.0/deploy/Dockerfile.api")).unwrap();
        assert!(go_df.contains("FROM golang:1.22-alpine AS builder"), "go_df={go_df}");
        assert!(go_df.contains("USER appuser"), "go_df={go_df}");
        assert!(go_df.contains("CMD [\"/usr/local/bin/api\"]"), "go_df={go_df}");
        let _ = fs::remove_dir_all(go_mono);

        // 3. Unsupported / empty services/api -> explicit Err (NEVER fake python3 server.py!)
        let empty_mono = temp_dir("r4-04-unknown");
        fs::create_dir_all(empty_mono.join("apps/web")).unwrap();
        fs::create_dir_all(empty_mono.join("services/api")).unwrap();
        fs::create_dir_all(empty_mono.join("deploy")).unwrap();
        fs::write(empty_mono.join("apps/web/index.html"), "<h1>Web</h1>").unwrap();
        fs::write(empty_mono.join("deploy/docker-compose.yml"), db_compose).unwrap();
        fs::write(empty_mono.join("services/api/README.md"), "# empty\n").unwrap();
        let err = prepare_release_bundle(&empty_mono, &sample_project(), "1.0.0").unwrap_err();
        assert!(
            err.contains("Monorepo services/api 未检测到受支持的语言依赖或启动入口"),
            "err={err}"
        );
        let _ = fs::remove_dir_all(empty_mono);
    }

    #[test]
    fn r4_12_13_n07_export_history_atomic_corrupt_recovery_semver_filter_and_init_env_sh() {
        let dir = temp_dir("r4-12-13-n07");
        fs::write(dir.join("index.html"), "<h1>Offline App</h1>").unwrap();
        fs::write(
            dir.join(".env.prod.example"),
            "APP_PORT=8080\nPG_PASS=\nJWT_SECRET=\nOPENAI_API_KEY=\n",
        )
        .unwrap();

        // Create non-SemVer directory releases/vendor-tools (MUST be ignored!) and valid prerelease dir
        fs::create_dir_all(dir.join("releases/vendor-tools")).unwrap();
        fs::create_dir_all(dir.join("releases/v1.2.3-rc.1")).unwrap();
        assert!(parse_strict_semver_dir("vendor-tools").is_none());
        assert!(parse_strict_semver_dir("v1.2").is_none());
        assert!(parse_strict_semver_dir("v1.2.3-rc.1").is_some());

        // Export v1.0.0 -> appends export-history.json
        let exp = export_release_archive(&dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(exp["compose_project_name"], "shop-web-projdel");

        let report = read_export_history_with_recovery(&dir);
        assert_eq!(report.history.len(), 1);
        assert_eq!(report.history[0].version, "1.0.0");
        assert_eq!(report.history[0].compose_project_name, "shop-web-projdel");
        assert!(report.corrupt_backup_warning.is_none());
        assert!(!report.existing_versions.iter().any(|v| v.contains("endor")));
        assert!(report.existing_versions.contains(&"1.0.0".to_string()));
        assert!(report.existing_versions.contains(&"1.2.3-rc.1".to_string()));
        assert_eq!(report.suggested_next_version, "1.2.4");

        // Corrupt export-history.json -> read backs it up to export-history.corrupt-*.bak and emits warning!
        fs::write(dir.join(".wpmmcc-dev/export-history.json"), "{not-valid-json").unwrap();
        let recovered = read_export_history_with_recovery(&dir);
        assert!(recovered.corrupt_backup_warning.is_some());
        assert!(recovered.history.is_empty());
        let has_bak = fs::read_dir(dir.join(".wpmmcc-dev"))
            .unwrap()
            .flatten()
            .any(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with("export-history.corrupt-") && n.ends_with(".bak")
            });
        assert!(has_bak, "corrupt backup file must exist");

        // Corrupt again and call export_release_archive -> backs up corrupt file and writes clean new record
        fs::write(dir.join(".wpmmcc-dev/export-history.json"), "[[broken").unwrap();
        let exp2 = export_release_archive(&dir, &sample_project(), "1.3.0").unwrap();
        assert!(exp2["history_warning"].as_str().is_some());
        let after = read_export_history_with_recovery(&dir);
        assert_eq!(after.history.len(), 1);
        assert_eq!(after.history[0].version, "1.3.0");
        assert_eq!(after.suggested_next_version, "1.3.1");

        // N-07: Execute generated deploy/init-env.sh on Unix to verify real bootstrap behavior!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let rel = dir.join("releases/v1.3.0");
            let init_sh = rel.join("deploy/init-env.sh");
            assert_eq!(
                fs::metadata(&init_sh).unwrap().permissions().mode() & 0o777,
                0o755
            );
            let out = std::process::Command::new("sh")
                .arg(&init_sh)
                .current_dir(&rel)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "init-env.sh failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            assert!(stdout_str.contains("OPENAI_API_KEY"), "stdout={stdout_str}");
            let env_path = rel.join(".env");
            assert_eq!(
                fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let env_body = fs::read_to_string(&env_path).unwrap();
            assert!(env_body.contains("APP_PORT=8080"));
            assert!(!env_body.lines().any(|l| l == "PG_PASS="), "PG_PASS should be auto-filled: {env_body}");
            assert!(!env_body.lines().any(|l| l == "JWT_SECRET="), "JWT_SECRET should be auto-filled: {env_body}");
            assert!(env_body.lines().any(|l| l == "OPENAI_API_KEY="), "external key must remain empty: {env_body}");
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn m09_rewrites_flow_map_build_dockerfile_and_relative_env_file_closure_without_leaking_secrets(
    ) {
        let dir = temp_dir("m09-flow");
        fs::create_dir_all(dir.join("deploy/worker")).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(dir.join("deploy/Dockerfile"), "FROM alpine:3.20\n").unwrap();
        fs::write(dir.join("deploy/worker/Dockerfile.worker"), "FROM alpine:3.20\n").unwrap();
        fs::write(dir.join("deploy/settings.env"), "APP_MODE=production\n").unwrap();
        fs::write(dir.join("config/common.env"), "LOG_LEVEL=info\n").unwrap();
        fs::write(dir.join(".env.prod.example"), "APP_PORT=8080\n").unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            concat!(
                "services:\n",
                "  api:\n",
                "    build: { context: .., dockerfile: deploy/Dockerfile }\n",
                "    env_file: ./settings.env\n",
                "  worker:\n",
                "    build: { context: ./worker, dockerfile: Dockerfile.worker }\n",
                "    env_file:\n",
                "      - path: ../config/common.env\n",
                "        required: true\n",
                "      - ../.env.prod.example\n",
            ),
        )
        .unwrap();

        let exp = export_release_archive(&dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(exp["exported"], true);
        let rel = dir.join("releases/v1.0.0");
        let prod = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        assert!(
            !prod.contains("{context:") && !prod.contains("deploy/{context:"),
            "flow-map build must not be corrupted: {prod}"
        );
        assert!(
            prod.contains("context: ../app\n") && prod.contains("dockerfile: deploy/Dockerfile\n"),
            "api flow-map build not rewritten cleanly: {prod}"
        );
        assert!(
            prod.contains("context: ../app/deploy/worker\n")
                && prod.contains("dockerfile: Dockerfile.worker\n"),
            "worker flow-map build not rewritten cleanly: {prod}"
        );
        assert!(
            prod.contains("../app/deploy/settings.env"),
            "relative env_file ./settings.env not rewritten: {prod}"
        );
        assert!(
            prod.contains("../app/config/common.env"),
            "relative env_file ../config/common.env not rewritten: {prod}"
        );
        assert!(
            prod.contains("../.env"),
            ".env.prod.example not rewritten to ../.env: {prod}"
        );
        assert!(rel.join("app/deploy/settings.env").is_file());
        assert!(rel.join("app/config/common.env").is_file());
        assert!(rel.join("app/deploy/Dockerfile").is_file());
        assert!(rel.join("app/deploy/worker/Dockerfile.worker").is_file());

        // Negative security checks: `..` escape and secret env_file must be rejected
        let esc_dir = temp_dir("m09-escape");
        fs::create_dir_all(esc_dir.join("deploy")).unwrap();
        fs::write(
            esc_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n    env_file: ../../../etc/passwd\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&esc_dir, &sample_project(), "1.0.0").is_err(),
            "escaping relative env_file must be rejected"
        );
        let _ = fs::remove_dir_all(esc_dir);

        let sec_dir = temp_dir("m09-secret-env");
        fs::create_dir_all(sec_dir.join("deploy")).unwrap();
        fs::write(
            sec_dir.join("deploy/secret.env"),
            "API_KEY=sk-secretvalue1234567890abcd\n",
        )
        .unwrap();
        fs::write(
            sec_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n    env_file: ./secret.env\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&sec_dir, &sample_project(), "1.0.0").is_err(),
            "secret-containing env_file must be rejected"
        );
        assert!(
            !sec_dir.join("releases/v1.0.0/app/deploy/secret.env").exists(),
            "secret.env must never be copied into app/"
        );
        let _ = fs::remove_dir_all(sec_dir);

        let dotenv_dir = temp_dir("m09-real-dotenv");
        fs::create_dir_all(dotenv_dir.join("deploy")).unwrap();
        fs::write(dotenv_dir.join("deploy/.env"), "PLAIN_LOCAL=1\n").unwrap();
        fs::write(
            dotenv_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n    env_file: ./.env\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&dotenv_dir, &sample_project(), "1.0.0").is_err(),
            "referencing real .env on disk must be rejected"
        );
        assert!(
            !dotenv_dir.join("releases/v1.0.0/app/deploy/.env").exists(),
            ".env must never be copied into app/"
        );
        let _ = fs::remove_dir_all(dotenv_dir);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn m10_explicit_source_compose_name_is_overridden_for_cross_project_isolation() {
        let dir1 = temp_dir("m10-p1");
        let dir2 = temp_dir("m10-p2");
        let compose_src =
            "name: shared-demo\nservices:\n  web:\n    container_name: shared-web\n    build: .\n";
        fs::write(dir1.join("docker-compose.yml"), compose_src).unwrap();
        fs::write(dir2.join("docker-compose.yml"), compose_src).unwrap();

        let mut p1 = sample_project();
        p1.project_id = "proj_0192abcd1111".into();
        p1.slug = "demo".into();
        let mut p2 = sample_project();
        p2.project_id = "proj_0192abcd2222".into();
        p2.slug = "demo".into();

        let exp1 = export_release_archive(&dir1, &p1, "1.0.0").unwrap();
        let exp2 = export_release_archive(&dir2, &p2, "1.0.0").unwrap();
        assert_eq!(exp1["compose_project_name"], "demo-abcd1111");
        assert_eq!(exp2["compose_project_name"], "demo-abcd2222");

        let prod1 =
            fs::read_to_string(dir1.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        let prod2 =
            fs::read_to_string(dir2.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        assert!(
            prod1.starts_with("name: demo-abcd1111\n") && !prod1.contains("name: shared-demo"),
            "prod1 kept source compose name: {prod1}"
        );
        assert!(
            prod2.starts_with("name: demo-abcd2222\n") && !prod2.contains("name: shared-demo"),
            "prod2 kept source compose name: {prod2}"
        );
        assert!(
            prod1.contains("container_name: demo-abcd1111-shared-web"),
            "prod1 container_name must be namespaced: {prod1}"
        );
        assert!(
            prod2.contains("container_name: demo-abcd2222-shared-web"),
            "prod2 container_name must be namespaced: {prod2}"
        );

        let manifest1: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir1.join("releases/v1.0.0/release-manifest.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest1["deploy_slug"], "demo-abcd1111");
        assert_eq!(manifest1["compose_project_name"], "demo-abcd1111");
        assert!(
            manifest1["deploy_entry"]["up_command"]
                .as_str()
                .unwrap_or("")
                .contains("-p demo-abcd1111")
        );

        let hist1 = read_export_history_with_recovery(&dir1);
        assert_eq!(hist1.history[0].compose_project_name, "demo-abcd1111");

        let deploy_md1 = fs::read_to_string(dir1.join("releases/v1.0.0/DEPLOY.md")).unwrap();
        let init_sh1 =
            fs::read_to_string(dir1.join("releases/v1.0.0/deploy/init-env.sh")).unwrap();
        assert!(
            deploy_md1.contains("-p demo-abcd1111"),
            "DEPLOY.md must pass -p demo-abcd1111: {deploy_md1}"
        );
        assert!(
            init_sh1.contains("-p demo-abcd1111"),
            "init-env.sh must pass -p demo-abcd1111: {init_sh1}"
        );

        let _ = fs::remove_dir_all(dir1);
        let _ = fs::remove_dir_all(dir2);
    }

    #[cfg(unix)]
    #[test]
    fn m09_rejects_intermediate_symlink_directory_escape_in_env_file_dockerfile_and_volumes() {
        let outside = temp_dir("m09-sym-outside");
        fs::write(outside.join("outside.env"), "HOST_DATA=123\n").unwrap();
        fs::write(outside.join("Dockerfile.leak"), "FROM alpine:3.20\n").unwrap();

        // 1. Intermediate symlink directory in `env_file`
        let env_dir = temp_dir("m09-sym-env");
        fs::create_dir_all(env_dir.join("deploy")).unwrap();
        std::os::unix::fs::symlink(&outside, env_dir.join("deploy/symdir")).unwrap();
        fs::write(
            env_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n    env_file: ./symdir/outside.env\n",
        )
        .unwrap();
        assert!(
            export_release_archive(&env_dir, &sample_project(), "1.0.0").is_err(),
            "intermediate symlink directory in env_file must be rejected"
        );
        assert!(
            !env_dir
                .join("releases/v1.0.0/app/deploy/symdir/outside.env")
                .exists(),
            "outside.env via intermediate symlink must never be copied into app/"
        );
        let _ = fs::remove_dir_all(env_dir);

        // 2. Intermediate symlink directory in `build.dockerfile`
        let df_dir = temp_dir("m09-sym-df");
        fs::create_dir_all(df_dir.join("deploy")).unwrap();
        std::os::unix::fs::symlink(&outside, df_dir.join("deploy/symdir")).unwrap();
        fs::write(
            df_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    build: { context: ., dockerfile: ./symdir/Dockerfile.leak }\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&df_dir, &sample_project(), "1.0.0").is_err(),
            "intermediate symlink directory in build.dockerfile must be rejected"
        );
        assert!(
            !df_dir
                .join("releases/v1.0.0/app/deploy/symdir/Dockerfile.leak")
                .exists(),
            "Dockerfile.leak via intermediate symlink must never be copied into app/"
        );
        let _ = fs::remove_dir_all(df_dir);

        // 3. Intermediate symlink directory in `volumes` even when leaf `data` does not exist yet
        let vol_dir = temp_dir("m09-sym-vol");
        fs::create_dir_all(vol_dir.join("deploy")).unwrap();
        std::os::unix::fs::symlink(&outside, vol_dir.join("deploy/symdir")).unwrap();
        fs::write(
            vol_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n    volumes:\n      - ./symdir/nonexistent_data:/data\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&vol_dir, &sample_project(), "1.0.0").is_err(),
            "intermediate symlink directory in volumes must be rejected even if leaf does not exist"
        );
        let _ = fs::remove_dir_all(vol_dir);

        // 4. Intermediate symlink directory in `build.context`
        let ctx_dir = temp_dir("m09-sym-ctx");
        fs::create_dir_all(ctx_dir.join("deploy")).unwrap();
        std::os::unix::fs::symlink(&outside, ctx_dir.join("deploy/symdir")).unwrap();
        fs::write(
            ctx_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    build: { context: ./symdir/sub }\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&ctx_dir, &sample_project(), "1.0.0").is_err(),
            "intermediate symlink directory in build.context must be rejected"
        );
        let _ = fs::remove_dir_all(ctx_dir);

        // 5. Intermediate symlink directory in `configs.file` and `extends.file`
        let cfg_dir = temp_dir("m09-sym-cfg");
        fs::create_dir_all(cfg_dir.join("deploy")).unwrap();
        std::os::unix::fs::symlink(&outside, cfg_dir.join("deploy/symdir")).unwrap();
        fs::write(
            cfg_dir.join("deploy/docker-compose.yml"),
            "configs:\n  app_cfg:\n    file: ./symdir/outside.env\nservices:\n  api:\n    image: alpine:3.20\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&cfg_dir, &sample_project(), "1.0.0").is_err(),
            "intermediate symlink directory in configs.file must be rejected"
        );
        let _ = fs::remove_dir_all(cfg_dir);

        let ext_dir = temp_dir("m09-sym-ext");
        fs::create_dir_all(ext_dir.join("deploy")).unwrap();
        std::os::unix::fs::symlink(&outside, ext_dir.join("deploy/symdir")).unwrap();
        fs::write(
            ext_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    extends:\n      file: ./symdir/outside.env\n      service: base\n",
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&ext_dir, &sample_project(), "1.0.0").is_err(),
            "intermediate symlink directory in extends.file must be rejected"
        );
        let _ = fs::remove_dir_all(ext_dir);

        let _ = fs::remove_dir_all(outside);
    }

    #[cfg(unix)]
    #[test]
    fn m09_rejects_symlinked_deploy_dir_and_root_compose_entrypoints() {
        let outside = temp_dir("m09-ep-outside");
        fs::write(
            outside.join("docker-compose.yml"),
            "services:\n  web:\n    image: nginx:alpine\n",
        )
        .unwrap();
        fs::write(outside.join("Dockerfile"), "FROM alpine:3.20\n# LEAKED_DOCKERFILE\n").unwrap();
        fs::write(outside.join("Caddyfile"), "localhost { respond \"LEAKED_CADDY\" }\n").unwrap();

        // 1. project_root/deploy -> outside_dir (symlinked deploy dir itself)
        let sym_deploy_dir = temp_dir("m09-sym-deploy-dir");
        std::os::unix::fs::symlink(&outside, sym_deploy_dir.join("deploy")).unwrap();
        let pf = run_release_preflight(&sym_deploy_dir);
        assert!(
            !pf.passed,
            "preflight must reject symlinked deploy/ directory: {:?}",
            pf.findings
        );
        assert!(
            detect_deployment_plan(&sym_deploy_dir, &sample_project(), "1.0.0").is_err(),
            "detect_deployment_plan must reject symlinked deploy/ directory"
        );
        assert!(
            export_release_archive(&sym_deploy_dir, &sample_project(), "1.0.0").is_err(),
            "export_release_archive must reject symlinked deploy/ directory"
        );
        assert!(
            !sym_deploy_dir
                .join("releases/v1.0.0/deploy/Caddyfile")
                .exists(),
            "leaked Caddyfile must never be copied"
        );
        let _ = fs::remove_dir_all(sym_deploy_dir);

        // 2. project_root/docker-compose.yml -> outside/docker-compose.yml (symlinked root compose)
        let sym_root_compose = temp_dir("m09-sym-root-compose");
        std::os::unix::fs::symlink(
            outside.join("docker-compose.yml"),
            sym_root_compose.join("docker-compose.yml"),
        )
        .unwrap();
        let pf2 = run_release_preflight(&sym_root_compose);
        assert!(
            !pf2.passed,
            "preflight must reject symlinked root docker-compose.yml: {:?}",
            pf2.findings
        );
        assert!(
            detect_deployment_plan(&sym_root_compose, &sample_project(), "1.0.0").is_err(),
            "detect_deployment_plan must reject symlinked root docker-compose.yml"
        );
        assert!(
            prepare_release_bundle(&sym_root_compose, &sample_project(), "1.0.0").is_err(),
            "prepare_release_bundle must reject symlinked root docker-compose.yml"
        );
        let _ = fs::remove_dir_all(sym_root_compose);

        // 3. Real deploy/ dir with symlinked deploy/Caddyfile
        let sym_caddy = temp_dir("m09-sym-caddy");
        fs::create_dir_all(sym_caddy.join("deploy")).unwrap();
        fs::write(
            sym_caddy.join("deploy/docker-compose.yml"),
            "services:\n  web:\n    image: nginx:alpine\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            outside.join("Caddyfile"),
            sym_caddy.join("deploy/Caddyfile"),
        )
        .unwrap();
        assert!(
            prepare_release_bundle(&sym_caddy, &sample_project(), "1.0.0").is_err(),
            "symlinked deploy/Caddyfile must be rejected"
        );
        assert!(
            !sym_caddy.join("releases/v1.0.0/deploy/Caddyfile").exists(),
            "symlinked Caddyfile must never be copied"
        );
        let _ = fs::remove_dir_all(sym_caddy);

        let _ = fs::remove_dir_all(outside);
    }

    #[test]
    fn m09_dist_static_root_rejects_secrets_dotenv_and_symlinks_while_allowing_clean_dist() {
        // 1. dist/index.html + dist/secret.js -> MUST fail preflight & bundle/export
        let sec_dir = temp_dir("m09-dist-secret");
        fs::create_dir_all(sec_dir.join("dist")).unwrap();
        fs::write(sec_dir.join("dist/index.html"), "<html>ok</html>\n").unwrap();
        fs::write(
            sec_dir.join("dist/secret.js"),
            "export const KEY = \"sk-proj-secret1234567890abcdef\";\n",
        )
        .unwrap();
        let pf_sec = run_release_preflight(&sec_dir);
        assert!(
            !pf_sec.passed,
            "preflight must fail when dist/secret.js contains plaintext secret: {:?}",
            pf_sec.findings
        );
        assert!(
            export_release_archive(&sec_dir, &sample_project(), "1.0.0").is_err(),
            "export_release_archive must reject dist/ containing plaintext secret"
        );
        assert!(
            !sec_dir.join("releases/v1.0.0/app/dist/secret.js").exists(),
            "dist/secret.js must never be copied into app/dist/"
        );
        let _ = fs::remove_dir_all(sec_dir);

        // 2. dist/index.html + dist/.env -> MUST fail preflight & bundle
        let env_dir = temp_dir("m09-dist-dotenv");
        fs::create_dir_all(env_dir.join("dist")).unwrap();
        fs::write(env_dir.join("dist/index.html"), "<html>ok</html>\n").unwrap();
        fs::write(env_dir.join("dist/.env"), "API_TOKEN=secret\n").unwrap();
        let pf_env = run_release_preflight(&env_dir);
        assert!(
            !pf_env.passed && pf_env.error_count > 0,
            "preflight must fail when dist/.env exists: {:?}",
            pf_env.findings
        );
        assert!(
            prepare_release_bundle(&env_dir, &sample_project(), "1.0.0").is_err(),
            "prepare_release_bundle must reject dist/.env"
        );
        let _ = fs::remove_dir_all(env_dir);

        // 2b. dist/index.html + symlink inside dist/ -> MUST fail preflight & bundle
        #[cfg(unix)]
        {
            let outside = temp_dir("m09-dist-sym-outside");
            fs::write(outside.join("leak.js"), "console.log('leak');\n").unwrap();
            let sym_dist = temp_dir("m09-dist-sym");
            fs::create_dir_all(sym_dist.join("dist")).unwrap();
            fs::write(sym_dist.join("dist/index.html"), "<html>ok</html>\n").unwrap();
            std::os::unix::fs::symlink(outside.join("leak.js"), sym_dist.join("dist/leak.js"))
                .unwrap();
            let pf_sym = run_release_preflight(&sym_dist);
            assert!(
                !pf_sym.passed,
                "preflight must reject symlink inside dist/: {:?}",
                pf_sym.findings
            );
            assert!(
                prepare_release_bundle(&sym_dist, &sample_project(), "1.0.0").is_err(),
                "prepare_release_bundle must reject symlink inside dist/"
            );
            let _ = fs::remove_dir_all(sym_dist);
            let _ = fs::remove_dir_all(outside);
        }

        // 3. Clean dist/index.html + dist/app.js -> MUST pass preflight and package cleanly
        let clean_dir = temp_dir("m09-dist-clean");
        fs::create_dir_all(clean_dir.join("dist")).unwrap();
        fs::write(clean_dir.join("dist/index.html"), "<html>clean</html>\n").unwrap();
        fs::write(clean_dir.join("dist/app.js"), "console.log('hello');\n").unwrap();
        let pf_clean = run_release_preflight(&clean_dir);
        assert!(
            pf_clean.passed,
            "clean dist/ must pass preflight: {:?}",
            pf_clean.findings
        );
        let exp = export_release_archive(&clean_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(exp["exported"], true);
        assert!(clean_dir.join("releases/v1.0.0/app/dist/index.html").is_file());
        assert!(clean_dir.join("releases/v1.0.0/app/dist/app.js").is_file());
        let _ = fs::remove_dir_all(clean_dir);
    }

    #[test]
    fn deploy_md_tailors_all_six_profiles_and_stays_strictly_offline() {
        let required_headings = [
            "## 1. 服务器最低要求",
            "## 2. 上线前准备清单",
            "## 3. 快速启动命令（标准 Linux Docker Compose / 1Panel / 宝塔面板 / Coolify / Dokploy）",
            "## 4. 首次运行验证方法",
            "## 5. 数据备份与版本回滚",
            "## 6. 常见报错速查",
        ];
        let forbidden_remote_tokens = [
            "SSH 私钥",
            "ssh-rsa",
            "panel_token",
            "1Panel API",
            "宝塔 API",
            "release.trigger",
        ];

        // 1. AiLlm with WorkspaceRecipe (ollama models + VRAM + models.lock)
        let ai_dir = temp_dir("deploy-md-aillm");
        fs::write(
            ai_dir.join("workspace.toml"),
            r#"
schema_version = "1.0"
profile = "ai-llm"

[extensions]
min_vram_gb = 12
gpu_backends = ["cuda", "metal"]

[[services]]
id = "ollama"
label = "Ollama"
provider = "ollama"
port = 11434
models = ["qwen2.5:7b", "bge-m3"]
health_url = "http://127.0.0.1:11434/api/tags"
"#,
        )
        .unwrap();
        fs::write(ai_dir.join("models.lock"), "qwen2.5:7b\n").unwrap();
        let mut ai_proj = sample_project();
        ai_proj.profile = ProjectProfile::AiLlm;
        let expected_p = format!("-p {}", effective_deploy_slug(&ai_proj));
        let ai_ctx = collect_deploy_guide_context(&ai_dir, "ai-llm", &[]);
        let ai_md = render_deploy_md_with_context(&ai_proj, "1.0.0", "/health", &ai_ctx);
        for h in required_headings {
            assert!(ai_md.contains(h), "AiLlm missing heading {h}");
        }
        assert!(ai_md.contains(&expected_p));
        assert!(ai_md.contains("qwen2.5:7b"));
        assert!(ai_md.contains("models.lock"));
        assert!(ai_md.contains("显存（VRAM）：12"));
        assert!(ai_md.contains("cuda / metal"));

        // 2. Script with schedule.example & run.json
        let script_dir = temp_dir("deploy-md-script");
        fs::write(script_dir.join("schedule.example"), "0 2 * * *\n").unwrap();
        fs::write(script_dir.join("run.json"), "{\"schema_version\":\"1.0\",\"targets\":[]}\n").unwrap();
        let mut script_proj = sample_project();
        script_proj.profile = ProjectProfile::Script;
        let script_ctx = collect_deploy_guide_context(&script_dir, "python-uv", &[]);
        let script_md = render_deploy_md_with_context(&script_proj, "1.0.0", "/health", &script_ctx);
        assert!(script_md.contains("schedule.example"));
        assert!(script_md.contains("cron"));
        assert!(script_md.contains("--self-check"));

        // 3. Hardware with platformio.ini & deploy/firmware
        let hw_dir = temp_dir("deploy-md-hw");
        fs::create_dir_all(hw_dir.join("deploy/firmware")).unwrap();
        fs::write(hw_dir.join("platformio.ini"), "[env:esp32]\n").unwrap();
        fs::write(
            hw_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"hardware\"\n[extensions]\nfqbn = \"esp32:esp32:esp32s3\"\nbaud = 921600\n",
        )
        .unwrap();
        let mut hw_proj = sample_project();
        hw_proj.profile = ProjectProfile::Hardware;
        let hw_ctx = collect_deploy_guide_context(&hw_dir, "hardware", &[]);
        let hw_md = render_deploy_md_with_context(&hw_proj, "1.0.0", "/health", &hw_ctx);
        assert!(hw_md.contains("esp32:esp32:esp32s3"));
        assert!(hw_md.contains("921600"));
        assert!(hw_md.contains("deploy/firmware/"));
        assert!(hw_md.contains("udev"));

        // 4. Web, App, Monorepo
        for prof in [ProjectProfile::Web, ProjectProfile::App, ProjectProfile::Monorepo] {
            let mut p = sample_project();
            p.profile = prof;
            let md = render_deploy_md_with_context(&p, "1.0.0", "/health", &DeployGuideContext::default());
            for h in required_headings {
                assert!(md.contains(h), "{prof:?} missing heading {h}");
            }
            assert!(md.contains(&expected_p));
            for bad in forbidden_remote_tokens {
                assert!(!md.contains(bad), "{prof:?} leaked remote token {bad}");
            }
        }
        for bad in forbidden_remote_tokens {
            assert!(!ai_md.contains(bad));
            assert!(!script_md.contains(bad));
            assert!(!hw_md.contains(bad));
        }

        let _ = fs::remove_dir_all(ai_dir);
        let _ = fs::remove_dir_all(script_dir);
        let _ = fs::remove_dir_all(hw_dir);
    }

    fn yaml_map_lookup<'a>(val: &'a YamlValue, path: &[&str]) -> Option<&'a YamlValue> {
        let mut cur = val;
        for key in path {
            let YamlValue::Mapping(entries) = cur else {
                return None;
            };
            cur = entries.iter().find_map(|(k, v)| (k == key).then_some(v))?;
        }
        Some(cur)
    }

    fn yaml_scalar_str<'a>(val: &'a YamlValue, path: &[&str]) -> Option<&'a str> {
        match yaml_map_lookup(val, path)? {
            YamlValue::Scalar(sc) => Some(sc.value.as_str()),
            _ => None,
        }
    }

    #[test]
    fn r03_preserves_yaml_block_scalars_indentation_blank_lines_and_chomping_across_rewrite() {
        let dir = temp_dir("r03-block-scalars");
        let source_compose = concat!(
            "services:\n",
            "  app:\n",
            "    image: alpine:3.20\n",
            "    environment:\n",
            "      CONFIG: |-\n",
            "        server:\n",
            "          port: 8080\n",
            "          # nested comment must survive\n",
            "          tls:\n",
            "            enabled: true\n",
            "\n",
            "        client:\n",
            "          timeout: 5s\n",
            "      SCRIPT: |\n",
            "        #!/bin/sh\n",
            "        # keep shell comment\n",
            "        if true; then\n",
            "          echo \"ok\"\n",
            "        fi\n",
            "\n",
            "        echo \"done\"\n",
            "      KEEP_BLOCK: |+\n",
            "        alpha\n",
            "          beta\n",
            "\n",
            "      FOLDED_CLIP: >\n",
            "        first line\n",
            "        second line\n",
            "\n",
            "        third paragraph\n",
            "          indented:\n",
            "            nested: 1\n",
            "\n",
            "        final line\n",
            "      FOLDED_STRIP: >-\n",
            "        hello\n",
            "        world\n",
            "      FOLDED_KEEP: >+\n",
            "        keep\n",
            "        folded\n",
            "\n",
            "      LEADING_INDENT: |2-\n",
            "          two-leading-spaces\n",
            "        zero-leading-spaces\n",
            "      LEADING_BLANK: |-\n",
            "\n",
            "        after-blank\n",
            "          deeper\n",
            "    entrypoint:\n",
            "      - sh\n",
            "      - -c\n",
            "      - |-\n",
            "        set -eu\n",
            "        if [ -n \"$CONFIG\" ]; then\n",
            "          echo ok\n",
            "        fi\n",
            "configs:\n",
            "  inline_cfg:\n",
            "    content: |-\n",
            "      root:\n",
            "        child: 1\n",
        );
        fs::write(dir.join("docker-compose.yml"), source_compose).unwrap();

        let src_doc = parse_compose_yaml(source_compose).expect("source compose must parse");
        prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        let prod_raw =
            fs::read_to_string(dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        let dst_doc = parse_compose_yaml(&prod_raw).expect("rewritten compose must parse");

        // Exact semantic verification for every block scalar style & chomping indicator
        let expected_env: &[(&str, &str)] = &[
            (
                "CONFIG",
                "server:\n  port: 8080\n  # nested comment must survive\n  tls:\n    enabled: true\n\nclient:\n  timeout: 5s",
            ),
            (
                "SCRIPT",
                "#!/bin/sh\n# keep shell comment\nif true; then\n  echo \"ok\"\nfi\n\necho \"done\"\n",
            ),
            ("KEEP_BLOCK", "alpha\n  beta\n\n"),
            (
                "FOLDED_CLIP",
                "first line second line\nthird paragraph\n  indented:\n    nested: 1\n\nfinal line\n",
            ),
            ("FOLDED_STRIP", "hello world"),
            ("FOLDED_KEEP", "keep folded\n\n"),
            ("LEADING_INDENT", "  two-leading-spaces\nzero-leading-spaces"),
            ("LEADING_BLANK", "\nafter-blank\n  deeper"),
        ];

        for (key, expected) in expected_env {
            let src_val = yaml_scalar_str(&src_doc, &["services", "app", "environment", key])
                .unwrap_or_else(|| panic!("missing source env {key}"));
            let dst_val = yaml_scalar_str(&dst_doc, &["services", "app", "environment", key])
                .unwrap_or_else(|| panic!("missing rewritten env {key} in:\n{prod_raw}"));
            assert_eq!(src_val, *expected, "source parsed value mismatch for {key}");
            assert_eq!(
                dst_val, src_val,
                "rewritten parsed value diverged from source for {key}:\n{prod_raw}"
            );
        }

        // Verify sequence block scalar (`entrypoint[2]`) preserved before vs after rewrite
        let YamlValue::Sequence(src_ep) =
            yaml_map_lookup(&src_doc, &["services", "app", "entrypoint"]).unwrap()
        else {
            panic!("expected entrypoint sequence");
        };
        let YamlValue::Sequence(dst_ep) =
            yaml_map_lookup(&dst_doc, &["services", "app", "entrypoint"]).unwrap()
        else {
            panic!("expected rewritten entrypoint sequence");
        };
        assert_eq!(src_ep.len(), 3);
        assert_eq!(dst_ep, src_ep, "entrypoint block scalar diverged:\n{prod_raw}");

        // Verify top-level configs inline content block scalar preserved before vs after rewrite
        let src_cfg = yaml_scalar_str(&src_doc, &["configs", "inline_cfg", "content"]).unwrap();
        let dst_cfg = yaml_scalar_str(&dst_doc, &["configs", "inline_cfg", "content"]).unwrap();
        assert_eq!(src_cfg, "root:\n  child: 1");
        assert_eq!(dst_cfg, src_cfg);

        // Verify emitted YAML keeps literal block formatting with nested indentation intact
        assert!(
            prod_raw.contains("      CONFIG: |-\n        server:\n          port: 8080\n"),
            "emitted compose must keep block scalar indentation:\n{prod_raw}"
        );
        assert!(
            prod_raw.contains("      LEADING_INDENT: |2-\n          two-leading-spaces\n        zero-leading-spaces\n"),
            "emitted compose must emit explicit indent indicator when first line has leading spaces:\n{prod_raw}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn r04_namespaces_non_external_volumes_and_networks_while_preserving_external_with_advisories() {
        let dir1 = temp_dir("r04-p1");
        let dir2 = temp_dir("r04-p2");
        let compose_src = concat!(
            "name: shared-probe\n",
            "services:\n",
            "  app:\n",
            "    image: alpine:3.20\n",
            "    volumes:\n",
            "      - data:/data\n",
            "      - corp_shared:/shared\n",
            "    networks:\n",
            "      - backend\n",
            "      - edge\n",
            "volumes:\n",
            "  data:\n",
            "    name: shared-data\n",
            "  local_explicit_false:\n",
            "    external: false\n",
            "    name: local-data\n",
            "  auto_named:\n",
            "  corp_shared:\n",
            "    external: true\n",
            "    name: corp-shared-vol\n",
            "  legacy_ext_vol:\n",
            "    external:\n",
            "      name: corp-legacy-vol\n",
            "networks:\n",
            "  backend:\n",
            "    name: shared-network\n",
            "  local_net:\n",
            "    external: false\n",
            "    name: local-net\n",
            "  edge:\n",
            "    external: true\n",
            "    name: edge-proxy\n",
            "  implicit_ext_net:\n",
            "    external: true\n",
        );
        fs::write(dir1.join("docker-compose.yml"), compose_src).unwrap();
        fs::write(dir2.join("docker-compose.yml"), compose_src).unwrap();

        let mut p1 = sample_project();
        p1.project_id = "proj_0192abcd1111".into();
        p1.slug = "probe".into();
        let mut p2 = sample_project();
        p2.project_id = "proj_0192abcd2222".into();
        p2.slug = "probe".into();

        // Preflight passes (advisory warnings only, non-blocking) and flags external shared resources
        let pf1 = run_release_preflight(&dir1);
        assert!(pf1.passed, "external resource advisories must not block preflight: {:?}", pf1.findings);
        let ext_findings: Vec<&PreflightFinding> = pf1
            .findings
            .iter()
            .filter(|f| f.rule == "COMPOSE_EXTERNAL_SHARED_RESOURCE")
            .collect();
        assert_eq!(ext_findings.len(), 4, "expected 4 external resource warnings: {ext_findings:?}");

        let exp1 = export_release_archive(&dir1, &p1, "1.0.0").unwrap();
        let exp2 = export_release_archive(&dir2, &p2, "1.0.0").unwrap();

        let prod1_raw =
            fs::read_to_string(dir1.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        let prod2_raw =
            fs::read_to_string(dir2.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        let doc1 = parse_compose_yaml(&prod1_raw).unwrap();
        let doc2 = parse_compose_yaml(&prod2_raw).unwrap();

        // Non-external explicit names are isolated per project
        assert_eq!(
            yaml_scalar_str(&doc1, &["volumes", "data", "name"]),
            Some("probe-abcd1111-shared-data")
        );
        assert_eq!(
            yaml_scalar_str(&doc2, &["volumes", "data", "name"]),
            Some("probe-abcd2222-shared-data")
        );
        assert_eq!(
            yaml_scalar_str(&doc1, &["volumes", "local_explicit_false", "name"]),
            Some("probe-abcd1111-local-data")
        );
        assert_eq!(
            yaml_scalar_str(&doc2, &["volumes", "local_explicit_false", "name"]),
            Some("probe-abcd2222-local-data")
        );
        assert_eq!(
            yaml_scalar_str(&doc1, &["networks", "backend", "name"]),
            Some("probe-abcd1111-shared-network")
        );
        assert_eq!(
            yaml_scalar_str(&doc2, &["networks", "backend", "name"]),
            Some("probe-abcd2222-shared-network")
        );
        assert_eq!(
            yaml_scalar_str(&doc1, &["networks", "local_net", "name"]),
            Some("probe-abcd1111-local-net")
        );
        assert_eq!(
            yaml_scalar_str(&doc2, &["networks", "local_net", "name"]),
            Some("probe-abcd2222-local-net")
        );

        // External explicit names are preserved untouched
        assert_eq!(
            yaml_scalar_str(&doc1, &["volumes", "corp_shared", "name"]),
            Some("corp-shared-vol")
        );
        assert_eq!(
            yaml_scalar_str(&doc2, &["volumes", "corp_shared", "name"]),
            Some("corp-shared-vol")
        );
        assert_eq!(
            yaml_scalar_str(&doc1, &["volumes", "legacy_ext_vol", "external", "name"]),
            Some("corp-legacy-vol")
        );
        assert_eq!(
            yaml_scalar_str(&doc1, &["networks", "edge", "name"]),
            Some("edge-proxy")
        );
        assert_eq!(
            yaml_scalar_str(&doc2, &["networks", "edge", "name"]),
            Some("edge-proxy")
        );
        assert_eq!(
            yaml_scalar_str(&doc1, &["networks", "implicit_ext_net", "external"]),
            Some("true")
        );
        assert!(
            yaml_scalar_str(&doc1, &["networks", "implicit_ext_net", "name"]).is_none(),
            "implicit external network must not gain an injected name"
        );

        // Advisory warnings surfaced in return payload, manifest, and DEPLOY.md
        let adv1 = exp1["advisory_warnings"].as_array().unwrap();
        assert_eq!(adv1.len(), 4, "adv1={adv1:?}");
        assert!(exp2["advisory_warnings"].as_array().unwrap().len() == 4);
        let deploy_md1 = fs::read_to_string(dir1.join("releases/v1.0.0/DEPLOY.md")).unwrap();
        assert!(deploy_md1.contains("external: true"), "deploy_md1={deploy_md1}");
        assert!(deploy_md1.contains("corp-shared-vol"), "deploy_md1={deploy_md1}");
        assert!(deploy_md1.contains("corp-legacy-vol"), "deploy_md1={deploy_md1}");
        assert!(deploy_md1.contains("edge-proxy"), "deploy_md1={deploy_md1}");
        assert!(deploy_md1.contains("implicit_ext_net"), "deploy_md1={deploy_md1}");

        let _ = fs::remove_dir_all(dir1);
        let _ = fs::remove_dir_all(dir2);
    }

    #[test]
    fn r06_compose_secrets_file_forms_offline_supply_closure_without_bundling_real_secrets() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        // 1. Positive offline supply closure (root compose + multiple secrets + external/env secrets)
        let dir = temp_dir("r06-secrets-ok");
        fs::create_dir_all(dir.join("creds")).unwrap();
        fs::write(dir.join("sample.txt"), "SENSITIVE_SAMPLE_PAYLOAD_DO_NOT_BUNDLE\n").unwrap();
        fs::write(dir.join("creds/db.txt"), "SENSITIVE_DB_PAYLOAD_DO_NOT_BUNDLE\n").unwrap();
        fs::write(dir.join("index.html"), "<h1>App</h1>").unwrap();
        fs::write(
            dir.join("docker-compose.yml"),
            concat!(
                "services:\n",
                "  web:\n",
                "    image: nginx:1.27-alpine\n",
                "    secrets:\n",
                "      - sample\n",
                "      - db_password\n",
                "secrets:\n",
                "  sample:\n",
                "    file: ./sample.txt\n",
                "  db_password:\n",
                "    file: ./creds/db.txt\n",
                "  ext_secret:\n",
                "    external: true\n",
                "  env_secret:\n",
                "    environment: RUNTIME_ENV_SECRET\n",
            ),
        )
        .unwrap();

        let exp = export_release_archive(&dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(exp["exported"], true);

        let rel = dir.join("releases/v1.0.0");
        // Real secret source files MUST NOT be copied into app/
        assert!(!rel.join("app/sample.txt").exists(), "sample.txt leaked into app/");
        assert!(!rel.join("app/creds/db.txt").exists(), "creds/db.txt leaked into app/");
        assert!(rel.join("app/index.html").is_file(), "regular app files must remain");

        // Rewritten compose points to ../secrets/<safe_name>
        let prod_raw = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        let prod_doc = parse_compose_yaml(&prod_raw).unwrap();
        assert_eq!(
            yaml_scalar_str(&prod_doc, &["secrets", "sample", "file"]),
            Some("../secrets/sample")
        );
        assert_eq!(
            yaml_scalar_str(&prod_doc, &["secrets", "db_password", "file"]),
            Some("../secrets/db_password")
        );
        assert_eq!(
            yaml_scalar_str(&prod_doc, &["secrets", "ext_secret", "external"]),
            Some("true")
        );
        assert_eq!(
            yaml_scalar_str(&prod_doc, &["secrets", "env_secret", "environment"]),
            Some("RUNTIME_ENV_SECRET")
        );

        // Placeholders generated in secrets/<safe_name>.example; real secrets/<safe_name> NOT created
        assert!(rel.join("secrets/sample.example").is_file());
        assert!(rel.join("secrets/db_password.example").is_file());
        assert!(!rel.join("secrets/sample").exists());
        assert!(!rel.join("secrets/db_password").exists());
        let sample_example = fs::read_to_string(rel.join("secrets/sample.example")).unwrap();
        assert!(sample_example.contains("REPLACE_WITH_REAL_SECRET_VALUE"));
        assert!(!sample_example.contains("SENSITIVE_SAMPLE_PAYLOAD_DO_NOT_BUNDLE"));

        // Verify tar.gz archive contains placeholders and NEVER contains real secret payloads
        let archive_path = PathBuf::from(exp["archive_path"].as_str().unwrap());
        let mut archive = tar::Archive::new(GzDecoder::new(File::open(&archive_path).unwrap()));
        let mut tar_entries = BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let mut e = entry.unwrap();
            let path = e.path().unwrap().to_string_lossy().to_string();
            let mut body = String::new();
            let _ = e.read_to_string(&mut body);
            assert!(
                !body.contains("SENSITIVE_SAMPLE_PAYLOAD_DO_NOT_BUNDLE")
                    && !body.contains("SENSITIVE_DB_PAYLOAD_DO_NOT_BUNDLE"),
                "real secret payload leaked into tar entry `{path}`!"
            );
            tar_entries.insert(path, body);
        }
        assert!(tar_entries.contains_key("secrets/sample.example"));
        assert!(tar_entries.contains_key("secrets/db_password.example"));
        assert!(!tar_entries.contains_key("secrets/sample"));
        assert!(!tar_entries.contains_key("app/sample.txt"));
        assert!(!tar_entries.contains_key("app/creds/db.txt"));

        // Verify DEPLOY.md & init-env.sh include bootstrap instructions
        let deploy_md = fs::read_to_string(rel.join("DEPLOY.md")).unwrap();
        assert!(deploy_md.contains("secrets/sample.example"), "deploy_md={deploy_md}");
        assert!(deploy_md.contains("secrets/sample"), "deploy_md={deploy_md}");
        assert!(deploy_md.contains("secrets/db_password.example"), "deploy_md={deploy_md}");
        assert!(deploy_md.contains("chmod 600"), "deploy_md={deploy_md}");

        let init_sh = fs::read_to_string(rel.join("deploy/init-env.sh")).unwrap();
        assert!(init_sh.contains("sample db_password"), "init_sh={init_sh}");

        // Execute init-env.sh on Unix to verify pending -> placeholder-rejected -> populated ready lifecycle
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let out1 = std::process::Command::new("sh")
                .arg(rel.join("deploy/init-env.sh"))
                .current_dir(&rel)
                .output()
                .unwrap();
            assert!(out1.status.success(), "stderr={}", String::from_utf8_lossy(&out1.stderr));
            let stdout1 = String::from_utf8_lossy(&out1.stdout);
            assert!(stdout1.contains("secrets/sample"), "stdout1={stdout1}");
            assert!(stdout1.contains("secrets/db_password"), "stdout1={stdout1}");
            assert!(stdout1.contains("[action]"), "stdout1={stdout1}");

            // Populating with placeholder text still flags pending
            fs::copy(rel.join("secrets/sample.example"), rel.join("secrets/sample")).unwrap();
            fs::write(rel.join("secrets/db_password"), "prod-db-secret-value\n").unwrap();
            let out2 = std::process::Command::new("sh")
                .arg(rel.join("deploy/init-env.sh"))
                .current_dir(&rel)
                .output()
                .unwrap();
            assert!(out2.status.success());
            let stdout2 = String::from_utf8_lossy(&out2.stdout);
            assert!(stdout2.contains("secrets/sample"), "placeholder should stay pending: {stdout2}");
            assert!(stdout2.contains("[ok] Compose 密钥文件已就绪并收紧权限为 600: secrets/db_password"), "stdout2={stdout2}");

            // Replacing placeholder with real value makes init-env.sh report ready & chmod 600
            fs::write(rel.join("secrets/sample"), "real-sample-secret\n").unwrap();
            let out3 = std::process::Command::new("sh")
                .arg(rel.join("deploy/init-env.sh"))
                .current_dir(&rel)
                .output()
                .unwrap();
            assert!(out3.status.success());
            let stdout3 = String::from_utf8_lossy(&out3.stdout);
            assert!(stdout3.contains("[ready]"), "stdout3={stdout3}");
            assert_eq!(
                fs::metadata(rel.join("secrets/sample")).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(rel.join("secrets/db_password")).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = fs::remove_dir_all(dir);

        // 2. Deploy-dir compose referencing ../creds/api.secret inside project root
        let dep_dir = temp_dir("r06-deploy-compose");
        fs::create_dir_all(dep_dir.join("deploy")).unwrap();
        fs::create_dir_all(dep_dir.join("creds")).unwrap();
        fs::write(dep_dir.join("creds/api.secret"), "DEPLOY_DIR_SECRET_DATA\n").unwrap();
        fs::write(
            dep_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n    secrets:\n      - api_secret\nsecrets:\n  api_secret:\n    file: ../creds/api.secret\n",
        )
        .unwrap();
        prepare_release_bundle(&dep_dir, &sample_project(), "1.0.0").unwrap();
        assert!(!dep_dir.join("releases/v1.0.0/app/creds/api.secret").exists());
        assert!(dep_dir.join("releases/v1.0.0/secrets/api_secret.example").is_file());
        let dep_prod =
            fs::read_to_string(dep_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        let dep_doc = parse_compose_yaml(&dep_prod).unwrap();
        assert_eq!(
            yaml_scalar_str(&dep_doc, &["secrets", "api_secret", "file"]),
            Some("../secrets/api_secret")
        );
        let _ = fs::remove_dir_all(dep_dir);

        // 3. Negative fail-closed checks: traversal, absolute path, missing file, unresolvable var, symlinks
        let bad_cases: &[(&str, &str)] = &[
            ("traversal", "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: ../outside.txt\n"),
            ("mid-traversal", "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: ./sub/../sample.txt\n"),
            ("absolute", "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: /etc/passwd\n"),
            ("missing", "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: ./missing.txt\n"),
            ("env-var", "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: ${SECRET_PATH}\n"),
            ("empty", "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: \"\"\n"),
            ("ext-and-file", "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    external: true\n    file: ./sample.txt\n"),
        ];
        for (label, compose_yaml) in bad_cases {
            let bdir = temp_dir(&format!("r06-bad-{label}"));
            fs::create_dir_all(bdir.join("sub")).unwrap();
            fs::write(bdir.join("sample.txt"), "placeholder").unwrap();
            fs::write(bdir.join("docker-compose.yml"), compose_yaml).unwrap();
            assert!(
                prepare_release_bundle(&bdir, &sample_project(), "1.0.0").is_err(),
                "expected fail-closed rejection for secrets.file case `{label}`"
            );
            assert!(
                !bdir.join("releases/v1.0.0").exists(),
                "failed secrets.file case `{label}` must leave no partial release dir"
            );
            let _ = fs::remove_dir_all(bdir);
        }

        // 4. Reject symlinked secret file and symlinked intermediate dir
        #[cfg(unix)]
        {
            let outside = temp_dir("r06-sym-outside");
            fs::write(outside.join("secret.txt"), "outside-secret").unwrap();

            let sdir1 = temp_dir("r06-sym-file");
            std::os::unix::fs::symlink(outside.join("secret.txt"), sdir1.join("linked.txt"))
                .unwrap();
            fs::write(
                sdir1.join("docker-compose.yml"),
                "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: ./linked.txt\n",
            )
            .unwrap();
            assert!(
                prepare_release_bundle(&sdir1, &sample_project(), "1.0.0").is_err(),
                "symlink secret file must be rejected"
            );
            let _ = fs::remove_dir_all(sdir1);

            let sdir2 = temp_dir("r06-sym-dir");
            std::os::unix::fs::symlink(&outside, sdir2.join("symdir")).unwrap();
            fs::write(
                sdir2.join("docker-compose.yml"),
                "services:\n  a:\n    image: alpine:3.20\nsecrets:\n  s:\n    file: ./symdir/secret.txt\n",
            )
            .unwrap();
            assert!(
                prepare_release_bundle(&sdir2, &sample_project(), "1.0.0").is_err(),
                "symlink intermediate dir in secrets.file must be rejected"
            );
            let _ = fs::remove_dir_all(sdir2);
            let _ = fs::remove_dir_all(outside);
        }
    }

    #[test]
    fn script_profile_deploy_md_cron_uses_detected_primary_compose_service_name() {
        // 1. Custom Compose with custom primary service name (`nightly-etl`)
        let custom_dir = temp_dir("script-cron-custom");
        fs::write(custom_dir.join("schedule.example"), "30 3 * * *\n").unwrap();
        fs::write(
            custom_dir.join("docker-compose.yml"),
            concat!(
                "services:\n",
                "  redis:\n",
                "    image: redis:7-alpine\n",
                "  nightly-etl:\n",
                "    build: .\n",
            ),
        )
        .unwrap();
        let mut proj = sample_project();
        proj.profile = ProjectProfile::Script;
        proj.slug = "etl-suite".into();
        proj.project_id = "proj_0192cron1234".into();

        prepare_release_bundle(&custom_dir, &proj, "1.0.0").unwrap();
        let deploy_md =
            fs::read_to_string(custom_dir.join("releases/v1.0.0/DEPLOY.md")).unwrap();
        assert!(
            deploy_md.contains("run --rm nightly-etl --self-check"),
            "DEPLOY.md cron must use custom primary Compose service name:\n{deploy_md}"
        );
        assert!(
            !deploy_md.contains("run --rm app --self-check"),
            "DEPLOY.md cron must not hardcode `app`:\n{deploy_md}"
        );
        let _ = fs::remove_dir_all(custom_dir);

        // 2. Default generated Python script bundle (no custom Compose) -> uses generated `{deploy_slug}` service
        let py_dir = temp_dir("script-cron-default");
        fs::write(py_dir.join("main.py"), "print('ok')\n").unwrap();
        prepare_release_bundle(&py_dir, &proj, "1.0.0").unwrap();
        let py_md = fs::read_to_string(py_dir.join("releases/v1.0.0/DEPLOY.md")).unwrap();
        let expected_ns = effective_deploy_slug(&proj);
        assert!(
            py_md.contains(&format!("run --rm {expected_ns} --self-check")),
            "DEPLOY.md cron must match generated compose service `{expected_ns}`:\n{py_md}"
        );
        assert!(
            !py_md.contains("run --rm app --self-check"),
            "DEPLOY.md cron must not hardcode `app`:\n{py_md}"
        );
        let _ = fs::remove_dir_all(py_dir);
    }

    #[test]
    fn k23_blocks_gbk_utf16_binary_keystores_and_warns_oversized_while_allowing_valid_binary_assets() {
        // 1. GBK / invalid-UTF-8 file containing plaintext secret is blocked (src + dist)
        let gbk_dir = temp_dir("k23-gbk");
        let mut gbk_bytes = vec![0xC4, 0xE3, 0xBA, 0xC3, b'\n']; // GBK "你好\n" (invalid UTF-8)
        gbk_bytes.extend_from_slice(b"API_KEY=sk-live1234567890abcdef\n");
        fs::write(gbk_dir.join("legacy.cfg"), &gbk_bytes).unwrap();
        let gbk_rep = run_release_preflight(&gbk_dir);
        assert!(!gbk_rep.passed, "GBK secret file MUST fail preflight: {gbk_rep:?}");
        assert!(
            gbk_rep.findings.iter().any(|f| f.severity == "error" && f.rule == "SECRET_API_KEY"),
            "expected SECRET_API_KEY finding: {gbk_rep:?}"
        );
        let _ = fs::remove_dir_all(gbk_dir);

        // 1b. Non-UTF-8 secret inside dist/ is blocked by both scan_deliverable_dist_dir and validate_deliverable_dist_tree
        let dist_gbk_dir = temp_dir("k23-dist-gbk");
        fs::create_dir_all(dist_gbk_dir.join("dist")).unwrap();
        fs::write(dist_gbk_dir.join("dist/index.html"), "<h1>OK</h1>").unwrap();
        fs::write(dist_gbk_dir.join("dist/config.gbk"), &gbk_bytes).unwrap();
        let dist_rep = run_release_preflight(&dist_gbk_dir);
        assert!(!dist_rep.passed, "dist/ GBK secret MUST fail preflight: {dist_rep:?}");
        assert!(validate_deliverable_dist_tree(&dist_gbk_dir, &dist_gbk_dir.join("dist")).is_err());
        let _ = fs::remove_dir_all(dist_gbk_dir);

        // 2. UTF-16LE (with BOM and BOM-less NUL-interleaved) + UTF-16BE secret files are blocked
        let utf16_dir = temp_dir("k23-utf16");
        let secret_text = "OPENAI_API_KEY=sk-utf16secret12345678\n";
        let mut utf16le_bom = vec![0xFF, 0xFE];
        for cu in secret_text.encode_utf16() {
            utf16le_bom.extend_from_slice(&cu.to_le_bytes());
        }
        fs::write(utf16_dir.join("dump.env.bak"), &utf16le_bom).unwrap();
        let rep_bom = run_release_preflight(&utf16_dir);
        assert!(!rep_bom.passed, "UTF-16LE BOM secret MUST fail preflight: {rep_bom:?}");
        assert!(
            rep_bom.findings.iter().any(|f| f.severity == "error" && f.rule == "SECRET_API_KEY"),
            "findings={:?}",
            rep_bom.findings
        );
        fs::remove_file(utf16_dir.join("dump.env.bak")).unwrap();

        // BOM-less UTF-16LE NUL-interleaved ASCII (valid UTF-8 due to NUL bytes!)
        let mut utf16le_nobom = Vec::new();
        for cu in "TOKEN=ghp_0123456789abcdefghij\n".encode_utf16() {
            utf16le_nobom.extend_from_slice(&cu.to_le_bytes());
        }
        fs::write(utf16_dir.join("nobom.txt"), &utf16le_nobom).unwrap();
        let rep_nobom = run_release_preflight(&utf16_dir);
        assert!(!rep_nobom.passed, "BOM-less UTF-16LE secret MUST fail preflight: {rep_nobom:?}");
        assert!(
            rep_nobom.findings.iter().any(|f| f.severity == "error" && f.rule == "SECRET_GH_TOKEN"),
            "findings={:?}",
            rep_nobom.findings
        );
        fs::remove_file(utf16_dir.join("nobom.txt")).unwrap();

        // UTF-16BE with BOM
        let mut utf16be_bom = vec![0xFE, 0xFF];
        for cu in "AWS=AKIAIOSFODNN7EXAMPLE\n".encode_utf16() {
            utf16be_bom.extend_from_slice(&cu.to_be_bytes());
        }
        fs::write(utf16_dir.join("be.txt"), &utf16be_bom).unwrap();
        let rep_be = run_release_preflight(&utf16_dir);
        assert!(!rep_be.passed, "UTF-16BE secret MUST fail preflight: {rep_be:?}");
        assert!(
            rep_be.findings.iter().any(|f| f.severity == "error" && f.rule == "SECRET_AWS_KEY"),
            "findings={:?}",
            rep_be.findings
        );
        let _ = fs::remove_dir_all(utf16_dir);

        // 3. High-risk binary keystores & extensions (.p12, .pfx, .kdbx, id_rsa, .crt private block, renamed KDBX/PKCS12 magic)
        for (fname, content) in [
            ("cert.p12", b"dummy p12 bytes".as_slice()),
            ("prod.pfx", b"dummy pfx bytes".as_slice()),
            ("vault.kdbx", b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5dummy".as_slice()),
            ("id_rsa", b"ssh key placeholder".as_slice()),
            ("id_ed25519", b"ssh key placeholder".as_slice()),
            ("tls.crt", b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN RSA PRIVATE KEY-----\nBBB\n-----END RSA PRIVATE KEY-----\n".as_slice()),
            ("disguised.bin", b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5hidden keepass".as_slice()),
            (
                "disguised_pkcs12.dat",
                &[
                    0x30, 0x82, 0x00, 0x20, 0x02, 0x01, 0x03, 0x30, 0x10, 0x06, 0x09, 0x2A, 0x86,
                    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0x00, 0x00,
                ],
            ),
        ] {
            let ks_dir = temp_dir("k23-ks");
            fs::write(ks_dir.join(fname), content).unwrap();
            let rep = run_release_preflight(&ks_dir);
            assert!(!rep.passed, "keystore `{fname}` MUST fail preflight: {rep:?}");
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.severity == "error" && f.rule == "secret_binary_keystore"),
                "expected secret_binary_keystore for `{fname}`, got: {:?}",
                rep.findings
            );
            let _ = fs::remove_dir_all(ks_dir);
        }

        // 4. Secret straddling a 256 KiB chunk boundary in a non-UTF-8 binary file is still caught!
        let boundary_dir = temp_dir("k23-boundary");
        let mut chunk_crossing = vec![0xFFu8; SECRET_SCAN_CHUNK_BYTES + 128];
        let secret = b"sk-chunkboundary1234567890";
        let start = SECRET_SCAN_CHUNK_BYTES - 8;
        chunk_crossing[start..start + secret.len()].copy_from_slice(secret);
        fs::write(boundary_dir.join("blob.bin"), &chunk_crossing).unwrap();
        let b_rep = run_release_preflight(&boundary_dir);
        assert!(!b_rep.passed, "chunk-boundary secret MUST be caught: {b_rep:?}");
        assert!(
            b_rep.findings.iter().any(|f| f.severity == "error" && f.rule == "SECRET_API_KEY"),
            "findings={:?}",
            b_rep.findings
        );
        let _ = fs::remove_dir_all(boundary_dir);

        // 5. Valid .png, .wasm, and public-only .crt assets pass without false positives!
        let ok_dir = temp_dir("k23-valid-bin");
        fs::write(ok_dir.join("index.html"), "<h1>Assets</h1>").unwrap();
        fs::write(
            ok_dir.join("logo.png"),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89",
        )
        .unwrap();
        fs::write(
            ok_dir.join("mod.wasm"),
            b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00\x03\x02\x01\x00",
        )
        .unwrap();
        fs::write(
            ok_dir.join("public-ca.crt"),
            "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let ok_rep = run_release_preflight(&ok_dir);
        assert!(
            ok_rep.passed && ok_rep.error_count == 0,
            "valid .png/.wasm/public .crt must pass without false positives: {ok_rep:?}"
        );
        let _ = fs::remove_dir_all(ok_dir);

        // 6. Oversized non-UTF-8 binary (> 32 MiB) emits warning without OOM and does not fail preflight
        let big_dir = temp_dir("k23-oversized");
        fs::write(big_dir.join("index.html"), "<h1>Big Asset</h1>").unwrap();
        let big_path = big_dir.join("video.bin");
        {
            let mut f = File::create(&big_path).unwrap();
            f.write_all(&[0x89, 0x50, 0x4E, 0x47, 0xFF, 0x80, 0x00, 0x01])
                .unwrap();
            f.set_len(SECRET_SCAN_MAX_BYTES + 1024 * 1024).unwrap();
        }
        let big_rep = run_release_preflight(&big_dir);
        assert!(big_rep.passed, "oversized binary without secrets should warn, not fail: {big_rep:?}");
        assert!(
            big_rep
                .findings
                .iter()
                .any(|f| f.severity == "warning" && f.rule == "oversized_binary_partial_scan"),
            "expected oversized_binary_partial_scan warning: {:?}",
            big_rep.findings
        );
        let _ = fs::remove_dir_all(big_dir);
    }

    #[test]
    fn n01_e01_variable_non_external_volumes_networks_and_container_name_are_auto_prefixed() {
        let dir = temp_dir("n01-e01-var-ns");
        fs::write(
            dir.join("docker-compose.yml"),
            concat!(
                "services:\n",
                "  web:\n",
                "    image: nginx:1.27-alpine\n",
                "    container_name: ${APP_CONTAINER:-web}\n",
                "  already_ns:\n",
                "    image: nginx:1.27-alpine\n",
                "    container_name: shop-web-projdel-${CUSTOM_CTR:-api}\n",
                "volumes:\n",
                "  data:\n",
                "    name: ${DATA_VOL:-pgdata}\n",
                "  already_vol:\n",
                "    name: shop-web-projdel-${DATA_VOL:-pgdata}\n",
                "  shared_ext:\n",
                "    external: true\n",
                "    name: ${EXT_SHARED_VOL:-corp_vol}\n",
                "networks:\n",
                "  backend:\n",
                "    name: ${APP_NET:-backend}\n",
                "  ext_net:\n",
                "    external: true\n",
                "    name: ${EXT_NET:-corp_net}\n",
            ),
        )
        .unwrap();

        prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        let prod_raw =
            fs::read_to_string(dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        let doc = parse_compose_yaml(&prod_raw).unwrap();

        assert_eq!(
            yaml_scalar_str(&doc, &["services", "web", "container_name"]),
            Some("shop-web-projdel-${APP_CONTAINER:-web}")
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["services", "already_ns", "container_name"]),
            Some("shop-web-projdel-${CUSTOM_CTR:-api}"),
            "already-prefixed container_name must not be double-prefixed"
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["volumes", "data", "name"]),
            Some("shop-web-projdel-${DATA_VOL:-pgdata}")
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["volumes", "already_vol", "name"]),
            Some("shop-web-projdel-${DATA_VOL:-pgdata}"),
            "already-prefixed volume name must not be double-prefixed"
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["volumes", "shared_ext", "name"]),
            Some("${EXT_SHARED_VOL:-corp_vol}"),
            "external: true volume variable name must stay untouched"
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["networks", "backend", "name"]),
            Some("shop-web-projdel-${APP_NET:-backend}")
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["networks", "ext_net", "name"]),
            Some("${EXT_NET:-corp_net}"),
            "external: true network variable name must stay untouched"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn f01_build_plus_image_rewrites_local_with_sibling_sync_and_preserves_registry_with_warning() {
        // 1. Local `build + image` rewrites builder image AND syncs image-only siblings (both before and after!)
        let local_dir = temp_dir("f01-local-sibling");
        fs::write(
            local_dir.join("docker-compose.yml"),
            concat!(
                "services:\n",
                "  migrator:\n",
                "    image: myapp:local\n",
                "    command: [\"migrate\"]\n",
                "  app:\n",
                "    build: .\n",
                "    image: myapp:local\n",
                "  worker:\n",
                "    image: myapp:local\n",
                "    command: [\"worker\"]\n",
                "  sub_api:\n",
                "    build: ./sub\n",
                "    image: org/subapi:dev\n",
                "  sub_cron:\n",
                "    image: org/subapi:dev\n",
                "  db:\n",
                "    image: postgres:16-alpine\n",
            ),
        )
        .unwrap();

        let bundle = prepare_release_bundle(&local_dir, &sample_project(), "2.1.0").unwrap();
        let prod_raw =
            fs::read_to_string(local_dir.join("releases/v2.1.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        let doc = parse_compose_yaml(&prod_raw).unwrap();

        assert_eq!(
            yaml_scalar_str(&doc, &["services", "app", "image"]),
            Some("shop-web-projdel-app:2.1.0")
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["services", "migrator", "image"]),
            Some("shop-web-projdel-app:2.1.0"),
            "sibling declared BEFORE builder must be synced"
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["services", "worker", "image"]),
            Some("shop-web-projdel-app:2.1.0"),
            "sibling declared AFTER builder must be synced"
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["services", "sub_api", "image"]),
            Some("shop-web-projdel-sub_api:2.1.0")
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["services", "sub_cron", "image"]),
            Some("shop-web-projdel-sub_api:2.1.0")
        );
        assert_eq!(
            yaml_scalar_str(&doc, &["services", "db", "image"]),
            Some("postgres:16-alpine"),
            "unrelated third-party image must stay untouched"
        );
        assert!(
            bundle["advisory_warnings"].as_array().unwrap().is_empty(),
            "local build+image rewrite needs no registry warning: {:?}",
            bundle["advisory_warnings"]
        );
        let _ = fs::remove_dir_all(local_dir);

        // 2. Registry-qualified `build + image` preserves image and emits warning finding
        let reg_dir = temp_dir("f01-registry");
        fs::write(
            reg_dir.join("docker-compose.yml"),
            concat!(
                "services:\n",
                "  app:\n",
                "    build: .\n",
                "    image: registry.example.com/org/app:v1\n",
                "  local_reg:\n",
                "    build: ./local\n",
                "    image: localhost:5000/org/svc:v1\n",
                "  local_host_reg:\n",
                "    build: ./lh\n",
                "    image: localhost/svc:v1\n",
            ),
        )
        .unwrap();

        let preflight = run_release_preflight(&reg_dir);
        assert!(preflight.passed);
        let reg_findings: Vec<_> = preflight
            .findings
            .iter()
            .filter(|f| f.severity == "warning" && f.rule == "COMPOSE_BUILD_REGISTRY_IMAGE_PRESERVED")
            .collect();
        assert_eq!(reg_findings.len(), 3, "expected 3 registry warnings: {preflight:?}");

        let reg_bundle = prepare_release_bundle(&reg_dir, &sample_project(), "2.1.0").unwrap();
        let reg_prod =
            fs::read_to_string(reg_dir.join("releases/v2.1.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        let reg_doc = parse_compose_yaml(&reg_prod).unwrap();
        assert_eq!(
            yaml_scalar_str(&reg_doc, &["services", "app", "image"]),
            Some("registry.example.com/org/app:v1")
        );
        assert_eq!(
            yaml_scalar_str(&reg_doc, &["services", "local_reg", "image"]),
            Some("localhost:5000/org/svc:v1")
        );
        assert_eq!(
            yaml_scalar_str(&reg_doc, &["services", "local_host_reg", "image"]),
            Some("localhost/svc:v1")
        );
        let adv = reg_bundle["advisory_warnings"].as_array().unwrap();
        assert_eq!(adv.len(), 3, "advisory_warnings={adv:?}");
        let _ = fs::remove_dir_all(reg_dir);
    }

    #[test]
    fn build_mapping_with_args_or_target_without_context_or_dockerfile_injects_context() {
        // 1. Root compose
        let root_dir = temp_dir("build-args-root");
        fs::write(
            root_dir.join("docker-compose.yml"),
            concat!(
                "services:\n",
                "  web:\n",
                "    build:\n",
                "      args:\n",
                "        NODE_ENV: production\n",
                "      target: runtime\n",
                "  cache_svc:\n",
                "    build:\n",
                "      cache_from:\n",
                "        - type=local,src=/tmp/cache\n",
            ),
        )
        .unwrap();
        prepare_release_bundle(&root_dir, &sample_project(), "1.0.0").unwrap();
        let prod_root =
            fs::read_to_string(root_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        let doc_root = parse_compose_yaml(&prod_root).unwrap();
        assert_eq!(
            yaml_scalar_str(&doc_root, &["services", "web", "build", "context"]),
            Some("../app")
        );
        assert_eq!(
            yaml_scalar_str(&doc_root, &["services", "web", "build", "target"]),
            Some("runtime")
        );
        assert_eq!(
            yaml_scalar_str(&doc_root, &["services", "cache_svc", "build", "context"]),
            Some("../app")
        );
        let _ = fs::remove_dir_all(root_dir);

        // 2. deploy/docker-compose.yml -> context injected as ../app/deploy
        let dep_dir = temp_dir("build-args-deploy");
        fs::create_dir_all(dep_dir.join("deploy")).unwrap();
        fs::write(
            dep_dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    build:\n      args:\n        ENV: prod\n",
        )
        .unwrap();
        prepare_release_bundle(&dep_dir, &sample_project(), "1.0.0").unwrap();
        let prod_dep =
            fs::read_to_string(dep_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        let doc_dep = parse_compose_yaml(&prod_dep).unwrap();
        assert_eq!(
            yaml_scalar_str(&doc_dep, &["services", "api", "build", "context"]),
            Some("../app/deploy")
        );
        let _ = fs::remove_dir_all(dep_dir);
    }

    #[test]
    fn a9_js_package_manager_detection_generates_matching_dockerfiles_for_pnpm_yarn_bun_npm() {
        // 1. pnpm via lockfile
        let pnpm_dir = temp_dir("a9-pnpm");
        fs::write(
            pnpm_dir.join("package.json"),
            r#"{"name":"web","scripts":{"build":"vite build","start":"node dist/server.js"}}"#,
        )
        .unwrap();
        fs::write(pnpm_dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        prepare_release_bundle(&pnpm_dir, &sample_project(), "1.0.0").unwrap();
        let pnpm_df =
            fs::read_to_string(pnpm_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(pnpm_df.contains("COPY app/package.json app/pnpm-lock.yaml /app/"), "df={pnpm_df}");
        assert!(
            pnpm_df.contains("RUN corepack enable && pnpm install --frozen-lockfile"),
            "df={pnpm_df}"
        );
        assert!(pnpm_df.contains("RUN pnpm run build"), "df={pnpm_df}");
        assert!(pnpm_df.contains("CMD [\"pnpm\", \"run\", \"start\"]"), "df={pnpm_df}");
        let _ = fs::remove_dir_all(pnpm_dir);

        // 2. yarn via lockfile
        let yarn_dir = temp_dir("a9-yarn");
        fs::write(
            yarn_dir.join("package.json"),
            r#"{"name":"web","scripts":{"build":"tsc","start":"node dist/index.js"}}"#,
        )
        .unwrap();
        fs::write(yarn_dir.join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
        prepare_release_bundle(&yarn_dir, &sample_project(), "1.0.0").unwrap();
        let yarn_df =
            fs::read_to_string(yarn_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(yarn_df.contains("COPY app/package.json app/yarn.lock /app/"), "df={yarn_df}");
        assert!(
            yarn_df.contains("RUN corepack enable && yarn install --frozen-lockfile"),
            "df={yarn_df}"
        );
        assert!(yarn_df.contains("RUN yarn build"), "df={yarn_df}");
        assert!(yarn_df.contains("CMD [\"yarn\", \"start\"]"), "df={yarn_df}");
        let _ = fs::remove_dir_all(yarn_dir);

        // 3. bun via bun.lock
        let bun_dir = temp_dir("a9-bun");
        fs::write(
            bun_dir.join("package.json"),
            r#"{"name":"web","scripts":{"build":"bun build src/index.ts","start":"bun run src/index.ts"}}"#,
        )
        .unwrap();
        fs::write(bun_dir.join("bun.lock"), "{}\n").unwrap();
        prepare_release_bundle(&bun_dir, &sample_project(), "1.0.0").unwrap();
        let bun_df = fs::read_to_string(bun_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(bun_df.contains("FROM oven/bun:1-alpine"), "df={bun_df}");
        assert!(bun_df.contains("COPY app/package.json app/bun.lock /app/"), "df={bun_df}");
        assert!(bun_df.contains("RUN bun install --frozen-lockfile"), "df={bun_df}");
        assert!(bun_df.contains("RUN bun run build"), "df={bun_df}");
        assert!(bun_df.contains("USER bun"), "df={bun_df}");
        let bun_compose =
            fs::read_to_string(bun_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(bun_compose.contains("bun -e"), "bun healthcheck must use bun: {bun_compose}");
        let _ = fs::remove_dir_all(bun_dir);

        // 4. npm via package-lock.json
        let npm_dir = temp_dir("a9-npm");
        fs::write(
            npm_dir.join("package.json"),
            r#"{"name":"web","scripts":{"build":"vite build","start":"node server.js"}}"#,
        )
        .unwrap();
        fs::write(npm_dir.join("package-lock.json"), "{}\n").unwrap();
        prepare_release_bundle(&npm_dir, &sample_project(), "1.0.0").unwrap();
        let npm_df = fs::read_to_string(npm_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(
            npm_df.contains("COPY app/package.json app/package-lock.json /app/"),
            "df={npm_df}"
        );
        assert!(npm_df.contains("RUN npm ci\n"), "df={npm_df}");
        assert!(npm_df.contains("RUN npm run build"), "df={npm_df}");
        let _ = fs::remove_dir_all(npm_dir);

        // 5. Priority: workspace.toml > package.json#packageManager > lockfile
        let prio_dir = temp_dir("a9-priority");
        fs::write(prio_dir.join("package-lock.json"), "{}\n").unwrap();
        fs::write(
            prio_dir.join("package.json"),
            r#"{"name":"web","packageManager":"yarn@4.1.0","scripts":{"start":"node index.js"}}"#,
        )
        .unwrap();
        let pkg_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(prio_dir.join("package.json")).unwrap())
                .unwrap();
        assert_eq!(
            detect_js_package_manager(&prio_dir, &prio_dir, &pkg_val),
            JsPackageManager::Yarn,
            "packageManager must take precedence over package-lock.json"
        );
        fs::write(
            prio_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\n\n[services.runtimes]\nnode = \"20\"\npnpm = \"9\"\n",
        )
        .unwrap();
        assert_eq!(
            detect_js_package_manager(&prio_dir, &prio_dir, &pkg_val),
            JsPackageManager::Pnpm,
            "workspace.toml declared pm/runtime must take precedence over packageManager"
        );
        let _ = fs::remove_dir_all(prio_dir);
    }

    #[test]
    fn a11_build_release_export_manifest_counts_clean_tree_and_returns_top_10_largest() {
        let dir = temp_dir("a11-export-manifest");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("board")).unwrap();

        // Excluded files/dirs that must NOT appear in manifest
        fs::write(dir.join("node_modules/pkg/huge.js"), vec![b'x'; 50_000]).unwrap();
        fs::write(dir.join(".git/pack.bin"), vec![b'y'; 40_000]).unwrap();
        fs::write(dir.join("board/TASK-001.json"), vec![b'z'; 30_000]).unwrap();
        fs::write(dir.join("wpmmcc.json"), vec![b'w'; 20_000]).unwrap();
        fs::write(dir.join(".env"), "SECRET=123\n").unwrap();
        fs::write(dir.join(".env.local"), "SECRET=456\n").unwrap();

        // Included files: 12 regular files of sizes 100..=1200 + .env.prod.example (50 bytes)
        let mut expected_bytes: u64 = 0;
        for i in 1..=12u64 {
            let sz = i * 100;
            fs::write(dir.join(format!("src/file_{i:02}.txt")), vec![b'a'; sz as usize]).unwrap();
            expected_bytes += sz;
        }
        fs::write(dir.join(".env.prod.example"), vec![b'e'; 50]).unwrap();
        expected_bytes += 50;

        let manifest = build_release_export_manifest(&dir).unwrap();
        assert_eq!(manifest.total_files, 13);
        assert_eq!(manifest.total_bytes, expected_bytes);
        assert_eq!(manifest.largest_files.len(), 10);
        assert_eq!(manifest.largest_files[0].path, "src/file_12.txt");
        assert_eq!(manifest.largest_files[0].bytes, 1200);
        assert_eq!(manifest.largest_files[9].path, "src/file_03.txt");
        assert_eq!(manifest.largest_files[9].bytes, 300);
        assert!(
            !manifest
                .largest_files
                .iter()
                .any(|e| e.path.contains("node_modules") || e.path.contains(".git") || e.path == "wpmmcc.json")
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a7_streaming_sha256_matches_exact_archive_digest_and_bytes() {
        let dir = temp_dir("a7-streaming-sha256");
        fs::write(dir.join("index.html"), "<h1>Streaming Hash</h1>").unwrap();
        fs::write(dir.join("data.txt"), vec![b'A'; 200_000]).unwrap();
        let exp = export_release_archive(&dir, &sample_project(), "1.0.0").unwrap();
        let archive_path = PathBuf::from(exp["archive_path"].as_str().unwrap());
        let raw = fs::read(&archive_path).unwrap();
        assert_eq!(exp["archive_bytes"].as_u64().unwrap(), raw.len() as u64);
        assert_eq!(exp["sha256"].as_str().unwrap(), sha256_hex(&raw));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn p2_dockerfiles_expose_optional_non_polluting_mirror_build_args() {
        // Python
        let py_dir = temp_dir("p2-py-arg");
        fs::write(py_dir.join("requirements.txt"), "fastapi==0.115.0\n").unwrap();
        fs::write(py_dir.join("main.py"), "print('hi')\n").unwrap();
        prepare_release_bundle(&py_dir, &sample_project(), "1.0.0").unwrap();
        let py_df = fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(py_df.contains("\nARG PIP_INDEX_URL\n"));
        assert!(py_df.contains("\nARG APT_MIRROR\n"));
        assert!(!py_df.contains("PIP_INDEX_URL="));
        assert!(!py_df.contains("APT_MIRROR="));
        let deploy_md = fs::read_to_string(py_dir.join("releases/v1.0.0/DEPLOY.md")).unwrap();
        assert!(deploy_md.contains("--build-arg PIP_INDEX_URL="));
        assert!(deploy_md.contains("--build-arg APT_MIRROR="));
        assert!(deploy_md.contains("--build-arg ALPINE_MIRROR="));
        let _ = fs::remove_dir_all(py_dir);

        // Node
        let node_dir = temp_dir("p2-node-arg");
        fs::write(
            node_dir.join("package.json"),
            r#"{"name":"web","scripts":{"start":"node server.js"}}"#,
        )
        .unwrap();
        fs::write(node_dir.join("server.js"), "console.log('ok');\n").unwrap();
        prepare_release_bundle(&node_dir, &sample_project(), "1.0.0").unwrap();
        let node_df =
            fs::read_to_string(node_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(node_df.contains("\nARG NPM_CONFIG_REGISTRY\n"));
        assert!(node_df.contains("\nARG ALPINE_MIRROR\n"));
        assert!(!node_df.contains("NPM_CONFIG_REGISTRY="));
        assert!(!node_df.contains("ALPINE_MIRROR="));
        let _ = fs::remove_dir_all(node_dir);

        // Rust
        let rs_dir = temp_dir("p2-rs-arg");
        fs::write(
            rs_dir.join("Cargo.toml"),
            "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir_all(rs_dir.join("src")).unwrap();
        fs::write(rs_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        prepare_release_bundle(&rs_dir, &sample_project(), "1.0.0").unwrap();
        let rs_df = fs::read_to_string(rs_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(rs_df.contains("\nARG CARGO_REGISTRIES_CRATES_IO_PROTOCOL\n"));
        assert!(rs_df.contains("\nARG CARGO_REGISTRIES_CRATES_IO_INDEX\n"));
        assert!(rs_df.contains("\nARG APT_MIRROR\n"));
        let _ = fs::remove_dir_all(rs_dir);

        // Go monorepo
        let go_mono = temp_dir("p2-go-arg");
        fs::create_dir_all(go_mono.join("apps/web")).unwrap();
        fs::create_dir_all(go_mono.join("services/api")).unwrap();
        fs::create_dir_all(go_mono.join("deploy")).unwrap();
        fs::write(go_mono.join("apps/web/index.html"), "<h1>Web</h1>").unwrap();
        fs::write(
            go_mono.join("deploy/docker-compose.yml"),
            "services:\n  postgres:\n    image: postgres:16-alpine\n",
        )
        .unwrap();
        fs::write(
            go_mono.join("services/api/go.mod"),
            "module example.com/api\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(
            go_mono.join("services/api/main.go"),
            "package main\nfunc main() {}\n",
        )
        .unwrap();
        prepare_release_bundle(&go_mono, &sample_project(), "1.0.0").unwrap();
        let go_df =
            fs::read_to_string(go_mono.join("releases/v1.0.0/deploy/Dockerfile.api")).unwrap();
        assert!(go_df.contains("\nARG GOPROXY\n"));
        assert!(go_df.contains("\nARG ALPINE_MIRROR\n"));
        let _ = fs::remove_dir_all(go_mono);
    }

    #[cfg(unix)]
    #[test]
    fn release_bundle_pins_local_docker_repo_digests_into_image_digests_lock() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("digest-lock");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  db:\n    image: docker.io/library/postgres:16-alpine\n    restart: unless-stopped\n",
        )
        .unwrap();

        let fake_docker = dir.join("fake-docker");
        fs::write(
            &fake_docker,
            "#!/bin/sh\necho '[\"docker.io/library/postgres@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]'\n",
        )
        .unwrap();
        fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

        let out = prepare_release_bundle_with_docker(
            &dir,
            &sample_project(),
            "1.0.0",
            Some(&fake_docker),
        )
        .unwrap();
        assert_eq!(out["image_digests"][0]["pinned"], true);
        assert_eq!(
            out["image_digests"][0]["pinned_digest"],
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );

        let lock_file: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("releases/v1.0.0/deploy/image-digests.lock.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            lock_file["images"][0]["image"],
            "docker.io/library/postgres:16-alpine"
        );
        assert_eq!(lock_file["images"][0]["pinned"], true);

        let manifest: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("releases/v1.0.0/release-manifest.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            manifest["image_digests_lock"],
            "deploy/image-digests.lock.json"
        );
        assert_eq!(manifest["image_digests"][0]["pinned"], true);

        let _ = fs::remove_dir_all(dir);
    }
}
