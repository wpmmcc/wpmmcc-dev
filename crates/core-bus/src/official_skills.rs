//! Vendor-curated official Skill catalog (no user upload / publish).

use std::{
    fs,
    path::{Path, PathBuf},
};

use wpmmcc_protocol::{
    CommandError, ErrorCode, OfficialSkillCatalogDto, OfficialSkillItemDto,
};

const EMBEDDED: &str = include_str!("../../../registry/official-skills.json");

#[derive(Debug, serde::Deserialize)]
struct CatalogFile {
    schema_version: String,
    skills: Vec<OfficialSkillItemDto>,
}

pub fn load_catalog() -> Result<OfficialSkillCatalogDto, CommandError> {
    let parsed: CatalogFile = serde_json::from_str(EMBEDDED).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("官方 Skill 目录解析失败: {e}"),
        hint: "请重新安装或同步官方 registry。".into(),
        retryable: false,
    })?;
    if parsed.schema_version != "1.0" {
        return Err(CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("不支持的 Skill 目录 schema: {}", parsed.schema_version),
            hint: "请升级客户端。".into(),
            retryable: false,
        });
    }
    Ok(OfficialSkillCatalogDto {
        schema_version: parsed.schema_version,
        skills: parsed.skills,
    })
}

pub fn find_skill(skill_id: &str) -> Result<OfficialSkillItemDto, CommandError> {
    let cat = load_catalog()?;
    cat.skills
        .into_iter()
        .find(|s| s.id == skill_id)
        .ok_or_else(|| CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("未找到官方 Skill: {skill_id}"),
            hint: "请用 skill.catalog 查看可导入列表（仅官方）。".into(),
            retryable: false,
        })
}

fn skill_markdown(item: &OfficialSkillItemDto) -> String {
    // Prefer living default for workflow; others get a concise official stub.
    if item.id == "wpmmcc-workflow" {
        return wpmmcc_pm_engine::render_default_skill_md().to_string();
    }
    format!(
        "---\nname: {}\ndescription: {}\ncompatibility: {}\n---\n\n# {}\n\n{}\n\n> Official skill `{id}`@{ver} from wpmmcc-dev. Do not upload custom skills through this app.\n\n## When to use\n\nUse this skill when the task matches: {desc}\n\n## First steps\n\n1. Call `get_project_brief` if a project is in scope.\n2. Follow wpmmcc-dev MCP/CLI surfaces only (no invented L3).\n",
        item.name,
        item.description,
        item.compatibility,
        item.name,
        item.description,
        id = item.id,
        ver = item.version,
        desc = item.description
    )
}

pub fn import_skill(
    item: &OfficialSkillItemDto,
    scope: &str,
    project_dir: Option<&Path>,
    home_dir: &Path,
) -> Result<PathBuf, CommandError> {
    let target = match scope {
        "user" => home_dir.join(".agents").join("skills").join(&item.id),
        "project" => {
            let root = project_dir.ok_or_else(|| CommandError {
                code: ErrorCode::ValidationFailed,
                message: "project 作用域需要 project_dir".into(),
                hint: "请先打开项目，或改用 scope=user。".into(),
                retryable: false,
            })?;
            root.join(".agents").join("skills").join(&item.id)
        }
        other => {
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("不支持的 Skill 作用域: {other}"),
                hint: "仅支持 user 或 project。".into(),
                retryable: false,
            });
        }
    };
    fs::create_dir_all(&target).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("创建 Skill 目录失败: {e}"),
        hint: "请检查写权限。".into(),
        retryable: true,
    })?;
    let md_path = target.join("SKILL.md");
    fs::write(&md_path, skill_markdown(item)).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("写入 SKILL.md 失败: {e}"),
        hint: "请检查磁盘空间。".into(),
        retryable: true,
    })?;
    Ok(md_path)
}
