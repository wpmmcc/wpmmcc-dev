//! Orphan compose-volume tombstones (C-12 / W5.1).
//!
//! When a project is deleted with `delete_volumes=false`, remember the compose
//! project name so the UI can later offer an L3 cleanup without the project dir.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{PmError, atomic_write_bytes};

const TOMBSTONE_FILE: &str = "orphan-volume-tombstones.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanVolumeTombstone {
    pub id: String,
    pub project_id: String,
    pub compose_project: String,
    pub root_path: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TombstoneFile {
    #[serde(default)]
    pub tombstones: Vec<OrphanVolumeTombstone>,
}

fn tombstone_path(data_dir: &Path) -> PathBuf {
    data_dir.join(TOMBSTONE_FILE)
}

fn load(data_dir: &Path) -> TombstoneFile {
    let path = tombstone_path(data_dir);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save(data_dir: &Path, file: &TombstoneFile) -> Result<(), PmError> {
    fs::create_dir_all(data_dir)?;
    let bytes = serde_json::to_vec_pretty(file)?;
    atomic_write_bytes(&tombstone_path(data_dir), &bytes)
}

/// Compose project naming convention used by wpmmcc-dev stacks.
pub fn compose_project_name(project_id: &str) -> String {
    format!("wpmmcc-{project_id}")
}

/// Record a tombstone after project delete when volumes were intentionally kept.
pub fn record_orphan_volume_tombstone(
    data_dir: &Path,
    project_id: &str,
    root_path: Option<&Path>,
) -> Result<OrphanVolumeTombstone, PmError> {
    let mut file = load(data_dir);
    // Replace any prior tombstone for the same project_id.
    file.tombstones.retain(|t| t.project_id != project_id);
    let entry = OrphanVolumeTombstone {
        id: format!("ovt_{}", &Uuid::new_v4().simple().to_string()[..12]),
        project_id: project_id.to_string(),
        compose_project: compose_project_name(project_id),
        root_path: root_path.map(|p| p.display().to_string()),
        created_at: Utc::now().to_rfc3339(),
        note: "项目已删除但默认保留命名卷；可用 docker/podman volume 清理（L3）".to_string(),
    };
    file.tombstones.push(entry.clone());
    save(data_dir, &file)?;
    Ok(entry)
}

pub fn list_orphan_volume_tombstones(data_dir: &Path) -> Vec<OrphanVolumeTombstone> {
    load(data_dir).tombstones
}

pub fn remove_orphan_volume_tombstone(data_dir: &Path, tombstone_id: &str) -> Result<bool, PmError> {
    let mut file = load(data_dir);
    let before = file.tombstones.len();
    file.tombstones.retain(|t| t.id != tombstone_id);
    if file.tombstones.len() == before {
        return Ok(false);
    }
    save(data_dir, &file)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Guard(PathBuf);
    impl Guard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "wpmmcc-ovt-{label}-{}",
                Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn record_list_and_remove_tombstone() {
        let g = Guard::new("basic");
        let t = record_orphan_volume_tombstone(&g.0, "proj_abc", Some(Path::new("/tmp/p"))).unwrap();
        assert_eq!(t.compose_project, "wpmmcc-proj_abc");
        let list = list_orphan_volume_tombstones(&g.0);
        assert_eq!(list.len(), 1);
        assert!(remove_orphan_volume_tombstone(&g.0, &t.id).unwrap());
        assert!(list_orphan_volume_tombstones(&g.0).is_empty());
    }
}
