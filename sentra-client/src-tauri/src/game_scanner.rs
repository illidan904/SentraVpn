use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedInstalledGame {
    pub id: String,
    pub name: String,
    pub launcher: String,
    pub install_path: Option<String>,
}

struct CatalogMatcher {
    id: &'static str,
    name: &'static str,
    steam_app_ids: &'static [&'static str],
    folder_hints: &'static [&'static str],
    epic_app_names: &'static [&'static str],
    riot_keys: &'static [&'static str],
    bnet_hints: &'static [&'static str],
}

const GAME_CATALOG: &[CatalogMatcher] = &[
    CatalogMatcher {
        id: "valorant",
        name: "Valorant",
        steam_app_ids: &[],
        folder_hints: &["valorant"],
        epic_app_names: &[],
        riot_keys: &["valorant"],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "lol",
        name: "League of Legends",
        steam_app_ids: &[],
        folder_hints: &["league of legends"],
        epic_app_names: &[],
        riot_keys: &["league_of_legends", "league of legends"],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "cs2",
        name: "Counter-Strike 2",
        steam_app_ids: &["730"],
        folder_hints: &["counter-strike global offensive", "counter-strike 2"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "dota2",
        name: "Dota 2",
        steam_app_ids: &["570"],
        folder_hints: &["dota 2 beta", "dota 2"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "fortnite",
        name: "Fortnite",
        steam_app_ids: &[],
        folder_hints: &["fortnite"],
        epic_app_names: &["fortnite"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "warzone",
        name: "Call of Duty / Warzone",
        steam_app_ids: &["1938090", "1962663"],
        folder_hints: &["call of duty", "warzone"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &["call of duty", "cod", "odin", "fore", "auks"],
    },
    CatalogMatcher {
        id: "apex",
        name: "Apex Legends",
        steam_app_ids: &["1172470"],
        folder_hints: &["apex legends", "apex"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "pubg",
        name: "PUBG: BATTLEGROUNDS",
        steam_app_ids: &["578080"],
        folder_hints: &["pubg"],
        epic_app_names: &["pubg"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "r6siege",
        name: "Rainbow Six Siege",
        steam_app_ids: &["359550"],
        folder_hints: &["tom clancy's rainbow six siege", "rainbow six siege"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "overwatch2",
        name: "Overwatch 2",
        steam_app_ids: &["2357570"],
        folder_hints: &["overwatch"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &["overwatch", "prometheus"],
    },
    CatalogMatcher {
        id: "rocketleague",
        name: "Rocket League",
        steam_app_ids: &["252950"],
        folder_hints: &["rocketleague", "rocket league"],
        epic_app_names: &["sugar", "rocketleague"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "gtaonline",
        name: "GTA Online",
        steam_app_ids: &["271590", "3240220"],
        folder_hints: &["grand theft auto v", "gtav"],
        epic_app_names: &["9d2d0eb64d5c44529cece33fe2a46482", "gtav"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "eafc",
        name: "EA Sports FC",
        steam_app_ids: &["2195250", "2669320"],
        folder_hints: &["ea sports fc 25", "ea sports fc 24", "ea sports fc"],
        epic_app_names: &["eafc", "fc25", "fc24"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "minecraft",
        name: "Minecraft",
        steam_app_ids: &[],
        folder_hints: &["minecraft", ".minecraft"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "rust",
        name: "Rust",
        steam_app_ids: &["252490"],
        folder_hints: &["rust"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "tarkov",
        name: "Escape from Tarkov",
        steam_app_ids: &[],
        folder_hints: &["eft", "escape from tarkov", "battlestate games"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "wow",
        name: "World of Warcraft",
        steam_app_ids: &[],
        folder_hints: &["world of warcraft"],
        epic_app_names: &[],
        riot_keys: &[],
        bnet_hints: &["world of warcraft", "wow"],
    },
    CatalogMatcher {
        id: "genshin",
        name: "Genshin Impact",
        steam_app_ids: &[],
        folder_hints: &["genshin impact"],
        epic_app_names: &["genshinimpact"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "dbd",
        name: "Dead by Daylight",
        steam_app_ids: &["381210"],
        folder_hints: &["dead by daylight"],
        epic_app_names: &["brill", "deadbydaylight"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "warframe",
        name: "Warframe",
        steam_app_ids: &["230410"],
        folder_hints: &["warframe"],
        epic_app_names: &["warframe"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "robrun",
        name: "Robrun",
        steam_app_ids: &[],
        folder_hints: &["robrun", "robrun-game"],
        epic_app_names: &["robrun"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "poe1",
        name: "Path of Exile",
        steam_app_ids: &["238960"],
        folder_hints: &["path of exile", "pathofexile"],
        epic_app_names: &["pathofexile"],
        riot_keys: &[],
        bnet_hints: &[],
    },
    CatalogMatcher {
        id: "poe2",
        name: "Path of Exile 2",
        steam_app_ids: &["2694490"],
        folder_hints: &["path of exile 2", "pathofexile2"],
        epic_app_names: &["pathofexile2"],
        riot_keys: &[],
        bnet_hints: &[],
    },
];

fn record_game(
    found: &mut HashMap<String, DetectedInstalledGame>,
    matcher: &CatalogMatcher,
    launcher: &str,
    install_path: Option<PathBuf>,
) {
    found
        .entry(matcher.id.to_string())
        .or_insert_with(|| DetectedInstalledGame {
            id: matcher.id.to_string(),
            name: matcher.name.to_string(),
            launcher: launcher.to_string(),
            install_path: install_path.map(|p| p.to_string_lossy().to_string()),
        });
}

fn parse_steam_library_paths(vdf_content: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in vdf_content.lines() {
        let trimmed = line.trim();
        // Matches lines like `"path"    "D:\\SteamLibrary"`
        if trimmed.starts_with("\"path\"") {
            let parts: Vec<&str> = trimmed.split('"').collect();
            if parts.len() >= 4 {
                let raw = parts[3].replace("\\\\", "\\");
                if !raw.is_empty() {
                    paths.push(PathBuf::from(raw));
                }
            }
        }
    }
    paths
}

fn scan_steam(found: &mut HashMap<String, DetectedInstalledGame>) {
    let mut steam_roots: Vec<PathBuf> = Vec::new();

    if cfg!(target_os = "windows") {
        for base in [
            r"C:\Program Files (x86)\Steam",
            r"C:\Program Files\Steam",
            r"D:\Steam",
            r"E:\Steam",
        ] {
            let p = PathBuf::from(base);
            if p.exists() {
                steam_roots.push(p);
            }
        }
    } else if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for rel in [
            "Library/Application Support/Steam",
            ".local/share/Steam",
            ".steam/steam",
        ] {
            let p = home.join(rel);
            if p.exists() {
                steam_roots.push(p);
            }
        }
    }

    let mut libraries: HashSet<PathBuf> = HashSet::new();
    for root in &steam_roots {
        libraries.insert(root.clone());
        let vdf = root.join("steamapps").join("libraryfolders.vdf");
        if let Ok(content) = fs::read_to_string(&vdf) {
            for lib in parse_steam_library_paths(&content) {
                libraries.insert(lib);
            }
        }
    }

    for lib in libraries {
        let steamapps = lib.join("steamapps");
        if let Ok(entries) = fs::read_dir(&steamapps) {
            for entry in entries.flatten() {
                let file_name = entry.file_name().to_string_lossy().to_string();
                if let Some(rest) = file_name.strip_prefix("appmanifest_") {
                    if let Some(appid) = rest.strip_suffix(".acf") {
                        for matcher in GAME_CATALOG {
                            if matcher.steam_app_ids.contains(&appid) {
                                record_game(found, matcher, "Steam", Some(entry.path()));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn scan_riot(found: &mut HashMap<String, DetectedInstalledGame>) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(prog_data) = std::env::var_os("ProgramData").map(PathBuf::from) {
        candidates.push(prog_data.join("Riot Games").join("RiotClientInstalls.json"));
    }
    if cfg!(target_os = "windows") {
        candidates.push(PathBuf::from(r"C:\ProgramData\Riot Games\RiotClientInstalls.json"));
    }

    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path) {
            let lower = raw.to_lowercase();
            for matcher in GAME_CATALOG {
                if !matcher.riot_keys.is_empty()
                    && matcher.riot_keys.iter().any(|k| lower.contains(k))
                {
                    record_game(found, matcher, "Riot Client", Some(path.clone()));
                }
            }
        }
    }

    if cfg!(target_os = "windows") {
        for root in [r"C:\Riot Games", r"D:\Riot Games", r"E:\Riot Games"] {
            let root_path = Path::new(root);
            if !root_path.exists() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(root_path) {
                for entry in entries.flatten() {
                    let dir_name = entry.file_name().to_string_lossy().to_lowercase();
                    for matcher in GAME_CATALOG {
                        if !matcher.riot_keys.is_empty()
                            && matcher.folder_hints.iter().any(|h| dir_name.contains(h))
                        {
                            record_game(found, matcher, "Riot Client", Some(entry.path()));
                        }
                    }
                }
            }
        }
    }
}

fn scan_epic(found: &mut HashMap<String, DetectedInstalledGame>) {
    let mut installed_dats: Vec<PathBuf> = Vec::new();
    if let Some(prog_data) = std::env::var_os("ProgramData").map(PathBuf::from) {
        installed_dats.push(
            prog_data
                .join("Epic")
                .join("UnrealEngineLauncher")
                .join("LauncherInstalled.dat"),
        );
    }
    if cfg!(target_os = "windows") {
        installed_dats.push(PathBuf::from(
            r"C:\ProgramData\Epic\UnrealEngineLauncher\LauncherInstalled.dat",
        ));
    }

    for dat in installed_dats {
        if let Ok(raw) = fs::read_to_string(&dat) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(list) = json.get("InstallationList").and_then(|v| v.as_array()) {
                    for item in list {
                        let app_name = item
                            .get("AppName")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_lowercase();
                        let install_loc = item
                            .get("InstallLocation")
                            .and_then(|v| v.as_str())
                            .map(PathBuf::from);
                        let loc_lower = install_loc
                            .as_ref()
                            .map(|p| p.to_string_lossy().to_lowercase())
                            .unwrap_or_default();

                        for matcher in GAME_CATALOG {
                            let matched_app = matcher
                                .epic_app_names
                                .iter()
                                .any(|k| !k.is_empty() && (app_name == *k || app_name.contains(k)));
                            let matched_folder = matcher
                                .folder_hints
                                .iter()
                                .any(|h| loc_lower.contains(h));
                            if matched_app || matched_folder {
                                record_game(found, matcher, "Epic Games", install_loc.clone());
                            }
                        }
                    }
                }
            }
        }
    }
}

fn scan_common_launchers(found: &mut HashMap<String, DetectedInstalledGame>) {
    let mut dirs_to_check: Vec<(PathBuf, &str)> = Vec::new();

    if cfg!(target_os = "windows") {
        for (p, launcher) in [
            (r"C:\Program Files (x86)\Battle.net", "Battle.net"),
            (r"C:\Program Files\EA Games", "EA Desktop"),
            (r"D:\EA Games", "EA Desktop"),
            (r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games", "Ubisoft Connect"),
            (r"C:\Program Files\Epic Games", "Epic Games"),
            (r"D:\Epic Games", "Epic Games"),
            (r"C:\Battlestate Games", "BSG Launcher"),
            (r"D:\Battlestate Games", "BSG Launcher"),
            (r"C:\Program Files\Genshin Impact", "HoYoPlay"),
            (r"C:\Program Files (x86)\Grinding Gear Games", "GGG Standalone"),
            (r"C:\Program Files\Grinding Gear Games", "GGG Standalone"),
            (r"D:\Grinding Gear Games", "GGG Standalone"),
            (r"C:\Program Files\Robrun", "Robrun Launcher"),
            (r"D:\Robrun", "Robrun Launcher"),
            (r"D:\Games", "Local Install"),
            (r"C:\Games", "Local Install"),
        ] {
            dirs_to_check.push((PathBuf::from(p), launcher));
        }

        if let Some(app_data) = std::env::var_os("APPDATA").map(PathBuf::from) {
            let mc = app_data.join(".minecraft");
            if mc.exists() {
                if let Some(matcher) = GAME_CATALOG.iter().find(|m| m.id == "minecraft") {
                    record_game(found, matcher, "Minecraft Launcher", Some(mc));
                }
            }
        }
        if let Some(prog_data) = std::env::var_os("ProgramData").map(PathBuf::from) {
            let bnet_db = prog_data.join("Battle.net").join("Agent").join("product.db");
            if let Ok(bytes) = fs::read(&bnet_db) {
                let text = String::from_utf8_lossy(&bytes).to_lowercase();
                for matcher in GAME_CATALOG {
                    if !matcher.bnet_hints.is_empty()
                        && matcher.bnet_hints.iter().any(|h| text.contains(h))
                    {
                        record_game(found, matcher, "Battle.net", Some(bnet_db.clone()));
                    }
                }
            }
        }
    }

    for (dir, launcher) in dirs_to_check {
        if !dir.exists() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name_lower = entry.file_name().to_string_lossy().to_lowercase();
                for matcher in GAME_CATALOG {
                    if matcher.folder_hints.iter().any(|h| name_lower.contains(h)) {
                        record_game(found, matcher, launcher, Some(entry.path()));
                    }
                }
            }
        }
    }
}

/// Scans Steam, Riot, Epic, Battle.net, EA/Ubisoft, and common desktop install directories
/// for supported multiplayer titles without modifying any files.
pub fn scan_installed_games_sync() -> Vec<DetectedInstalledGame> {
    let mut found: HashMap<String, DetectedInstalledGame> = HashMap::new();
    scan_steam(&mut found);
    scan_riot(&mut found);
    scan_epic(&mut found);
    scan_common_launchers(&mut found);

    let mut list: Vec<DetectedInstalledGame> = found.into_values().collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_steam_libraryfolders_vdf() {
        let sample = r#"
"libraryfolders"
{
    "0"
    {
        "path"      "C:\\Program Files (x86)\\Steam"
    }
    "1"
    {
        "path"      "D:\\SteamLibrary"
    }
}
"#;
        let paths = parse_steam_library_paths(sample);
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].to_string_lossy(), r"C:\Program Files (x86)\Steam");
        assert_eq!(paths[1].to_string_lossy(), r"D:\SteamLibrary");
    }

    #[test]
    fn catalog_includes_robrun_and_path_of_exile_1_and_2() {
        let robrun = GAME_CATALOG.iter().find(|m| m.id == "robrun").expect("robrun missing");
        assert!(robrun.folder_hints.contains(&"robrun"));

        let poe1 = GAME_CATALOG.iter().find(|m| m.id == "poe1").expect("poe1 missing");
        assert!(poe1.steam_app_ids.contains(&"238960"));

        let poe2 = GAME_CATALOG.iter().find(|m| m.id == "poe2").expect("poe2 missing");
        assert!(poe2.steam_app_ids.contains(&"2694490"));
    }
}
