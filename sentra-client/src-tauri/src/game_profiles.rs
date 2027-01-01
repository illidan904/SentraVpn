//! Curated Per-Game Process, Android Package, and Auth-Domain Registry
//! for SentraVPN Gaming Hub (Windows & Android).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CuratedGameProfile {
    pub id: String,
    pub display_name: String,
    pub platform: String, // "windows" | "android" | "both"
    pub process_names: Vec<String>,
    pub android_packages: Vec<String>,
    pub auth_domains: Vec<String>,
    pub dns_only_eligible: bool,
}

struct StaticGameDef {
    id: &'static str,
    aliases: &'static [&'static str],
    display_name: &'static str,
    platform: &'static str,
    process_names: &'static [&'static str],
    android_packages: &'static [&'static str],
    auth_domains: &'static [&'static str],
    dns_only_eligible: bool,
}

const fn win_game(
    id: &'static str,
    aliases: &'static [&'static str],
    display_name: &'static str,
    process_names: &'static [&'static str],
    auth_domains: &'static [&'static str],
    dns_only_eligible: bool,
) -> StaticGameDef {
    StaticGameDef {
        id,
        aliases,
        display_name,
        platform: "windows",
        process_names,
        android_packages: &[],
        auth_domains,
        dns_only_eligible,
    }
}

const fn android_game(
    id: &'static str,
    aliases: &'static [&'static str],
    display_name: &'static str,
    android_packages: &'static [&'static str],
    auth_domains: &'static [&'static str],
) -> StaticGameDef {
    StaticGameDef {
        id,
        aliases,
        display_name,
        platform: "android",
        process_names: &[],
        android_packages,
        auth_domains,
        dns_only_eligible: true,
    }
}

const fn cross_game(
    id: &'static str,
    aliases: &'static [&'static str],
    display_name: &'static str,
    process_names: &'static [&'static str],
    android_packages: &'static [&'static str],
    auth_domains: &'static [&'static str],
) -> StaticGameDef {
    StaticGameDef {
        id,
        aliases,
        display_name,
        platform: "both",
        process_names,
        android_packages,
        auth_domains,
        dns_only_eligible: true,
    }
}

const CURATED_GAME_DEFS: &[StaticGameDef] = &[
    // Windows PC Games (12 curated titles + aliases)
    win_game("valorant", &[], "Valorant", &["VALORANT-Win64-Shipping.exe", "VALORANT.exe", "RiotClientServices.exe"], &["auth.riotgames.com", "valorant.secure.dyn.riotcdn.net"], true),
    win_game("cs2", &["counter_strike_2"], "Counter-Strike 2", &["cs2.exe"], &["api.steampowered.com", "store.steampowered.com"], true),
    win_game("dota2", &["dota_2"], "Dota 2", &["dota2.exe"], &["api.steampowered.com", "steamcommunity.com"], true),
    win_game("lol", &["league_of_legends"], "League of Legends", &["League of Legends.exe", "LeagueClientUx.exe", "RiotClientServices.exe"], &["auth.riotgames.com", "leagueoflegends.com"], true),
    win_game("apex", &["apex_legends"], "Apex Legends", &["r5apex.exe", "r5apex_dx12.exe"], &["accounts.ea.com", "r5-pc.stryder.respawn.com"], true),
    win_game("warzone", &["cod_warzone"], "Call of Duty: Warzone", &["cod.exe", "ModernWarfare.exe", "BlackOps6.exe"], &["eu.actual.battle.net", "us.actual.battle.net"], true),
    win_game("fortnite", &[], "Fortnite", &["FortniteClient-Win64-Shipping.exe", "FortniteLauncher.exe"], &["account-public-service-prod.ol.epicgames.com", "launcher-public-service-prod06.ol.epicgames.com"], true),
    win_game("ea_fc", &["eafc", "fifa"], "EA Sports FC", &["FC25.exe", "FC24.exe"], &["accounts.ea.com", "signin.ea.com"], true),
    win_game("poe2", &["poe1", "path_of_exile_2", "path_of_exile"], "Path of Exile 2", &["PathOfExileSteam.exe", "PathOfExile.exe", "PathOfExile2Steam.exe", "PathOfExile2.exe"], &["pathofexile2.com", "pathofexile.com", "patch.poecdn.com"], false),
    win_game("robrun", &[], "Robrun", &["robrun.exe", "Robrun.exe", "RobrunLauncher.exe"], &["auth.robrun.com", "api.robrun.com", "matchmaking.robrun.com"], false),
    win_game("gta_online", &["gtaonline", "gtav"], "GTA Online", &["GTA5.exe", "GTA5_Enhanced.exe"], &["socialclub.rockstargames.com", "prod.ros.rockstargames.com"], true),
    win_game("minecraft", &[], "Minecraft", &["javaw.exe", "Minecraft.Windows.exe"], &["sessionserver.mojang.com", "api.minecraftservices.com"], true),
    // Android Mobile Games (10 curated titles + aliases)
    android_game("pubg_mobile", &["pubgm"], "PUBG Mobile", &["com.tencent.ig", "com.pubg.krmobile"], &["www.pubgmobile.com", "ig-us-sdkapi.igamecj.com"]),
    android_game("cod_mobile", &["codm"], "Call of Duty: Mobile", &["com.activision.callofduty.shooter"], &["profile.callofduty.com", "s.activision.com"]),
    android_game("brawl_stars", &[], "Brawl Stars", &["com.supercell.brawlstars"], &["game.brawlstarsgame.com", "id.supercell.com"]),
    android_game("clash_royale", &[], "Clash Royale", &["com.supercell.clashroyale"], &["game.clashroyaleapp.com", "id.supercell.com"]),
    android_game("clash_of_clans", &[], "Clash of Clans", &["com.supercell.clashofclans"], &["gamea.clashofclans.com", "id.supercell.com"]),
    android_game("mlbb", &["mobile_legends"], "Mobile Legends: Bang Bang", &["com.mobile.legends"], &["m.mobilelegends.com", "api.mobilelegends.com"]),
    android_game("free_fire", &[], "Garena Free Fire", &["com.dts.freefireth", "com.dts.freefiremax"], &["ff.garena.com", "clientbp.ggblueshark.com"]),
    cross_game("genshin", &["genshin_mobile", "genshin_impact"], "Genshin Impact", &["GenshinImpact.exe"], &["com.miHoYo.GenshinImpact"], &["hk4e-sdk-os.hoyoverse.com", "genshin.hoyoverse.com"]),
    android_game("fc_mobile", &["eafc_mobile"], "EA Sports FC Mobile", &["com.ea.gp.fifamobile"], &["accounts.ea.com", "signin.ea.com"]),
    cross_game("roblox", &["roblox_mobile"], "Roblox", &["RobloxPlayerBeta.exe"], &["com.roblox.client"], &["www.roblox.com", "apis.roblox.com"]),
];

impl StaticGameDef {
    fn to_profile(&self) -> CuratedGameProfile {
        CuratedGameProfile {
            id: self.id.to_string(),
            display_name: self.display_name.to_string(),
            platform: self.platform.to_string(),
            process_names: self.process_names.iter().map(|s| (*s).to_string()).collect(),
            android_packages: self
                .android_packages
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            auth_domains: self.auth_domains.iter().map(|s| (*s).to_string()).collect(),
            dns_only_eligible: self.dns_only_eligible,
        }
    }
}

/// Returns all curated game profiles in deterministic order.
pub fn list_curated_game_profiles() -> Vec<CuratedGameProfile> {
    CURATED_GAME_DEFS.iter().map(StaticGameDef::to_profile).collect()
}

/// Looks up a curated game profile by canonical ID or known alias (case-insensitive).
pub fn find_game_profile(game_id: &str) -> Option<CuratedGameProfile> {
    let needle = game_id.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    CURATED_GAME_DEFS
        .iter()
        .find(|def| {
            def.id == needle || def.aliases.iter().any(|alias| *alias == needle)
        })
        .map(StaticGameDef::to_profile)
}

fn merge_unique_strings(
    explicit: &[String],
    defaults: Vec<String>,
    case_insensitive: bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let contains = |list: &[String], item: &str| {
        if case_insensitive {
            list.iter().any(|x| x.eq_ignore_ascii_case(item))
        } else {
            list.iter().any(|x| x == item)
        }
    };
    for raw in explicit {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !contains(&out, trimmed) {
            out.push(trimmed.to_string());
        }
    }
    for def in defaults {
        if !contains(&out, &def) {
            out.push(def);
        }
    }
    out
}

/// Merges caller-supplied process names with curated profile defaults (deduplicated).
pub fn resolve_effective_process_names(
    game_id: Option<&str>,
    explicit_processes: &[String],
) -> Vec<String> {
    let defaults = game_id
        .and_then(find_game_profile)
        .map(|p| p.process_names)
        .unwrap_or_default();
    merge_unique_strings(explicit_processes, defaults, true)
}

/// Merges caller-supplied Android package names with curated profile defaults (deduplicated).
pub fn resolve_effective_android_packages(
    game_id: Option<&str>,
    explicit_packages: &[String],
) -> Vec<String> {
    let defaults = game_id
        .and_then(find_game_profile)
        .map(|p| p.android_packages)
        .unwrap_or_default();
    merge_unique_strings(explicit_packages, defaults, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_curated_windows_and_android_games() {
        let valorant = find_game_profile("valorant").expect("valorant profile");
        assert!(valorant
            .process_names
            .contains(&"VALORANT-Win64-Shipping.exe".to_string()));
        assert!(valorant
            .process_names
            .contains(&"RiotClientServices.exe".to_string()));

        let ea_fc = find_game_profile("eafc").expect("eafc alias");
        assert_eq!(ea_fc.id, "ea_fc");
        assert!(ea_fc.process_names.contains(&"FC25.exe".to_string()));

        let pubgm = find_game_profile("pubg_mobile").expect("pubg_mobile");
        assert!(pubgm.android_packages.contains(&"com.tencent.ig".to_string()));
        assert!(pubgm
            .android_packages
            .contains(&"com.pubg.krmobile".to_string()));

        let codm = find_game_profile("cod_mobile").expect("cod_mobile");
        assert!(codm
            .android_packages
            .contains(&"com.activision.callofduty.shooter".to_string()));

        let fc_mobile = find_game_profile("eafc_mobile").expect("eafc_mobile alias");
        assert_eq!(fc_mobile.id, "fc_mobile");
        assert!(fc_mobile
            .android_packages
            .contains(&"com.ea.gp.fifamobile".to_string()));
    }

    #[test]
    fn merges_explicit_and_curated_processes_without_duplicates() {
        let merged = resolve_effective_process_names(
            Some("cs2"),
            &["cs2.exe".to_string(), "CustomGame.exe".to_string()],
        );
        assert_eq!(merged, vec!["cs2.exe", "CustomGame.exe"]);
    }
}
