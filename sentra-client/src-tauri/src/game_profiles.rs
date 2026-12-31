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

const CURATED_GAME_DEFS: &[StaticGameDef] = &[
    // =========================================================================
    // Windows PC Games (12 curated titles + aliases)
    // =========================================================================
    StaticGameDef {
        id: "valorant",
        aliases: &[],
        display_name: "Valorant",
        platform: "windows",
        process_names: &[
            "VALORANT-Win64-Shipping.exe",
            "VALORANT.exe",
            "RiotClientServices.exe",
        ],
        android_packages: &[],
        auth_domains: &["auth.riotgames.com", "valorant.secure.dyn.riotcdn.net"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "cs2",
        aliases: &["counter_strike_2"],
        display_name: "Counter-Strike 2",
        platform: "windows",
        process_names: &["cs2.exe"],
        android_packages: &[],
        auth_domains: &["api.steampowered.com", "store.steampowered.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "dota2",
        aliases: &["dota_2"],
        display_name: "Dota 2",
        platform: "windows",
        process_names: &["dota2.exe"],
        android_packages: &[],
        auth_domains: &["api.steampowered.com", "steamcommunity.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "lol",
        aliases: &["league_of_legends"],
        display_name: "League of Legends",
        platform: "windows",
        process_names: &[
            "League of Legends.exe",
            "LeagueClientUx.exe",
            "RiotClientServices.exe",
        ],
        android_packages: &[],
        auth_domains: &["auth.riotgames.com", "leagueoflegends.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "apex",
        aliases: &["apex_legends"],
        display_name: "Apex Legends",
        platform: "windows",
        process_names: &["r5apex.exe", "r5apex_dx12.exe"],
        android_packages: &[],
        auth_domains: &["accounts.ea.com", "r5-pc.stryder.respawn.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "warzone",
        aliases: &["cod_warzone"],
        display_name: "Call of Duty: Warzone",
        platform: "windows",
        process_names: &["cod.exe", "ModernWarfare.exe", "BlackOps6.exe"],
        android_packages: &[],
        auth_domains: &["eu.actual.battle.net", "us.actual.battle.net"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "fortnite",
        aliases: &[],
        display_name: "Fortnite",
        platform: "windows",
        process_names: &["FortniteClient-Win64-Shipping.exe", "FortniteLauncher.exe"],
        android_packages: &[],
        auth_domains: &[
            "account-public-service-prod.ol.epicgames.com",
            "launcher-public-service-prod06.ol.epicgames.com",
        ],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "ea_fc",
        aliases: &["eafc", "fifa"],
        display_name: "EA Sports FC",
        platform: "windows",
        process_names: &["FC25.exe", "FC24.exe"],
        android_packages: &[],
        auth_domains: &["accounts.ea.com", "signin.ea.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "poe2",
        aliases: &["poe1", "path_of_exile_2", "path_of_exile"],
        display_name: "Path of Exile 2",
        platform: "windows",
        process_names: &[
            "PathOfExileSteam.exe",
            "PathOfExile.exe",
            "PathOfExile2Steam.exe",
            "PathOfExile2.exe",
        ],
        android_packages: &[],
        auth_domains: &["pathofexile2.com", "pathofexile.com", "patch.poecdn.com"],
        dns_only_eligible: false,
    },
    StaticGameDef {
        id: "robrun",
        aliases: &[],
        display_name: "Robrun",
        platform: "windows",
        process_names: &["robrun.exe", "Robrun.exe", "RobrunLauncher.exe"],
        android_packages: &[],
        auth_domains: &["auth.robrun.com", "api.robrun.com", "matchmaking.robrun.com"],
        dns_only_eligible: false,
    },
    StaticGameDef {
        id: "gta_online",
        aliases: &["gtaonline", "gtav"],
        display_name: "GTA Online",
        platform: "windows",
        process_names: &["GTA5.exe", "GTA5_Enhanced.exe"],
        android_packages: &[],
        auth_domains: &["socialclub.rockstargames.com", "prod.ros.rockstargames.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "minecraft",
        aliases: &[],
        display_name: "Minecraft",
        platform: "windows",
        process_names: &["javaw.exe", "Minecraft.Windows.exe"],
        android_packages: &[],
        auth_domains: &["sessionserver.mojang.com", "api.minecraftservices.com"],
        dns_only_eligible: true,
    },
    // =========================================================================
    // Android Mobile Games (10 curated titles + aliases)
    // =========================================================================
    StaticGameDef {
        id: "pubg_mobile",
        aliases: &["pubgm"],
        display_name: "PUBG Mobile",
        platform: "android",
        process_names: &[],
        android_packages: &["com.tencent.ig", "com.pubg.krmobile"],
        auth_domains: &["www.pubgmobile.com", "ig-us-sdkapi.igamecj.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "cod_mobile",
        aliases: &["codm"],
        display_name: "Call of Duty: Mobile",
        platform: "android",
        process_names: &[],
        android_packages: &["com.activision.callofduty.shooter"],
        auth_domains: &["profile.callofduty.com", "s.activision.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "brawl_stars",
        aliases: &[],
        display_name: "Brawl Stars",
        platform: "android",
        process_names: &[],
        android_packages: &["com.supercell.brawlstars"],
        auth_domains: &["game.brawlstarsgame.com", "id.supercell.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "clash_royale",
        aliases: &[],
        display_name: "Clash Royale",
        platform: "android",
        process_names: &[],
        android_packages: &["com.supercell.clashroyale"],
        auth_domains: &["game.clashroyaleapp.com", "id.supercell.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "clash_of_clans",
        aliases: &[],
        display_name: "Clash of Clans",
        platform: "android",
        process_names: &[],
        android_packages: &["com.supercell.clashofclans"],
        auth_domains: &["gamea.clashofclans.com", "id.supercell.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "mlbb",
        aliases: &["mobile_legends"],
        display_name: "Mobile Legends: Bang Bang",
        platform: "android",
        process_names: &[],
        android_packages: &["com.mobile.legends"],
        auth_domains: &["m.mobilelegends.com", "api.mobilelegends.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "free_fire",
        aliases: &[],
        display_name: "Garena Free Fire",
        platform: "android",
        process_names: &[],
        android_packages: &["com.dts.freefireth", "com.dts.freefiremax"],
        auth_domains: &["ff.garena.com", "clientbp.ggblueshark.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "genshin",
        aliases: &["genshin_mobile", "genshin_impact"],
        display_name: "Genshin Impact",
        platform: "both",
        process_names: &["GenshinImpact.exe"],
        android_packages: &["com.miHoYo.GenshinImpact"],
        auth_domains: &["hk4e-sdk-os.hoyoverse.com", "genshin.hoyoverse.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "fc_mobile",
        aliases: &["eafc_mobile"],
        display_name: "EA Sports FC Mobile",
        platform: "android",
        process_names: &[],
        android_packages: &["com.ea.gp.fifamobile"],
        auth_domains: &["accounts.ea.com", "signin.ea.com"],
        dns_only_eligible: true,
    },
    StaticGameDef {
        id: "roblox",
        aliases: &["roblox_mobile"],
        display_name: "Roblox",
        platform: "both",
        process_names: &["RobloxPlayerBeta.exe"],
        android_packages: &["com.roblox.client"],
        auth_domains: &["www.roblox.com", "apis.roblox.com"],
        dns_only_eligible: true,
    },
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

/// Merges caller-supplied process names with curated profile defaults (deduplicated).
pub fn resolve_effective_process_names(
    game_id: Option<&str>,
    explicit_processes: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in explicit_processes {
        let trimmed = p.trim();
        if !trimmed.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    }
    if let Some(profile) = game_id.and_then(find_game_profile) {
        for p in profile.process_names {
            if !out.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                out.push(p);
            }
        }
    }
    out
}

/// Merges caller-supplied Android package names with curated profile defaults (deduplicated).
pub fn resolve_effective_android_packages(
    game_id: Option<&str>,
    explicit_packages: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pkg in explicit_packages {
        let trimmed = pkg.trim();
        if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    if let Some(profile) = game_id.and_then(find_game_profile) {
        for pkg in profile.android_packages {
            if !out.contains(&pkg) {
                out.push(pkg);
            }
        }
    }
    out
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
