/**
 * Platform-Aware Multiplayer Game Catalog (Desktop + Android Mobile) & Regional Endpoints
 * for Sentra Gaming Hub.
 *
 * Every game profile declares:
 * - `platforms`: `['desktop'] | ['android'] | ['desktop', 'android']`
 * - `optimizationType`: `'anti_sanction_dns' | 'dns_ping_boost' | 'vpn_gaming'`
 * - `recommendedDnsIds`: prioritized resolver IDs from `gamingDns.ts`
 * - realistic Middle East / Europe regional probe endpoints and matchmaking domains.
 */

export const DEFAULT_LAUNCHER_PROCESSES = [
  'Discord.exe',
  'DiscordPTB.exe',
  'DiscordCanary.exe',
  'steam.exe',
  'steamwebhelper.exe',
  'RiotClientServices.exe',
  'RiotClientUx.exe',
  'EpicGamesLauncher.exe',
  'Battle.net.exe',
  'EADesktop.exe',
  'upc.exe',
  'Launcher.exe',
  'Telegram.exe',
];

export const DEFAULT_REGION_ENDPOINTS = {
  BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
  AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
  DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
  TR: 'https://www.turktelekom.com.tr',
};

export const MOBILE_ME_EU_REGION_ENDPOINTS = {
  BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
  AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
  DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
  TR: 'https://www.turktelekom.com.tr',
};

export const DEFAULT_DESKTOP_PINNED_GAME_IDS = [
  'valorant',
  'cs2',
  'dota2',
  'lol',
  'fortnite',
  'warzone',
  'apex',
  'pubg',
];

export const DEFAULT_ANDROID_PINNED_GAME_IDS = [
  'pubg_mobile',
  'cod_mobile',
  'free_fire',
  'mlbb',
  'brawl_stars',
  'clash_of_clans',
  'clash_royale',
  'eafc_mobile',
];

/**
 * Target competitive game server regions supported by the Region Selector & WireGuard matcher.
 */
export const GAME_SERVER_REGIONS = [
  {
    id: 'auto',
    code: 'AUTO',
    label: { en: 'Auto (Lowest Ping)', fa: 'خودکار (کمترین پینگ)' },
    shortLabel: { en: 'Auto', fa: 'خودکار' },
    probeUrl: null,
  },
  {
    id: 'BH',
    code: 'BH',
    label: { en: 'Bahrain / Middle East', fa: 'بحرین / خاورمیانه' },
    shortLabel: { en: 'Bahrain', fa: 'بحرین' },
    probeUrl: DEFAULT_REGION_ENDPOINTS.BH,
  },
  {
    id: 'AE',
    code: 'AE',
    label: { en: 'Dubai / UAE', fa: 'دبی / امارات' },
    shortLabel: { en: 'Dubai', fa: 'دبی' },
    probeUrl: DEFAULT_REGION_ENDPOINTS.AE,
  },
  {
    id: 'DE',
    code: 'DE',
    label: { en: 'Frankfurt / EU Central', fa: 'فرانکفورت / اروپا' },
    shortLabel: { en: 'Frankfurt', fa: 'فرانکفورت' },
    probeUrl: DEFAULT_REGION_ENDPOINTS.DE,
  },
  {
    id: 'TR',
    code: 'TR',
    label: { en: 'Istanbul / Turkey', fa: 'استانبول / ترکیه' },
    shortLabel: { en: 'Turkey', fa: 'ترکیه' },
    probeUrl: DEFAULT_REGION_ENDPOINTS.TR,
  },
];

/**
 * @typedef {'crosshair' | 'swords' | 'shield' | 'flame' | 'trophy' | 'car' | 'blocks' | 'compass' | 'sparkles' | 'skull' | 'zap' | 'globe'} GameIconKey
 * @typedef {'desktop' | 'android'} GamePlatform
 * @typedef {'anti_sanction_dns' | 'dns_ping_boost' | 'vpn_gaming'} GameOptimizationType
 *
 * @typedef {Object} GameProfile
 * @property {string} id
 * @property {string} shortName
 * @property {GameIconKey} iconKey
 * @property {string} category
 * @property {string} launcher
 * @property {GamePlatform[]} platforms
 * @property {GameOptimizationType} optimizationType
 * @property {string[]} recommendedDnsIds
 * @property {string[]} steamAppIds
 * @property {string[]} [packageNames]
 * @property {number} [mobilePriority]
 * @property {{ en: string; fa: string }} name
 * @property {{ en: string; fa: string }} publisher
 * @property {{ en: string; fa: string }} regionTag
 * @property {string[]} testDomains
 * @property {number} probePort
 * @property {string} fallbackProbeHost
 * @property {string[]} webProbeUrls
 * @property {string[]} processNames
 * @property {string[]} launcherProcesses
 * @property {Record<string, string>} regionEndpoints
 * @property {boolean} [isMetaProfile]
 */

/** @type {GameProfile[]} */
const DESKTOP_GAME_PROFILES = [
  {
    id: 'valorant',
    shortName: 'Valorant',
    iconKey: 'crosshair',
    category: 'FPS',
    launcher: 'Riot Client',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'shecan_free', 'dns_403'],
    steamAppIds: [],
    name: { en: 'Valorant', fa: 'ولورانت (Valorant)' },
    publisher: { en: 'Riot Games', fa: 'Riot Games' },
    regionTag: { en: 'Bahrain · Dubai · Frankfurt', fa: 'بحرین · دبی · فرانکفورت' },
    testDomains: ['auth.riotgames.com', 'valorant.secure.dyn.riotcdn.net'],
    probePort: 443,
    fallbackProbeHost: 'auth.riotgames.com',
    webProbeUrls: ['https://auth.riotgames.com', 'https://valorant.secure.dyn.riotcdn.net'],
    processNames: ['VALORANT-Win64-Shipping.exe', 'VALORANT.exe'],
    launcherProcesses: ['RiotClientServices.exe', 'RiotClientUx.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'cs2',
    shortName: 'CS2',
    iconKey: 'crosshair',
    category: 'FPS',
    launcher: 'Steam',
    platforms: ['desktop'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'level3_gaming_1', 'radar_game'],
    steamAppIds: ['730'],
    name: { en: 'Counter-Strike 2', fa: 'کانتر استرایک ۲ (CS2)' },
    publisher: { en: 'Valve / Steam', fa: 'Valve / Steam' },
    regionTag: { en: 'Dubai · Vienna · Stockholm', fa: 'دبی · وین · استکهلم' },
    testDomains: ['api.steampowered.com', 'store.steampowered.com'],
    probePort: 443,
    fallbackProbeHost: 'api.steampowered.com',
    webProbeUrls: ['https://api.steampowered.com', 'https://store.steampowered.com'],
    processNames: ['cs2.exe'],
    launcherProcesses: ['steam.exe', 'steamwebhelper.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'dota2',
    shortName: 'Dota 2',
    iconKey: 'swords',
    category: 'MOBA',
    launcher: 'Steam',
    platforms: ['desktop'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'gcore', 'google', 'level3_gaming_1', 'quad9_unfiltered'],
    steamAppIds: ['570'],
    name: { en: 'Dota 2', fa: 'دوتا ۲ (Dota 2)' },
    publisher: { en: 'Valve SDR', fa: 'Valve SDR' },
    regionTag: { en: 'Dubai · Stockholm · Frankfurt', fa: 'دبی · استکهلم · فرانکفورت' },
    testDomains: ['api.steampowered.com', 'steamcommunity.com'],
    probePort: 443,
    fallbackProbeHost: 'steamcommunity.com',
    webProbeUrls: ['https://api.steampowered.com', 'https://steamcommunity.com'],
    processNames: ['dota2.exe'],
    launcherProcesses: ['steam.exe', 'steamwebhelper.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'lol',
    shortName: 'LoL',
    iconKey: 'swords',
    category: 'MOBA',
    launcher: 'Riot Client',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'shelter', 'dns_403'],
    steamAppIds: [],
    name: { en: 'League of Legends', fa: 'لیگ آو لجندز (LoL)' },
    publisher: { en: 'Riot Games', fa: 'Riot Games' },
    regionTag: { en: 'ME · EUW · EUNE', fa: 'خاورمیانه · اروپا' },
    testDomains: ['auth.riotgames.com', 'leagueoflegends.com'],
    probePort: 443,
    fallbackProbeHost: 'auth.riotgames.com',
    webProbeUrls: ['https://auth.riotgames.com', 'https://www.leagueoflegends.com'],
    processNames: ['League of Legends.exe', 'LeagueClientUx.exe'],
    launcherProcesses: ['RiotClientServices.exe', 'RiotClientUx.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'fortnite',
    shortName: 'Fortnite',
    iconKey: 'zap',
    category: 'Battle Royale',
    launcher: 'Epic Games',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403', 'shelter'],
    steamAppIds: [],
    name: { en: 'Fortnite', fa: 'فورتنایت (Fortnite)' },
    publisher: { en: 'Epic Games', fa: 'Epic Games' },
    regionTag: { en: 'Bahrain ME · Frankfurt EU', fa: 'بحرین · فرانکفورت' },
    testDomains: [
      'account-public-service-prod.ol.epicgames.com',
      'launcher-public-service-prod06.ol.epicgames.com',
    ],
    probePort: 443,
    fallbackProbeHost: 'account-public-service-prod.ol.epicgames.com',
    webProbeUrls: [
      'https://account-public-service-prod.ol.epicgames.com',
      'https://www.epicgames.com',
    ],
    processNames: ['FortniteClient-Win64-Shipping.exe', 'FortniteLauncher.exe'],
    launcherProcesses: ['EpicGamesLauncher.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'warzone',
    shortName: 'Warzone',
    iconKey: 'crosshair',
    category: 'FPS',
    launcher: 'Battle.net / Steam',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'begzar', 'shecan_free'],
    steamAppIds: ['1938090', '1962663'],
    name: { en: 'Call of Duty / Warzone', fa: 'کال آو دیوتی / وارزون' },
    publisher: { en: 'Activision', fa: 'Activision' },
    regionTag: { en: 'Bahrain · Frankfurt · Amsterdam', fa: 'بحرین · فرانکفورت · آمستردام' },
    testDomains: ['eu.actual.battle.net', 'us.actual.battle.net'],
    probePort: 443,
    fallbackProbeHost: 'eu.actual.battle.net',
    webProbeUrls: ['https://eu.actual.battle.net', 'https://www.callofduty.com'],
    processNames: ['cod.exe', 'ModernWarfare.exe', 'BlackOps6.exe'],
    launcherProcesses: ['Battle.net.exe', 'steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'apex',
    shortName: 'Apex',
    iconKey: 'flame',
    category: 'Battle Royale',
    launcher: 'Steam / EA',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'shelter', 'begzar'],
    steamAppIds: ['1172470'],
    name: { en: 'Apex Legends', fa: 'اپکس لجندز (Apex Legends)' },
    publisher: { en: 'Electronic Arts / Respawn', fa: 'EA / Respawn' },
    regionTag: { en: 'Bahrain · Frankfurt · Belgium', fa: 'بحرین · فرانکفورت · بلژیک' },
    testDomains: ['accounts.ea.com', 'r5-pc.stryder.respawn.com'],
    probePort: 443,
    fallbackProbeHost: 'accounts.ea.com',
    webProbeUrls: ['https://accounts.ea.com', 'https://www.ea.com'],
    processNames: ['r5apex.exe', 'r5apex_dx12.exe'],
    launcherProcesses: ['steam.exe', 'EADesktop.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'pubg',
    shortName: 'PUBG',
    iconKey: 'crosshair',
    category: 'Battle Royale',
    launcher: 'Steam',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'dnspod_tencent', 'cloudflare_gaming', 'gcore'],
    steamAppIds: ['578080'],
    name: { en: 'PUBG: BATTLEGROUNDS', fa: 'پابجی (PUBG)' },
    publisher: { en: 'Krafton', fa: 'Krafton' },
    regionTag: { en: 'Middle East · Frankfurt · EU', fa: 'خاورمیانه · فرانکفورت · اروپا' },
    testDomains: ['accounts.krafton.com', 'pubg.com'],
    probePort: 443,
    fallbackProbeHost: 'accounts.krafton.com',
    webProbeUrls: ['https://accounts.krafton.com', 'https://pubg.com'],
    processNames: ['TslGame.exe', 'ExecPubg.exe'],
    launcherProcesses: ['steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'r6siege',
    shortName: 'R6 Siege',
    iconKey: 'shield',
    category: 'FPS',
    launcher: 'Ubisoft / Steam',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403', 'shelter'],
    steamAppIds: ['359550'],
    name: { en: 'Rainbow Six Siege', fa: 'رینبو سیکس سیج (R6 Siege)' },
    publisher: { en: 'Ubisoft', fa: 'Ubisoft' },
    regionTag: { en: 'UAE North · EU Central', fa: 'امارات · اروپای مرکزی' },
    testDomains: ['public-ubiservices.ubi.com', 'connect.ubisoft.com'],
    probePort: 443,
    fallbackProbeHost: 'public-ubiservices.ubi.com',
    webProbeUrls: ['https://public-ubiservices.ubi.com', 'https://connect.ubisoft.com'],
    processNames: ['RainbowSix.exe', 'RainbowSix_Vulkan.exe', 'RainbowSix_DX11.exe'],
    launcherProcesses: ['upc.exe', 'steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'overwatch2',
    shortName: 'Overwatch 2',
    iconKey: 'shield',
    category: 'FPS',
    launcher: 'Battle.net / Steam',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'begzar', 'shelter', 'shecan_free'],
    steamAppIds: ['2357570'],
    name: { en: 'Overwatch 2', fa: 'اورواچ ۲ (Overwatch 2)' },
    publisher: { en: 'Blizzard Entertainment', fa: 'Blizzard' },
    regionTag: { en: 'Middle East · EU Central', fa: 'خاورمیانه · اروپا' },
    testDomains: ['eu.actual.battle.net', 'overwatch.blizzard.com'],
    probePort: 443,
    fallbackProbeHost: 'eu.actual.battle.net',
    webProbeUrls: ['https://eu.actual.battle.net', 'https://overwatch.blizzard.com'],
    processNames: ['Overwatch.exe'],
    launcherProcesses: ['Battle.net.exe', 'steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'rocketleague',
    shortName: 'Rocket League',
    iconKey: 'car',
    category: 'Sports',
    launcher: 'Epic Games',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403'],
    steamAppIds: ['252950'],
    name: { en: 'Rocket League', fa: 'راکت لیگ (Rocket League)' },
    publisher: { en: 'Psyonix / Epic Games', fa: 'Psyonix / Epic' },
    regionTag: { en: 'Middle East · Europe', fa: 'خاورمیانه · اروپا' },
    testDomains: ['account-public-service-prod.ol.epicgames.com', 'rocketleague.com'],
    probePort: 443,
    fallbackProbeHost: 'account-public-service-prod.ol.epicgames.com',
    webProbeUrls: ['https://account-public-service-prod.ol.epicgames.com', 'https://www.rocketleague.com'],
    processNames: ['RocketLeague.exe'],
    launcherProcesses: ['EpicGamesLauncher.exe', 'steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'gtaonline',
    shortName: 'GTA Online',
    iconKey: 'car',
    category: 'Open World',
    launcher: 'Rockstar / Steam / Epic',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403'],
    steamAppIds: ['271590', '3240220'],
    name: { en: 'GTA Online', fa: 'جی‌تی‌ای آنلاین (GTA Online)' },
    publisher: { en: 'Rockstar Games', fa: 'Rockstar Games' },
    regionTag: { en: 'Europe · Global P2P', fa: 'اروپا · جهانی' },
    testDomains: ['socialclub.rockstargames.com', 'prod.ros.rockstargames.com'],
    probePort: 443,
    fallbackProbeHost: 'socialclub.rockstargames.com',
    webProbeUrls: ['https://socialclub.rockstargames.com', 'https://www.rockstargames.com'],
    processNames: ['GTA5.exe', 'GTA5_Enhanced.exe', 'PlayGTAV.exe'],
    launcherProcesses: ['Launcher.exe', 'steam.exe', 'EpicGamesLauncher.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'eafc',
    shortName: 'EA FC',
    iconKey: 'trophy',
    category: 'Sports',
    launcher: 'EA Desktop / Steam',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'shecan_free', 'begzar'],
    steamAppIds: ['2195250', '2669320'],
    name: { en: 'EA Sports FC', fa: 'EA Sports FC (فیفا)' },
    publisher: { en: 'Electronic Arts', fa: 'Electronic Arts' },
    regionTag: { en: 'Middle East · Frankfurt EU', fa: 'خاورمیانه · فرانکفورت' },
    testDomains: ['accounts.ea.com', 'signin.ea.com'],
    probePort: 443,
    fallbackProbeHost: 'accounts.ea.com',
    webProbeUrls: ['https://accounts.ea.com', 'https://signin.ea.com'],
    processNames: ['FC25.exe', 'FC24.exe', 'FIFA23.exe'],
    launcherProcesses: ['EADesktop.exe', 'EABackgroundService.exe', 'steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'minecraft',
    shortName: 'Minecraft',
    iconKey: 'blocks',
    category: 'Sandbox',
    launcher: 'Minecraft Launcher',
    platforms: ['desktop'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'quad9_unfiltered', 'adguard_unfiltered'],
    steamAppIds: [],
    name: { en: 'Minecraft', fa: 'ماینکرفت (Minecraft)' },
    publisher: { en: 'Mojang / Microsoft', fa: 'Mojang / Microsoft' },
    regionTag: { en: 'Europe · Global Realms', fa: 'اروپا · جهانی' },
    testDomains: ['sessionserver.mojang.com', 'api.minecraftservices.com'],
    probePort: 443,
    fallbackProbeHost: 'sessionserver.mojang.com',
    webProbeUrls: ['https://sessionserver.mojang.com', 'https://www.minecraft.net'],
    processNames: ['javaw.exe', 'Minecraft.Windows.exe'],
    launcherProcesses: ['Minecraft.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'rust',
    shortName: 'Rust',
    iconKey: 'flame',
    category: 'Survival',
    launcher: 'Steam',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'cloudflare_gaming', 'gcore'],
    steamAppIds: ['252490'],
    name: { en: 'Rust', fa: 'راست (Rust)' },
    publisher: { en: 'Facepunch Studios', fa: 'Facepunch Studios' },
    regionTag: { en: 'Frankfurt · Amsterdam · London', fa: 'فرانکفورت · آمستردام · لندن' },
    testDomains: ['api.facepunch.com', 'api.steampowered.com'],
    probePort: 443,
    fallbackProbeHost: 'api.facepunch.com',
    webProbeUrls: ['https://api.facepunch.com', 'https://api.steampowered.com'],
    processNames: ['RustClient.exe'],
    launcherProcesses: ['steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'tarkov',
    shortName: 'Tarkov',
    iconKey: 'compass',
    category: 'Extraction FPS',
    launcher: 'BSG Launcher',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'gcore'],
    steamAppIds: [],
    name: { en: 'Escape from Tarkov', fa: 'اسکیپ فرام تارکوف (Tarkov)' },
    publisher: { en: 'Battlestate Games', fa: 'Battlestate Games' },
    regionTag: { en: 'Middle East · EU Central · Turkey', fa: 'خاورمیانه · اروپا · ترکیه' },
    testDomains: ['launcher.escapefromtarkov.com', 'prod.escapefromtarkov.com'],
    probePort: 443,
    fallbackProbeHost: 'launcher.escapefromtarkov.com',
    webProbeUrls: ['https://www.escapefromtarkov.com', 'https://launcher.escapefromtarkov.com'],
    processNames: ['EscapeFromTarkov.exe', 'BsgLauncher.exe'],
    launcherProcesses: ['BsgLauncher.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'wow',
    shortName: 'WoW',
    iconKey: 'swords',
    category: 'MMORPG',
    launcher: 'Battle.net',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'begzar', 'shecan_free'],
    steamAppIds: [],
    name: { en: 'World of Warcraft', fa: 'ورلد آو وارکرفت (WoW)' },
    publisher: { en: 'Blizzard Entertainment', fa: 'Blizzard' },
    regionTag: { en: 'EU Frankfurt · Amsterdam', fa: 'اروپا فرانکفورت · آمستردام' },
    testDomains: ['eu.actual.battle.net', 'worldofwarcraft.blizzard.com'],
    probePort: 443,
    fallbackProbeHost: 'eu.actual.battle.net',
    webProbeUrls: ['https://eu.actual.battle.net', 'https://worldofwarcraft.blizzard.com'],
    processNames: ['Wow.exe', 'WowClassic.exe'],
    launcherProcesses: ['Battle.net.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'genshin',
    shortName: 'Genshin',
    iconKey: 'sparkles',
    category: 'Action RPG',
    launcher: 'HoYoPlay / Epic',
    platforms: ['desktop'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'alidns', 'dns_sb'],
    steamAppIds: [],
    name: { en: 'Genshin Impact', fa: 'گنشین ایمپکت (Genshin Impact)' },
    publisher: { en: 'HoYoverse', fa: 'HoYoverse' },
    regionTag: { en: 'EU Frankfurt · Asia', fa: 'اروپا · آسیا' },
    testDomains: ['hk4e-sdk-os.hoyoverse.com', 'genshin.hoyoverse.com'],
    probePort: 443,
    fallbackProbeHost: 'genshin.hoyoverse.com',
    webProbeUrls: ['https://genshin.hoyoverse.com', 'https://www.hoyolab.com'],
    processNames: ['GenshinImpact.exe', 'YuanShen.exe'],
    launcherProcesses: ['launcher.exe', 'EpicGamesLauncher.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'dbd',
    shortName: 'DBD',
    iconKey: 'skull',
    category: 'Survival Horror',
    launcher: 'Steam / Epic',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'cloudflare_gaming'],
    steamAppIds: ['381210'],
    name: { en: 'Dead by Daylight', fa: 'دد بای دیلایت (Dead by Daylight)' },
    publisher: { en: 'Behaviour Interactive', fa: 'Behaviour Interactive' },
    regionTag: { en: 'Frankfurt EU · Bahrain ME', fa: 'فرانکفورت · بحرین' },
    testDomains: ['steam.live.bhvrdbd.com', 'deadbydaylight.com'],
    probePort: 443,
    fallbackProbeHost: 'deadbydaylight.com',
    webProbeUrls: ['https://deadbydaylight.com', 'https://api.steampowered.com'],
    processNames: ['DeadByDaylight-Win64-Shipping.exe', 'DeadByDaylight-EGS-Shipping.exe'],
    launcherProcesses: ['steam.exe', 'EpicGamesLauncher.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'warframe',
    shortName: 'Warframe',
    iconKey: 'zap',
    category: 'Action Co-op',
    launcher: 'Steam / Standalone',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403'],
    steamAppIds: ['230410'],
    name: { en: 'Warframe', fa: 'وارفریم (Warframe)' },
    publisher: { en: 'Digital Extremes', fa: 'Digital Extremes' },
    regionTag: { en: 'Europe · Global Relays', fa: 'اروپا · جهانی' },
    testDomains: ['content.warframe.com', 'api.warframe.com'],
    probePort: 443,
    fallbackProbeHost: 'content.warframe.com',
    webProbeUrls: ['https://www.warframe.com', 'https://content.warframe.com'],
    processNames: ['Warframe.x64.exe', 'Warframe.exe'],
    launcherProcesses: ['steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'supercell',
    shortName: 'Supercell',
    iconKey: 'shield',
    category: 'Emulator / Strategy',
    launcher: 'Supercell ID (Emulator)',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403'],
    steamAppIds: [],
    name: { en: 'Supercell (Clash / Brawl Stars)', fa: 'سوپرسل (کلش / براول استارز)' },
    publisher: { en: 'Supercell', fa: 'Supercell' },
    regionTag: { en: 'Finland · Bahrain · Global', fa: 'فنلاند · بحرین · جهانی' },
    testDomains: ['id.supercell.com', 'supercell.com'],
    probePort: 443,
    fallbackProbeHost: 'id.supercell.com',
    webProbeUrls: ['https://id.supercell.com', 'https://supercell.com'],
    processNames: ['HD-Player.exe', 'LdVBoxHeadless.exe'],
    launcherProcesses: ['Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'robrun',
    shortName: 'Robrun',
    iconKey: 'zap',
    category: 'Action Multiplayer',
    launcher: 'Robrun Launcher',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'gcore'],
    steamAppIds: [],
    name: { en: 'Robrun', fa: 'رابران (Robrun)' },
    publisher: { en: 'Robrun Interactive', fa: 'Robrun Interactive' },
    regionTag: { en: 'Frankfurt · Turkey · Dubai', fa: 'فرانکفورت · ترکیه · دبی' },
    testDomains: ['auth.robrun.com', 'api.robrun.com', 'matchmaking.robrun.com'],
    probePort: 443,
    fallbackProbeHost: 'auth.robrun.com',
    webProbeUrls: ['https://robrun.com', 'https://api.robrun.com'],
    processNames: ['Robrun.exe', 'RobrunLauncher.exe', 'RobrunClient-Win64-Shipping.exe'],
    launcherProcesses: ['RobrunLauncher.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'poe1',
    shortName: 'PoE 1',
    iconKey: 'swords',
    category: 'Action RPG',
    launcher: 'Steam / GGG Standalone',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'gcore', 'cloudflare_gaming'],
    steamAppIds: ['238960'],
    name: { en: 'Path of Exile', fa: 'پث آو اگزایل ۱ (Path of Exile)' },
    publisher: { en: 'Grinding Gear Games', fa: 'Grinding Gear Games' },
    regionTag: { en: 'Frankfurt · Amsterdam · London', fa: 'فرانکفورت · آمستردام · لندن' },
    testDomains: ['pathofexile.com', 'login.pathofexile.com', 'patch.poecdn.com'],
    probePort: 6112,
    fallbackProbeHost: 'pathofexile.com',
    webProbeUrls: ['https://www.pathofexile.com', 'https://patch.poecdn.com'],
    processNames: [
      'PathOfExile.exe',
      'PathOfExileSteam.exe',
      'PathOfExile_x64.exe',
      'PathOfExile_x64Steam.exe',
    ],
    launcherProcesses: ['steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
  {
    id: 'poe2',
    shortName: 'PoE 2',
    iconKey: 'flame',
    category: 'Action RPG',
    launcher: 'Steam / GGG Standalone',
    platforms: ['desktop'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'gcore', 'cloudflare_gaming'],
    steamAppIds: ['2694490'],
    name: { en: 'Path of Exile 2', fa: 'پث آو اگزایل ۲ (Path of Exile 2)' },
    publisher: { en: 'Grinding Gear Games', fa: 'Grinding Gear Games' },
    regionTag: { en: 'Frankfurt · Amsterdam · Milan', fa: 'فرانکفورت · آمستردام · میلان' },
    testDomains: ['poe2.com', 'pathofexile2.com', 'patch.poecdn.com'],
    probePort: 6112,
    fallbackProbeHost: 'pathofexile2.com',
    webProbeUrls: ['https://pathofexile2.com', 'https://patch.poecdn.com'],
    processNames: [
      'PathOfExile2.exe',
      'PathOfExile2Steam.exe',
      'PathOfExile2_x64.exe',
      'PathOfExile2_x64Steam.exe',
    ],
    launcherProcesses: ['steam.exe', 'Discord.exe'],
    regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
  },
];

/**
 * Android Mobile Game Profiles — strictly ordered with PUBG Mobile & Call of Duty: Mobile first.
 * Split cleanly between:
 *  - `anti_sanction_dns`: sanctioned / region-gated titles requiring anti-sanction DNS & smart routing
 *  - `dns_ping_boost`: non-blocked titles optimized purely via lowest-ping DNS (zero VPN tunnel overhead)
 *
 * @type {GameProfile[]}
 */
const ANDROID_MOBILE_GAME_PROFILES = [
  // =========================================================================
  // Top Priority Mobile Titles & Sanctioned / Anti-Sanction DNS Games
  // =========================================================================
  {
    id: 'pubg_mobile',
    shortName: 'PUBG Mobile',
    iconKey: 'crosshair',
    category: 'Battle Royale',
    launcher: 'Android · ME / EU',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'dnspod_tencent', 'alidns', 'cloudflare_gaming'],
    mobilePriority: 1,
    steamAppIds: [],
    packageNames: ['com.tencent.ig', 'com.pubg.krmobile', 'com.rekoo.pubgm'],
    name: { en: 'PUBG Mobile', fa: 'پابجی موبایل (PUBG Mobile)' },
    publisher: { en: 'Level Infinite / Krafton', fa: 'Level Infinite / Krafton' },
    regionTag: { en: 'Bahrain ME · Dubai · Frankfurt', fa: 'بحرین · دبی · فرانکفورت' },
    testDomains: ['www.pubgmobile.com', 'ig-us-sdkapi.igamecj.com', 'cloud.gsdk.proximabeta.com'],
    probePort: 443,
    fallbackProbeHost: 'www.pubgmobile.com',
    webProbeUrls: ['https://www.pubgmobile.com', 'https://dynamodb.me-south-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'cod_mobile',
    shortName: 'COD Mobile',
    iconKey: 'crosshair',
    category: 'FPS',
    launcher: 'Android · Activision',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'shecan_free', 'cloudflare_gaming'],
    mobilePriority: 2,
    steamAppIds: [],
    packageNames: ['com.activision.callofduty.shooter', 'com.garena.game.codm'],
    name: { en: 'Call of Duty: Mobile (CODM)', fa: 'کالاف دیوتی موبایل (CODM)' },
    publisher: { en: 'Activision / TiMi', fa: 'Activision / TiMi' },
    regionTag: { en: 'Bahrain ME · Dubai · EU', fa: 'بحرین · دبی · اروپا' },
    testDomains: ['profile.callofduty.com', 'www.callofduty.com', 's.activision.com'],
    probePort: 443,
    fallbackProbeHost: 'www.callofduty.com',
    webProbeUrls: ['https://www.callofduty.com', 'https://dynamodb.me-central-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'brawl_stars',
    shortName: 'Brawl Stars',
    iconKey: 'zap',
    category: 'Arena / Action',
    launcher: 'Android · Supercell',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403', 'begzar'],
    mobilePriority: 3,
    steamAppIds: [],
    packageNames: ['com.supercell.brawlstars'],
    name: { en: 'Brawl Stars', fa: 'براول استارز (Brawl Stars)' },
    publisher: { en: 'Supercell', fa: 'Supercell' },
    regionTag: { en: 'Bahrain ME · Frankfurt EU', fa: 'بحرین · فرانکفورت' },
    testDomains: ['game.brawlstarsgame.com', 'id.supercell.com', 'supercell.com'],
    probePort: 443,
    fallbackProbeHost: 'id.supercell.com',
    webProbeUrls: ['https://id.supercell.com', 'https://supercell.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'clash_of_clans',
    shortName: 'Clash of Clans',
    iconKey: 'shield',
    category: 'Strategy',
    launcher: 'Android · Supercell',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403', 'begzar'],
    mobilePriority: 4,
    steamAppIds: [],
    packageNames: ['com.supercell.clashofclans'],
    name: { en: 'Clash of Clans', fa: 'کلش آف کلنز (Clash of Clans)' },
    publisher: { en: 'Supercell', fa: 'Supercell' },
    regionTag: { en: 'Middle East · Finland EU', fa: 'خاورمیانه · فنلاند' },
    testDomains: ['gamea.clashofclans.com', 'id.supercell.com', 'supercell.com'],
    probePort: 443,
    fallbackProbeHost: 'id.supercell.com',
    webProbeUrls: ['https://id.supercell.com', 'https://supercell.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'clash_royale',
    shortName: 'Clash Royale',
    iconKey: 'trophy',
    category: 'Strategy',
    launcher: 'Android · Supercell',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'dns_403', 'begzar'],
    mobilePriority: 5,
    steamAppIds: [],
    packageNames: ['com.supercell.clashroyale'],
    name: { en: 'Clash Royale', fa: 'کلش رویال (Clash Royale)' },
    publisher: { en: 'Supercell', fa: 'Supercell' },
    regionTag: { en: 'Middle East · Finland EU', fa: 'خاورمیانه · فنلاند' },
    testDomains: ['game.clashroyaleapp.com', 'id.supercell.com', 'supercell.com'],
    probePort: 443,
    fallbackProbeHost: 'id.supercell.com',
    webProbeUrls: ['https://id.supercell.com', 'https://supercell.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'wild_rift',
    shortName: 'Wild Rift',
    iconKey: 'swords',
    category: 'MOBA',
    launcher: 'Android · Riot Games',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'shecan_free', 'dns_403'],
    mobilePriority: 6,
    steamAppIds: [],
    packageNames: ['com.riotgames.league.wildrift'],
    name: { en: 'League of Legends: Wild Rift', fa: 'وایلد ریفت (Wild Rift)' },
    publisher: { en: 'Riot Games', fa: 'Riot Games' },
    regionTag: { en: 'Bahrain ME · Frankfurt EU', fa: 'بحرین · فرانکفورت' },
    testDomains: ['auth.riotgames.com', 'wildrift.leagueoflegends.com'],
    probePort: 443,
    fallbackProbeHost: 'auth.riotgames.com',
    webProbeUrls: ['https://auth.riotgames.com', 'https://wildrift.leagueoflegends.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'tft_mobile',
    shortName: 'TFT Mobile',
    iconKey: 'sparkles',
    category: 'Auto Battler',
    launcher: 'Android · Riot Games',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'shecan_free', 'dns_403'],
    mobilePriority: 7,
    steamAppIds: [],
    packageNames: ['com.riotgames.league.teamfighttactics'],
    name: { en: 'Teamfight Tactics (TFT Mobile)', fa: 'تیم‌فایت تاکتیکس موبایل (TFT)' },
    publisher: { en: 'Riot Games', fa: 'Riot Games' },
    regionTag: { en: 'ME · EUW · EUNE', fa: 'خاورمیانه · اروپا' },
    testDomains: ['auth.riotgames.com', 'teamfighttactics.leagueoflegends.com'],
    probePort: 443,
    fallbackProbeHost: 'auth.riotgames.com',
    webProbeUrls: ['https://auth.riotgames.com', 'https://teamfighttactics.leagueoflegends.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'eafc_mobile',
    shortName: 'EA FC Mobile',
    iconKey: 'trophy',
    category: 'Sports',
    launcher: 'Android · EA Sports',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'shecan_free', 'begzar'],
    mobilePriority: 8,
    steamAppIds: [],
    packageNames: ['com.ea.gp.fifamobile'],
    name: { en: 'EA Sports FC Mobile', fa: 'اف‌سی موبایل (EA FC Mobile)' },
    publisher: { en: 'Electronic Arts', fa: 'Electronic Arts' },
    regionTag: { en: 'Middle East · Frankfurt EU', fa: 'خاورمیانه · فرانکفورت' },
    testDomains: ['accounts.ea.com', 'signin.ea.com', 'www.ea.com'],
    probePort: 443,
    fallbackProbeHost: 'accounts.ea.com',
    webProbeUrls: ['https://accounts.ea.com', 'https://signin.ea.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'warzone_mobile',
    shortName: 'Warzone Mobile',
    iconKey: 'flame',
    category: 'Battle Royale',
    launcher: 'Android · Activision',
    platforms: ['android'],
    optimizationType: 'anti_sanction_dns',
    recommendedDnsIds: ['radar_game', 'electro', 'shelter', 'dns_403', 'shecan_free'],
    mobilePriority: 9,
    steamAppIds: [],
    packageNames: ['com.activision.callofduty.warzone'],
    name: { en: 'Call of Duty: Warzone Mobile', fa: 'وارزون موبایل (Warzone Mobile)' },
    publisher: { en: 'Activision', fa: 'Activision' },
    regionTag: { en: 'Bahrain ME · Frankfurt EU', fa: 'بحرین · فرانکفورت' },
    testDomains: ['profile.callofduty.com', 'eu.actual.battle.net', 'www.callofduty.com'],
    probePort: 443,
    fallbackProbeHost: 'www.callofduty.com',
    webProbeUrls: ['https://www.callofduty.com', 'https://eu.actual.battle.net'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },

  // =========================================================================
  // Non-Blocked Mobile Games — Pure DNS Ping & Stability Boost (Zero Tunnel Overhead)
  // =========================================================================
  {
    id: 'free_fire',
    shortName: 'Free Fire',
    iconKey: 'flame',
    category: 'Battle Royale',
    launcher: 'Android · Garena',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'alidns', 'level3_gaming_1'],
    mobilePriority: 10,
    steamAppIds: [],
    packageNames: ['com.dts.freefireth', 'com.dts.freefiremax'],
    name: { en: 'Garena Free Fire', fa: 'فری فایر (Free Fire)' },
    publisher: { en: 'Garena', fa: 'Garena' },
    regionTag: { en: 'Middle East · Bahrain · EU', fa: 'خاورمیانه · بحرین · اروپا' },
    testDomains: ['ff.garena.com', 'clientbp.ggblueshark.com', 'garena.com'],
    probePort: 443,
    fallbackProbeHost: 'ff.garena.com',
    webProbeUrls: ['https://ff.garena.com', 'https://dynamodb.me-south-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'mlbb',
    shortName: 'MLBB',
    iconKey: 'swords',
    category: 'MOBA',
    launcher: 'Android · Moonton',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'gcore', 'google', 'alidns', 'quad9_unfiltered'],
    mobilePriority: 11,
    steamAppIds: [],
    packageNames: ['com.mobile.legends'],
    name: { en: 'Mobile Legends: Bang Bang (MLBB)', fa: 'موبایل لجندز (MLBB)' },
    publisher: { en: 'Moonton', fa: 'Moonton' },
    regionTag: { en: 'Middle East · Turkey · EU', fa: 'خاورمیانه · ترکیه · اروپا' },
    testDomains: ['m.mobilelegends.com', 'api.mobilelegends.com', 'mtacc.mobilelegends.com'],
    probePort: 443,
    fallbackProbeHost: 'm.mobilelegends.com',
    webProbeUrls: ['https://m.mobilelegends.com', 'https://dynamodb.me-central-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'efootball_mobile',
    shortName: 'eFootball Mobile',
    iconKey: 'trophy',
    category: 'Sports',
    launcher: 'Android · Konami',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'level3_gaming_1', 'radar_game'],
    mobilePriority: 12,
    steamAppIds: [],
    packageNames: ['jp.konami.pesam'],
    name: { en: 'eFootball Mobile', fa: 'ای‌فوتبال موبایل (eFootball)' },
    publisher: { en: 'Konami', fa: 'Konami' },
    regionTag: { en: 'Dubai · Bahrain · Frankfurt', fa: 'دبی · بحرین · فرانکفورت' },
    testDomains: ['www.konami.com', 'efootball.konami.net'],
    probePort: 443,
    fallbackProbeHost: 'www.konami.com',
    webProbeUrls: ['https://www.konami.com', 'https://dynamodb.eu-central-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'genshin_mobile',
    shortName: 'Genshin Mobile',
    iconKey: 'sparkles',
    category: 'Action RPG',
    launcher: 'Android · HoYoverse',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'alidns', 'dns_sb'],
    mobilePriority: 13,
    steamAppIds: [],
    packageNames: ['com.miHoYo.GenshinImpact'],
    name: { en: 'Genshin Impact (Mobile)', fa: 'گنشین ایمپکت موبایل' },
    publisher: { en: 'HoYoverse', fa: 'HoYoverse' },
    regionTag: { en: 'EU Frankfurt · Asia', fa: 'اروپا فرانکفورت · آسیا' },
    testDomains: ['hk4e-sdk-os.hoyoverse.com', 'genshin.hoyoverse.com'],
    probePort: 443,
    fallbackProbeHost: 'genshin.hoyoverse.com',
    webProbeUrls: ['https://genshin.hoyoverse.com', 'https://www.hoyolab.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'minecraft_bedrock',
    shortName: 'Minecraft Bedrock',
    iconKey: 'blocks',
    category: 'Sandbox',
    launcher: 'Android · Mojang',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'quad9_unfiltered', 'adguard_unfiltered'],
    mobilePriority: 14,
    steamAppIds: [],
    packageNames: ['com.mojang.minecraftpe'],
    name: { en: 'Minecraft Bedrock', fa: 'ماینکرفت بدراک (Minecraft)' },
    publisher: { en: 'Mojang / Microsoft', fa: 'Mojang / Microsoft' },
    regionTag: { en: 'Europe · Middle East Realms', fa: 'اروپا · خاورمیانه' },
    testDomains: ['sessionserver.mojang.com', 'api.minecraftservices.com', 'www.minecraft.net'],
    probePort: 443,
    fallbackProbeHost: 'sessionserver.mojang.com',
    webProbeUrls: ['https://sessionserver.mojang.com', 'https://www.minecraft.net'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'arena_breakout',
    shortName: 'Arena Breakout',
    iconKey: 'compass',
    category: 'Extraction FPS',
    launcher: 'Android · Level Infinite',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['dnspod_tencent', 'cloudflare_gaming', 'gcore', 'alidns', 'google'],
    mobilePriority: 15,
    steamAppIds: [],
    packageNames: ['com.proximabeta.mf.uamo'],
    name: { en: 'Arena Breakout', fa: 'آرنا بریک‌اوت (Arena Breakout)' },
    publisher: { en: 'MoreFun / Level Infinite', fa: 'MoreFun / Level Infinite' },
    regionTag: { en: 'Middle East · Frankfurt EU', fa: 'خاورمیانه · فرانکفورت' },
    testDomains: ['arenabreakout.com', 'www.arenabreakout.com'],
    probePort: 443,
    fallbackProbeHost: 'arenabreakout.com',
    webProbeUrls: ['https://arenabreakout.com', 'https://dynamodb.me-south-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'roblox_mobile',
    shortName: 'Roblox Mobile',
    iconKey: 'blocks',
    category: 'Sandbox / Social',
    launcher: 'Android · Roblox',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'level3_gaming_1', 'radar_game'],
    mobilePriority: 16,
    steamAppIds: [],
    packageNames: ['com.roblox.client'],
    name: { en: 'Roblox Mobile', fa: 'روبلاکس موبایل (Roblox)' },
    publisher: { en: 'Roblox Corporation', fa: 'Roblox' },
    regionTag: { en: 'Frankfurt EU · Dubai · Global', fa: 'فرانکفورت · دبی · جهانی' },
    testDomains: ['www.roblox.com', 'apis.roblox.com', 'clientsettings.roblox.com'],
    probePort: 443,
    fallbackProbeHost: 'www.roblox.com',
    webProbeUrls: ['https://www.roblox.com', 'https://apis.roblox.com'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'stumble_guys',
    shortName: 'Stumble Guys',
    iconKey: 'zap',
    category: 'Party / Casual',
    launcher: 'Android · Scopely',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'adguard_unfiltered'],
    mobilePriority: 17,
    steamAppIds: [],
    packageNames: ['com.kitkagames.fallbuddies'],
    name: { en: 'Stumble Guys', fa: 'استامبل گایز (Stumble Guys)' },
    publisher: { en: 'Scopely', fa: 'Scopely' },
    regionTag: { en: 'Europe · Middle East', fa: 'اروپا · خاورمیانه' },
    testDomains: ['www.stumbleguys.com', 'kitkagames.com'],
    probePort: 443,
    fallbackProbeHost: 'www.stumbleguys.com',
    webProbeUrls: ['https://www.stumbleguys.com', 'https://dynamodb.eu-central-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
  {
    id: 'eight_ball_pool',
    shortName: '8 Ball Pool',
    iconKey: 'trophy',
    category: 'Sports / Casual',
    launcher: 'Android · Miniclip',
    platforms: ['android'],
    optimizationType: 'dns_ping_boost',
    recommendedDnsIds: ['cloudflare_gaming', 'google', 'gcore', 'level3_gaming_1'],
    mobilePriority: 18,
    steamAppIds: [],
    packageNames: ['com.miniclip.eightballpool'],
    name: { en: '8 Ball Pool', fa: 'ایت بال پول (8 Ball Pool)' },
    publisher: { en: 'Miniclip', fa: 'Miniclip' },
    regionTag: { en: 'Europe · Middle East', fa: 'اروپا · خاورمیانه' },
    testDomains: ['www.miniclip.com', '8ballpool.com'],
    probePort: 443,
    fallbackProbeHost: 'www.miniclip.com',
    webProbeUrls: ['https://www.miniclip.com', 'https://dynamodb.eu-central-1.amazonaws.com/ping'],
    processNames: [],
    launcherProcesses: [],
    regionEndpoints: { ...MOBILE_ME_EU_REGION_ENDPOINTS },
  },
];

/** @type {GameProfile} */
const UNIVERSAL_META_PROFILE = {
  id: 'all',
  shortName: 'All Games',
  iconKey: 'globe',
  category: 'Universal',
  launcher: 'Universal',
  platforms: ['desktop', 'android'],
  optimizationType: 'anti_sanction_dns',
  recommendedDnsIds: ['radar_game', 'electro', 'shecan_free', 'cloudflare_gaming', 'google'],
  steamAppIds: [],
  isMetaProfile: true,
  name: { en: 'All Games (Universal)', fa: 'همه بازی‌ها (بنچمارک جامع)' },
  publisher: { en: 'Riot + Steam + EA + Mobile', fa: 'Riot · Steam · EA · Mobile' },
  regionTag: { en: 'ME · EU Lowest Latency', fa: 'کمترین پینگ خاورمیانه و اروپا' },
  testDomains: [
    'auth.riotgames.com',
    'accounts.ea.com',
    'account-public-service-prod.ol.epicgames.com',
  ],
  probePort: 443,
  fallbackProbeHost: 'auth.riotgames.com',
  webProbeUrls: [
    'https://auth.riotgames.com',
    'https://accounts.ea.com',
    'https://api.steampowered.com',
  ],
  processNames: [
    'VALORANT-Win64-Shipping.exe',
    'cs2.exe',
    'cod.exe',
    'FortniteClient-Win64-Shipping.exe',
    'FC25.exe',
    'FC24.exe',
    'dota2.exe',
    'TslGame.exe',
  ],
  launcherProcesses: [...DEFAULT_LAUNCHER_PROCESSES],
  regionEndpoints: { ...DEFAULT_REGION_ENDPOINTS },
};

/** @type {GameProfile[]} */
export const GAME_PROFILES = [
  ...DESKTOP_GAME_PROFILES,
  ...ANDROID_MOBILE_GAME_PROFILES,
  UNIVERSAL_META_PROFILE,
];

/** Catalog of individual multiplayer games across platforms (excluding the universal 'all' meta profile). */
export const CATALOG_GAMES = GAME_PROFILES.filter((g) => !g.isMetaProfile);

/**
 * Normalize raw platform strings (`'windows' | 'macos' | 'linux' | 'desktop' | 'android' | 'web'`)
 * into the gaming catalog platform target (`'android' | 'desktop'`).
 *
 * @param {string | null | undefined} rawPlatform
 * @returns {GamePlatform}
 */
export function normalizeGamingPlatform(rawPlatform) {
  const normalized = String(rawPlatform || '').trim().toLowerCase();
  if (normalized === 'android' || normalized === 'mobile') {
    return 'android';
  }
  return 'desktop';
}

/**
 * Detect whether the current runtime is Android mobile or Desktop.
 * Accepts an optional userAgent string for deterministic unit testing.
 *
 * @param {string} [userAgent]
 * @returns {GamePlatform}
 */
export function detectGamingPlatform(userAgent) {
  const ua =
    typeof userAgent === 'string'
      ? userAgent
      : typeof navigator !== 'undefined' && typeof navigator.userAgent === 'string'
      ? navigator.userAgent
      : '';
  if (/android/i.test(ua)) {
    return 'android';
  }
  return 'desktop';
}

/**
 * Returns game profiles scoped strictly to the requested platform (`'desktop'` or `'android'`).
 * On Android, PUBG Mobile and Call of Duty: Mobile are always ordered first.
 *
 * @param {string} [platform='desktop']
 * @param {{ includeMeta?: boolean }} [options]
 * @returns {GameProfile[]}
 */
export function getGameProfilesForPlatform(platform = 'desktop', options = {}) {
  const target = normalizeGamingPlatform(platform);
  const includeMeta = Boolean(options?.includeMeta);
  const filtered = GAME_PROFILES.filter((profile) => {
    if (!includeMeta && profile.isMetaProfile) return false;
    const supported = Array.isArray(profile.platforms) ? profile.platforms : ['desktop'];
    return supported.includes(target);
  });

  if (target === 'android') {
    return [...filtered].sort((a, b) => {
      const aPrio = typeof a.mobilePriority === 'number' ? a.mobilePriority : 999;
      const bPrio = typeof b.mobilePriority === 'number' ? b.mobilePriority : 999;
      if (aPrio !== bPrio) return aPrio - bPrio;
      return a.shortName.localeCompare(b.shortName);
    });
  }

  return filtered;
}

/**
 * Platform-filtered catalog games (excluding the universal 'all' meta profile).
 *
 * @param {string} [platform='desktop']
 * @returns {GameProfile[]}
 */
export function getCatalogGamesForPlatform(platform = 'desktop') {
  return getGameProfilesForPlatform(platform, { includeMeta: false });
}

/**
 * Default selected game ID for a given platform.
 *
 * @param {string} [platform='desktop']
 * @returns {string}
 */
export function getDefaultGameIdForPlatform(platform = 'desktop') {
  return normalizeGamingPlatform(platform) === 'android' ? 'pubg_mobile' : 'valorant';
}

/**
 * Default pinned game IDs for a given platform.
 *
 * @param {string} [platform='desktop']
 * @returns {string[]}
 */
export function getDefaultPinnedGameIdsForPlatform(platform = 'desktop') {
  return normalizeGamingPlatform(platform) === 'android'
    ? [...DEFAULT_ANDROID_PINNED_GAME_IDS]
    : [...DEFAULT_DESKTOP_PINNED_GAME_IDS];
}

/**
 * Returns localized UI badge metadata describing how a game is optimized.
 *
 * @param {GameOptimizationType | string | null | undefined} optimizationType
 * @param {'fa' | 'en'} [lang='fa']
 * @returns {{
 *   type: GameOptimizationType;
 *   label: string;
 *   tone: 'cyan' | 'emerald' | 'amber';
 *   isDnsOnly: boolean;
 *   shortHint: string;
 * }}
 */
export function getOptimizationBadgeInfo(optimizationType, lang = 'fa') {
  if (optimizationType === 'dns_ping_boost') {
    return {
      type: 'dns_ping_boost',
      label: lang === 'fa' ? 'بهبود پینگ با DNS' : 'DNS Ping Boost',
      tone: 'cyan',
      isDnsOnly: true,
      shortHint:
        lang === 'fa'
          ? 'بدون سربار تونل VPN · مسیر مستقیم با سریع‌ترین DNS'
          : 'Zero VPN tunnel overhead · Direct route with fastest DNS',
    };
  }
  if (optimizationType === 'vpn_gaming') {
    return {
      type: 'vpn_gaming',
      label: lang === 'fa' ? 'تونل گیمینگ VPN' : 'VPN Gaming Tunnel',
      tone: 'amber',
      isDnsOnly: false,
      shortHint:
        lang === 'fa'
          ? 'مسیریابی اختصاصی گیمینگ با تونل کم‌تاخیر'
          : 'Dedicated low-latency gaming tunnel route',
    };
  }
  return {
    type: 'anti_sanction_dns',
    label: lang === 'fa' ? 'ضدتحریم + DNS' : 'Anti-Sanction + DNS',
    tone: 'emerald',
    isDnsOnly: false,
    shortHint:
      lang === 'fa'
        ? 'رفع تحریم هوشمند + بهترین DNS گیمینگ برای اپراتور شما'
        : 'Smart anti-sanction bypass + best gaming DNS for your ISP',
  };
}

/**
 * Resolve a game profile by id, defaulting to the first profile (or platform default when supplied).
 * @param {string} id
 * @param {string} [fallbackPlatform]
 * @returns {GameProfile}
 */
export function getGameProfileById(id, fallbackPlatform) {
  const found = GAME_PROFILES.find((p) => p.id === id);
  if (found) return found;
  if (fallbackPlatform) {
    const platformDefaultId = getDefaultGameIdForPlatform(fallbackPlatform);
    return GAME_PROFILES.find((p) => p.id === platformDefaultId) || GAME_PROFILES[0];
  }
  return GAME_PROFILES[0];
}

/**
 * Curated 22-Game Catalog (12 Windows + 10 Android) paired with bundled local SVG icons
 * under `sentra-client/public/game-icons/<id>.svg`.
 */
export const CURATED_WINDOWS_GAME_IDS = [
  'valorant',
  'cs2',
  'dota2',
  'lol',
  'apex',
  'warzone',
  'fortnite',
  'eafc',
  'poe2',
  'robrun',
  'gtaonline',
  'minecraft',
];

export const CURATED_ANDROID_GAME_IDS = [
  'pubg_mobile',
  'cod_mobile',
  'brawl_stars',
  'clash_royale',
  'clash_of_clans',
  'mlbb',
  'free_fire',
  'genshin_mobile',
  'eafc_mobile',
  'roblox_mobile',
];

export const CURATED_GAME_IDS = [
  ...CURATED_WINDOWS_GAME_IDS,
  ...CURATED_ANDROID_GAME_IDS,
];

const CURATED_GAME_SET = new Set(CURATED_GAME_IDS);

/**
 * Clean, concise Persian titles for spacious Gaming Hub cards (zero truncation).
 */
const CLEAN_PERSIAN_GAME_TITLES = {
  valorant: 'ولورانت',
  cs2: 'کانتر استرایک ۲',
  dota2: 'دوتا ۲',
  lol: 'لیگ آو لجندز',
  apex: 'اپکس لجندز',
  warzone: 'کال آو دیوتی وارزون',
  fortnite: 'فورتنایت',
  eafc: 'EA Sports FC',
  poe2: 'پث آو اگزایل ۲',
  robrun: 'رابران',
  gtaonline: 'جی‌تی‌ای آنلاین',
  minecraft: 'ماینکرفت',
  pubg_mobile: 'پابجی موبایل',
  cod_mobile: 'کالاف دیوتی موبایل',
  brawl_stars: 'براول استارز',
  clash_royale: 'کلش رویال',
  clash_of_clans: 'کلش آف کلنز',
  mlbb: 'موبایل لجندز',
  free_fire: 'فری فایر',
  genshin_mobile: 'گنشین ایمپکت موبایل',
  eafc_mobile: 'اف‌سی موبایل',
  roblox_mobile: 'روبلاکس موبایل',
};

/**
 * Returns the bundled local SVG icon path for a game profile.
 * @param {string} gameId
 * @returns {string}
 */
export function getGameIconPath(gameId) {
  const clean = String(gameId || '').trim().toLowerCase();
  if (CURATED_GAME_SET.has(clean)) {
    return `./game-icons/${clean}.svg`;
  }
  return './game-icons/valorant.svg';
}

/**
 * Returns the curated 22-game list filtered by `'all' | 'windows' | 'android'`,
 * enriched with `iconPath`, `displayTitleFa`, `displayTitleEn`, `platformGroup`, and `authDomains`.
 *
 * @param {'all' | 'windows' | 'desktop' | 'android'} [platformFilter='all']
 */
export function getCuratedGamingCatalog(platformFilter = 'all') {
  const normalized = String(platformFilter || 'all').toLowerCase();
  const ids =
    normalized === 'windows' || normalized === 'desktop'
      ? CURATED_WINDOWS_GAME_IDS
      : normalized === 'android'
      ? CURATED_ANDROID_GAME_IDS
      : CURATED_GAME_IDS;

  return ids
    .map((id) => {
      const profile = GAME_PROFILES.find((p) => p.id === id);
      if (!profile) return null;
      const isAndroid = CURATED_ANDROID_GAME_IDS.includes(id);
      return {
        ...profile,
        iconPath: getGameIconPath(id),
        platformGroup: isAndroid ? 'android' : 'windows',
        displayTitleFa: CLEAN_PERSIAN_GAME_TITLES[id] || profile.name.fa,
        displayTitleEn: profile.name.en,
        authDomains: Array.isArray(profile.testDomains) ? profile.testDomains : [],
      };
    })
    .filter(Boolean);
}
