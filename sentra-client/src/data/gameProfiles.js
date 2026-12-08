/**
 * Selectable Game Profiles & Regional Endpoints for Sentra Smart Gaming Mode.
 * Includes real public authentication, store, regional matchmaking endpoints,
 * and exact Desktop executable process names for sing-box process_name split tunneling.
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
  'Telegram.exe',
];

/**
 * Target competitive game server regions supported by the Region Selector & WireGuard matcher.
 */
export const GAME_SERVER_REGIONS = [
  {
    id: 'auto',
    code: 'AUTO',
    label: {
      en: 'Auto (Lowest Ping)',
      fa: 'خودکار (کمترین پینگ)',
    },
    shortLabel: {
      en: 'Auto',
      fa: 'خودکار',
    },
    probeUrl: null,
  },
  {
    id: 'BH',
    code: 'BH',
    label: {
      en: 'Bahrain / Middle East',
      fa: 'بحرین / خاورمیانه',
    },
    shortLabel: {
      en: 'Bahrain',
      fa: 'بحرین',
    },
    probeUrl: 'https://dynamodb.me-south-1.amazonaws.com/ping',
  },
  {
    id: 'AE',
    code: 'AE',
    label: {
      en: 'Dubai / UAE',
      fa: 'دبی / امارات',
    },
    shortLabel: {
      en: 'Dubai',
      fa: 'دبی',
    },
    probeUrl: 'https://dynamodb.me-central-1.amazonaws.com/ping',
  },
  {
    id: 'DE',
    code: 'DE',
    label: {
      en: 'Frankfurt / EU Central',
      fa: 'فرانکفورت / اروپا',
    },
    shortLabel: {
      en: 'Frankfurt',
      fa: 'فرانکفورت',
    },
    probeUrl: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
  },
  {
    id: 'TR',
    code: 'TR',
    label: {
      en: 'Istanbul / Turkey',
      fa: 'استانبول / ترکیه',
    },
    shortLabel: {
      en: 'Turkey',
      fa: 'ترکیه',
    },
    probeUrl: 'https://www.turktelekom.com.tr',
  },
];

/**
 * @typedef {Object} GameProfile
 * @property {string} id
 * @property {string} shortName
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
 */

/** @type {GameProfile[]} */
export const GAME_PROFILES = [
  {
    id: 'valorant',
    shortName: 'Valorant',
    name: {
      en: 'Valorant / League of Legends',
      fa: 'ولورانت / League of Legends',
    },
    publisher: {
      en: 'Riot Games · Auth & ME/EU Shards',
      fa: 'Riot Games · احراز هویت و سرورهای خاورمیانه/اروپا',
    },
    regionTag: {
      en: 'Bahrain · Dubai · Frankfurt',
      fa: 'بحرین · دبی · فرانکفورت',
    },
    testDomains: ['auth.riotgames.com', 'valorant.secure.dyn.riotcdn.net'],
    probePort: 443,
    fallbackProbeHost: 'auth.riotgames.com',
    webProbeUrls: ['https://auth.riotgames.com', 'https://valorant.secure.dyn.riotcdn.net'],
    processNames: [
      'VALORANT-Win64-Shipping.exe',
      'VALORANT.exe',
      'League of Legends.exe',
      'LeagueClientUx.exe',
    ],
    launcherProcesses: ['RiotClientServices.exe', 'RiotClientUx.exe', 'Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'cs2',
    shortName: 'CS2',
    name: {
      en: 'Counter-Strike 2',
      fa: 'کانتر استرایک ۲ (CS2)',
    },
    publisher: {
      en: 'Valve / Steam · Dubai & EU Relays',
      fa: 'Valve / Steam · سرورهای دبی و اروپا',
    },
    regionTag: {
      en: 'Dubai · Vienna · Stockholm',
      fa: 'دبی · وین · استکهلم',
    },
    testDomains: ['api.steampowered.com', 'store.steampowered.com'],
    probePort: 443,
    fallbackProbeHost: 'api.steampowered.com',
    webProbeUrls: ['https://api.steampowered.com', 'https://store.steampowered.com'],
    processNames: ['cs2.exe'],
    launcherProcesses: ['steam.exe', 'steamwebhelper.exe', 'Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'warzone',
    shortName: 'Warzone',
    name: {
      en: 'Call of Duty / Warzone',
      fa: 'کال آو دیوتی / وارزون',
    },
    publisher: {
      en: 'Activision · Battle.net EU/ME',
      fa: 'Activision · سرورهای Battle.net اروپا و خاورمیانه',
    },
    regionTag: {
      en: 'Bahrain · Frankfurt · Amsterdam',
      fa: 'بحرین · فرانکفورت · آمستردام',
    },
    testDomains: ['eu.actual.battle.net', 'us.actual.battle.net'],
    probePort: 443,
    fallbackProbeHost: 'eu.actual.battle.net',
    webProbeUrls: ['https://eu.actual.battle.net', 'https://www.callofduty.com'],
    processNames: ['cod.exe', 'ModernWarfare.exe', 'BlackOps6.exe'],
    launcherProcesses: ['Battle.net.exe', 'steam.exe', 'Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'fortnite',
    shortName: 'Fortnite',
    name: {
      en: 'Fortnite / Rocket League',
      fa: 'فورتنایت / راکت لیگ',
    },
    publisher: {
      en: 'Epic Games · Auth & Matchmaking',
      fa: 'Epic Games · احراز هویت و مچ‌میکینگ',
    },
    regionTag: {
      en: 'Bahrain ME · Frankfurt EU',
      fa: 'خاورمیانه بحرین · اروپا فرانکفورت',
    },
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
    processNames: [
      'FortniteClient-Win64-Shipping.exe',
      'FortniteLauncher.exe',
      'RocketLeague.exe',
    ],
    launcherProcesses: ['EpicGamesLauncher.exe', 'Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'eafc',
    shortName: 'EA FC',
    name: {
      en: 'EA Sports FC',
      fa: 'EA Sports FC (فیفا)',
    },
    publisher: {
      en: 'Electronic Arts · Ultimate Team & Seasons',
      fa: 'EA Servers · آلتیمیت تیم و مچ‌میکینگ',
    },
    regionTag: {
      en: 'Middle East · Frankfurt EU',
      fa: 'خاورمیانه · فرانکفورت',
    },
    testDomains: ['accounts.ea.com', 'signin.ea.com'],
    probePort: 443,
    fallbackProbeHost: 'accounts.ea.com',
    webProbeUrls: ['https://accounts.ea.com', 'https://signin.ea.com'],
    processNames: ['FC25.exe', 'FC24.exe', 'FIFA23.exe'],
    launcherProcesses: ['EADesktop.exe', 'EABackgroundService.exe', 'steam.exe', 'Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'dota2',
    shortName: 'Dota 2',
    name: {
      en: 'Dota 2',
      fa: 'دوتا ۲ (Dota 2)',
    },
    publisher: {
      en: 'Valve SDR · Dubai & EU West',
      fa: 'Valve SDR · سرورهای دبی و اروپای غربی',
    },
    regionTag: {
      en: 'Dubai · Stockholm · Frankfurt',
      fa: 'دبی · استکهلم · فرانکفورت',
    },
    testDomains: ['api.steampowered.com', 'steamcommunity.com'],
    probePort: 443,
    fallbackProbeHost: 'steamcommunity.com',
    webProbeUrls: ['https://api.steampowered.com', 'https://steamcommunity.com'],
    processNames: ['dota2.exe'],
    launcherProcesses: ['steam.exe', 'steamwebhelper.exe', 'Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'pubg',
    shortName: 'PUBG',
    name: {
      en: 'PUBG / PUBG Mobile',
      fa: 'پابجی / پابجی موبایل',
    },
    publisher: {
      en: 'Krafton · Middle East & Europe Shards',
      fa: 'Krafton · سرورهای خاورمیانه و اروپا',
    },
    regionTag: {
      en: 'Middle East · Europe · Asia',
      fa: 'خاورمیانه · اروپا · آسیا',
    },
    testDomains: ['accounts.krafton.com', 'pubg.com'],
    probePort: 443,
    fallbackProbeHost: 'accounts.krafton.com',
    webProbeUrls: ['https://accounts.krafton.com', 'https://pubg.com'],
    processNames: ['TslGame.exe', 'ExecPubg.exe'],
    launcherProcesses: ['steam.exe', 'Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'supercell',
    shortName: 'Supercell',
    name: {
      en: 'Supercell (Clash / Brawl Stars)',
      fa: 'سوپرسل (کلش آف کلنز / براول استارز)',
    },
    publisher: {
      en: 'Supercell ID · Global Game Clusters',
      fa: 'Supercell ID · سرورهای بازی سوپرسل',
    },
    regionTag: {
      en: 'Finland · Bahrain · Global',
      fa: 'فنلاند · بحرین · جهانی',
    },
    testDomains: ['id.supercell.com', 'supercell.com'],
    probePort: 443,
    fallbackProbeHost: 'id.supercell.com',
    webProbeUrls: ['https://id.supercell.com', 'https://supercell.com'],
    processNames: ['HD-Player.exe', 'LdVBoxHeadless.exe'],
    launcherProcesses: ['Discord.exe'],
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
  {
    id: 'all',
    shortName: 'All Games',
    name: {
      en: 'All Games / Custom Benchmark',
      fa: 'همه بازی‌ها (بنچمارک جامع)',
    },
    publisher: {
      en: 'Riot + EA + Steam + Epic Anti-Sanction Suite',
      fa: 'تست ترکیبی رفع تحریم Riot، EA، Steam و Epic',
    },
    regionTag: {
      en: 'ME · EU Lowest Latency',
      fa: 'کمترین پینگ خاورمیانه و اروپا',
    },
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
    regionEndpoints: {
      BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
      AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
      DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
      TR: 'https://www.turktelekom.com.tr',
    },
  },
];

/**
 * Resolve a game profile by id, defaulting to the comprehensive "all" or first profile.
 * @param {string} id
 * @returns {GameProfile}
 */
export function getGameProfileById(id) {
  return GAME_PROFILES.find((p) => p.id === id) || GAME_PROFILES[0];
}
