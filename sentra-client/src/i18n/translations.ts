export type Language = 'en' | 'fa';

export const LANG_STORAGE_KEY = 'sentra_lang_v1';

export function getInitialLanguage(): Language {
  try {
    const saved = localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === 'en' || saved === 'fa') return saved;
  } catch {
    // ignore storage errors
  }
  return 'en';
}

export function applyDocumentLanguage(lang: Language): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.lang = lang;
  root.dir = lang === 'fa' ? 'rtl' : 'ltr';
  try {
    localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // ignore storage errors
  }
}

export const translations = {
  en: {
    brand: 'Sentra',
    splashChecking: 'Loading...',
    splashSyncing: 'Syncing servers...',

    // Auth (clean, zero marketing copy)
    signIn: 'Sign In',
    signUp: 'Sign Up',
    telegramCode: '8-Digit Code',
    username: 'Username',
    emailOptional: 'Email',
    optionalTag: 'Optional',
    emailPlaceholder: 'you@example.com',
    password: 'Password',
    confirmPassword: 'Confirm Password',
    showPassword: 'Show password',
    hidePassword: 'Hide password',
    telegramCodeLabel: '8-digit SentraVPN Connect Code',
    continueBtn: 'Continue',
    connectingServer: 'Connecting...',
    authMethodAria: 'Authentication method',
    getCodeFromBot: 'Copy your code from Account in',
    authFailed: 'Authentication failed.',
    otpFailed: 'Connect code verification failed.',
    errInvalidConnectCode: 'Invalid 8-digit connect code. Please check and try again.',
    errExpiredConnectCode: 'Invalid or expired 8-digit connect code.',
    errInvalidCredentials: 'Incorrect username or password.',
    errMissingCredentials: 'Username and password are required.',
    errAccountSuspended: 'Your account or subscription is currently suspended.',
    errUsernameTaken: 'This username is already taken.',
    errInvalidUsername: 'Username must be 3–32 characters (letters, numbers, underscore, or dot).',
    errInvalidPassword: 'Password must be at least 8 characters long.',
    errPasswordMismatch: 'Password and confirmation password do not match.',
    errInvalidEmail: 'Please enter a valid email address.',
    errRateLimited: 'Too many failed attempts. Please wait a minute and try again.',
    errDeviceLimitReached: 'Maximum concurrent device limit reached. Remove an old device first.',
    errSubscriptionNotFound: 'No active subscription found for this account.',
    errNetworkUnreachable: 'Unable to reach Sentra Core servers. Please check your internet connection.',
    errDeviceOwnershipMismatch: 'This device does not belong to your subscription.',
    errDeviceNotFound: 'Device not found on your subscription.',
    errMissingDeviceId: 'Device identifier is missing.',

    // Navigation
    mainMenuAria: 'Main navigation',
    mobileNavAria: 'Mobile navigation',
    navHome: 'Home',
    navHomeShort: 'Home',
    navProfiles: 'Servers & Profiles',
    navProfilesShort: 'Servers',
    navDonate: 'Donate Outbound / Sublink',
    navDonateShort: 'Donate',
    navSettings: 'Settings',
    navSettingsShort: 'Settings',
    navLogs: 'Logs',
    navLogsShort: 'Logs',
    lightMode: 'Light Mode',
    darkMode: 'Dark Mode',
    signOut: 'Sign Out',

    // Top bar
    activePlan: 'Plan',
    syncing: 'Syncing...',
    volume: 'Usage',
    refresh: 'Refresh',
    addConfig: 'Add Config',
    refreshAria: 'Refresh servers and account',
    addConfigAria: 'Add personal config',
    devicesRatio: '{used} / {max} devices',
    quotaBreakdownWeb: 'Web: {used} / {limit}',
    quotaBreakdownDownload: 'Download: {used} / {limit}',
    retry: 'Retry',

    // Update Banner
    updateAvailable: 'Update available',
    updateVersion: 'Version {version} is ready',
    downloadUpdate: 'Download',
    dismissUpdate: 'Dismiss update notification',

    // Android Battery Optimization Warning
    batteryOptBannerTitle: 'Battery optimization is enabled',
    batteryOptBannerDesc: 'Android may interrupt background VPN reconnection while sleeping.',
    batteryOptSettingsBtn: 'Settings',
    batteryOptDismissAria: 'Dismiss battery optimization warning',
    batteryOptSettingsTitle: 'Android Battery Optimization',
    batteryOptSettingsDesc: 'Disable battery optimization for Sentra so background VPN reconnection works reliably',
    batteryOptOpenSettings: 'Open Settings',
    batteryOptUnrestricted: 'Unrestricted',
    batteryOptOpenFailed: 'Unable to open Android battery optimization settings.',

    // Home
    connectionModeAria: 'Connection mode',
    modeWeb: 'Web',
    modeDownload: 'Download',
    modeGaming: 'Gaming',
    modeComingSoonBadge: 'Soon',
    gamingComingSoonToast: 'Gaming mode is coming soon!',
    modeStaticIp: 'Static IP',
    connect: 'Connect',
    connecting: 'Connecting',
    disconnect: 'Disconnect',
    statusConnected: 'Connected',
    statusConnecting: 'Connecting...',
    statusDisconnected: 'Disconnected',
    statusError: 'Connection Failed',
    connectAria: 'Connect VPN',
    disconnectAria: 'Disconnect VPN',
    testActivePingAria: 'Test active server latency',
    autoSelect: 'Auto Select',
    autoFastestSub: 'Fastest healthy server',
    noServerSelected: 'No server selected',
    selectServerHint: 'Select a server in Servers & Profiles',
    changeServer: 'Servers',
    timeout: 'Timeout',
    sessionTimeLabel: 'Session Time',
    sessionTimeAria: 'Current connection session accumulated time',
    sessionTotalLabel: 'Total Session',
    sessionTotalAria: 'Total data transferred during current session',
    quickConnectTitle: 'Quick Connect',
    quickConnectToggleAria: 'Toggle VPN quick connection',
    trafficChartTitle: 'Traffic · 60s',
    trafficChartAria: 'Real-time upload and download traffic over the last 60 seconds',
    trafficDownloadLegend: 'Download',
    trafficUploadLegend: 'Upload',
    trafficPeakLabel: 'Peak',
    trafficEmptyConnected: 'Waiting for live traffic data...',
    trafficEmptyDisconnected: 'Connect to monitor 60s traffic throughput',
    trafficNowLabel: 'Now',
    trafficSecondsAgo: '{sec}s ago',
    sitePingTitle: 'Site Accessibility Test (Site Ping)',
    sitePingDesc: 'Check real latency and IP reachability for Gemini, trading platforms, or any site',
    sitePingTapToTest: 'Tap to test',
    sitePingTesting: 'Testing...',
    sitePingBtn: 'Ping Site',
    sitePingInputPlaceholder: 'chatgpt.com or bybit.com',
    sitePingInputAria: 'Custom website URL to test',
    sitePingEmptyUrl: 'Enter a website address to test.',
    sitePingInvalidUrl: 'Enter a valid public website address (e.g. chatgpt.com).',

    // Servers & Profiles
    serversTitle: 'Servers',
    testAll: 'Test All',
    testingAll: 'Testing...',
    searchServersPlaceholder: 'Search servers or countries...',
    searchServersAria: 'Search servers',
    filterAll: 'All',
    officialServer: 'Official',
    communityServer: 'Community',
    autoCardTitle: 'Auto',
    autoCardDesc: 'Tests active servers and picks the lowest latency',
    autoResolved: 'Fastest: {name}',
    autoTesting: 'Finding fastest server...',
    noServersTitle: 'No active servers yet',
    noServersSearchTitle: 'No matching servers',
    noServersDesc: 'Refresh to load active servers.',
    noServersSearchDesc: 'Try a different country or server name.',
    syncNow: 'Sync Servers',
    personalConfigsTitle: 'Profiles',
    addFromClipboard: 'Add Config',
    noPersonalTitle: 'No personal profiles',
    noPersonalDesc: 'Add your personal server links or subscription URLs here.',
    publishDonated: 'Donate for Free Pro',
    deleteConfigAria: 'Delete {name}',
    pingNodeAria: 'Test latency for {name}',
    personalCountry: 'Custom',
    pingOptTitle: 'Ping Optimization',
    pingOptToggleAria: 'Toggle automated Ping Optimization',
    pingOptActiveDesc: 'Auto-sorts lowest latency first every {sec}s',
    pingOptRunningDesc: 'Probing nodes & optimizing order...',
    pingOptPausedDesc: 'Paused · Default server order',
    pingOptJustNow: 'Updated just now',
    pingOptUpdatedAgo: 'Updated {sec}s ago',
    pingOptFastestTag: 'Fastest',
    countryNodesCount: '{count} servers',
    countryTopNodes: 'Top {shown} of {total}',
    healthScoreLabel: 'Score {score}',
    verifiedByCore: 'Verified by Core',
    webPingTooltip: 'Edge-verified latency (live socket ping is available in Windows & Android apps)',
    webPingToast: 'Refreshed Core-verified node latencies for web preview.',

    // Donate Outbound / Sublink
    donateTitle: 'Donate Outbound / Sublink',
    donateDesc: 'Share a working outbound or subscription link (sublink) with the network. After verification, 7 to 30 days of Pro are added to your account.',
    quickPickPersonal: 'From your profiles:',
    configUriLabel: 'Outbound / Sublink URI',
    pasteClipboard: 'Paste',
    clipboardError: 'Clipboard unavailable. Paste manually.',
    serverNameOptional: 'Server Name (optional)',
    serverNamePlaceholder: 'e.g. Frankfurt Fast',
    noteOptional: 'Note (optional)',
    notePlaceholder: 'e.g. Monthly validity, unlimited traffic',
    submitDonation: 'Submit for Review',
    submittingDonation: 'Testing & Submitting...',
    donationSubmittedDefault: 'Submitted for admin review.',
    donationSubmitError: 'Submission failed.',
    donationUriRequired: 'Enter a valid config link.',
    donationUriUnsupported: 'Unsupported config link format.',
    myDonationsTitle: 'My Donations',
    refreshStatus: 'Refresh',
    noDonationsTitle: 'No donations yet',
    noDonationsDesc: 'Your submitted configs and reward status will appear here.',
    statusApproved: 'Approved',
    statusApprovedDays: 'Approved (+{days}d Pro)',
    statusRejected: 'Rejected',
    statusPending: 'Pending Review',

    // Settings
    languageTitle: 'Language',
    languageDesc: 'Switch interface language and layout direction',
    langEnglish: 'English',
    langPersian: 'فارسی (Persian)',
    appearanceTitle: 'Appearance',
    appearanceDesc: 'Switch between Dark and Light themes',
    reduceMotionTitle: 'Lite Mode / Reduce Animations (Low-End Devices)',
    reduceMotionDesc: 'Disable animations and transitions to minimize CPU and GPU usage',
    reduceMotionAria: 'Toggle Lite Mode / Reduce Animations',
    routingTitle: 'Routing & Network',
    routeTunnelTitle: 'Tunnel (TUN)',
    routeTunnelDesc: 'Route all system traffic through the VPN tunnel',
    routeSysProxyTitle: 'System Proxy',
    routeSysProxyDesc: 'Configure system HTTP/SOCKS proxy automatically',
    routeLocalProxyTitle: 'Local Proxy',
    routeLocalProxyDesc: 'Expose local SOCKS5/HTTP ports only',
    splitTunnelTitle: 'Split Tunneling (.ir Bypass)',
    splitTunnelDesc: 'Route domestic Iranian sites and banks directly',
    splitTunnelAria: 'Toggle Split Tunneling',
    killSwitchTitle: 'Kill-Switch',
    killSwitchDesc: 'Prevent IP leaks if the tunnel drops unexpectedly',
    killSwitchAria: 'Toggle Kill-Switch',
    autoReconnectTitle: 'Auto-Reconnect',
    autoReconnectDesc: 'Automatically restore VPN after switching networks or waking from sleep',
    autoReconnectAria: 'Toggle Auto-Reconnect',
    warpTitle: 'Cloudflare WARP',
    warpDesc: 'Reduce captchas and improve service reachability',
    warpStaticDisabled: 'Disabled automatically in Static IP mode',
    warpGamingDisabled: 'Disabled automatically in Gaming mode for lowest ping',
    warpAria: 'Toggle Cloudflare WARP',
    customDnsTitle: 'Custom DNS',
    customDnsDesc: 'DoH URL or IPv4 server (e.g. 1.1.1.1)',
    advancedNetworkTitle: 'Advanced Network Settings',
    advancedNetworkDesc: 'Cloudflare WARP, custom DNS, and real-world throughput speed test',
    speedTestTitle: 'Network Speed Test',
    speedTestDesc: 'Runs sequential download and upload probes to measure real throughput',
    speedTestRunBtn: 'Run Speed Test',
    speedTestRetestBtn: 'Run Again',
    speedTestCancelBtn: 'Cancel',
    speedTestPhaseLatency: 'Measuring latency ({step}/{total})...',
    speedTestPhaseDownload: 'Testing download speed ({step}/{total})...',
    speedTestPhaseUpload: 'Testing upload speed ({step}/{total})...',
    speedTestDownloadLabel: 'Download',
    speedTestUploadLabel: 'Upload',
    speedTestLatencyLabel: 'Latency',
    speedTestCompletedMeta: 'Measured across {probes} probes · {transferred} transferred in {sec}s',
    speedTestError: 'Speed test failed. Check your internet connection and try again.',
    speedTestCancelled: 'Speed test cancelled.',
    doctorTitle: 'Connection Doctor',
    doctorDesc: 'Check internet, Sentra Core API, sing-box engine, and server latency in one click',
    doctorRunBtn: 'Run Health Check',
    doctorRunningBtn: 'Diagnosing...',
    doctorRerunBtn: 'Run Again',
    doctorCheckInternet: 'Internet & DNS',
    doctorCheckApi: 'Sentra Core API',
    doctorCheckCore: 'sing-box Engine',
    doctorCheckNodes: 'Active Nodes Ping',
    doctorStatusPass: 'Healthy',
    doctorStatusFail: 'Issue',
    doctorInternetOk: 'Reachable ({ms} ms)',
    doctorInternetFail: 'Internet or DNS unreachable',
    doctorInternetHint: 'Verify your Wi-Fi or mobile data, or set Custom DNS to 1.1.1.1.',
    doctorApiOk: 'Online ({ms} ms)',
    doctorApiFail: 'Sentra Core API unreachable',
    doctorApiHint: 'Your network may be throttling API access; switch networks or retry shortly.',
    doctorCoreOk: 'Ready ({version})',
    doctorCoreWeb: 'Native engine available in Windows & Android apps',
    doctorCoreFail: 'sing-box binary not found',
    doctorCoreHint: 'Reinstall or re-extract the official Windows or Android release.',
    doctorNodesOk: 'Best: {name} ({ms} ms · {ok}/{total} reachable)',
    doctorNodesEmpty: 'No servers synced yet',
    doctorNodesFail: 'All {total} tested servers timed out',
    doctorNodesHint: 'Tap Refresh to fetch fresh servers or switch between Wi-Fi and mobile data.',
    doctorNodesWebOk: 'Verified by Core: {name} ({ms} ms · {ok}/{total} online)',
    doctorNodesWebEmpty: 'No Core-verified node latency data yet',
    devicesTitle: 'Connected Devices',
    currentDeviceBadge: 'Current Device',
    noDevicesText: 'No active devices synced yet.',
    remove: 'Remove',
    removeDeviceAria: 'Remove device {name}',
    telegramLinkTitle: 'Telegram Link',
    telegramLinkDesc: 'Link your account to receive notifications and manage plans',
    getLinkCode: 'Get Link Code',
    loadingCode: 'Loading...',
    sendCommandToBot: 'Send this command to the bot:',
    copyCommand: 'Copy',
    copied: 'Copied',
    accountTitle: 'Account',
    signedInAs: 'Signed in as {username}',
    sessionSaved: 'Session active on this device',

    // Logs
    logsTitle: 'Logs',
    copy: 'Copy',
    clear: 'Clear',
    noLogs: 'No log entries yet.',

    // Modals
    addModalTitle: 'Add Profile or Subscription',
    addModalDesc: 'Paste your personal config link or subscription URL below.',
    addModalUriLabel: 'Config Link or Subscription URL',
    addModalNameLabel: 'Name (optional)',
    addModalNamePlaceholder: 'Uses link name if empty',
    cancel: 'Cancel',
    addBtn: 'Add',
    closeModalAria: 'Close dialog',
    invalidLink: 'Invalid configuration link.',

    donateModalTitle: 'Donate Outbound / Sublink',
    donateModalDesc: 'This outbound/sublink will be verified and sent for review. Approved submissions award 7–30 days of Pro.',
    donateModalNoteLabel: 'Note (optional)',
    donateModalNotePlaceholder: 'e.g. Dedicated Germany outbound, 1 month',
    donateModalSubmit: 'Submit',
    donateModalSubmitting: 'Submitting...',

    // Account Hero & Upgrade + License Modal
    accountHeroTitle: 'Account',
    accountConnectCodeLabel: '8-Digit Connect Code',
    accountCopyCode: 'Copy Code',
    accountCodeCopied: 'Copied',
    accountPlanLabel: 'Plan',
    accountStatusActive: 'Active',
    accountQuotaRemaining: '{remaining} left',
    accountQuotaUnlimited: 'Unlimited',
    accountExpiryDate: 'Expires {date}',
    upgradeSubscriptionBtn: 'Upgrade Plan',
    upgradeModalTitle: 'Upgrade Subscription',
    upgradeModalSubtitle: 'Choose a plan or activate a Sentra license key instantly.',
    upgradeProSummary: 'Unlimited web & download · 4 devices · Static IP & Pro servers',
    upgradeFlowSummary: 'Unlimited web + 20 GB download · 3 devices',
    upgradeInTelegramBtn: 'Buy & Upgrade via Telegram Bot',
    licenseSectionTitle: 'Activate License Key',
    licenseSectionDesc: 'Have a gift or purchased key? Enter it below to upgrade your account immediately.',
    licenseInputPlaceholder: 'SENTRA-XXXX-XXXX',
    licenseSubmitBtn: 'Activate License Key',
    licenseSubmittingBtn: 'Activating...',
    licenseInvalidFormat: 'Invalid license key format. Example: SENTRA-ABCD-1234',
    licenseSuccessDefault: 'License key activated and subscription upgraded!',

    // Dynamic feedback & toasts
    selectServerFirst: 'Select a server or choose Auto Select first.',
    noHealthyServerFound: 'No reachable server responded to latency check.',
    autoSelectedToast: 'Auto selected fastest server: {name} ({ms} ms)',
    serverSelectedToast: 'Selected {name}',
    configAddedToast: 'Added {name}',
    configDeletedToast: 'Profile removed.',
    deviceRemovedToast: 'Device removed.',
    currentDeviceRemovedToast: 'Current device removed. Signed out cleanly.',
    deviceRemoveFailed: 'Failed to remove device. Please try again.',
    webConnectPreviewTitle: 'Web Mode Connection & Export',
    webConnectPreviewDesc: 'Browsers cannot create a system-level VPN tunnel directly. Copy your subscription link below to import into Hiddify / sing-box, or download the native Sentra Connect app.',
    webConnectActiveServer: 'Selected Node',
    webConnectCopyHiddify: 'Copy Hiddify Link',
    webConnectOpenHiddify: 'Open in Hiddify',
    webConnectCopyIosProfile: 'Copy iOS Profile URL',
    webConnectOpenIosSetup: 'Open iOS Setup Page',
    webConnectDownloadWindows: 'Windows App',
    webConnectDownloadAndroid: 'Android APK',
    webConnectCopied: 'Copied',
    webConnectNeedCode: 'Your 8-digit connect code is still syncing. Refresh and try again.',
    sessionExpiredNotice: 'Session expired. Please sign in again.',
    modeChangeFailed: 'Failed to change mode.',
    connectFailed: 'Connection failed.',
    signInRequired: 'Please sign in first.',
    reconnectingNetwork: 'Network changed — reconnecting VPN...',
    reconnectingWake: 'Device woke from sleep — reconnecting VPN...',
    reconnectedToast: 'VPN connection re-established automatically.',
    reconnectFailedToast: 'Auto-reconnect failed. Please reconnect manually.',
  },
  fa: {
    brand: 'Sentra',
    splashChecking: 'در حال بارگذاری...',
    splashSyncing: 'همگام‌سازی سرورها...',

    // Auth (clean, zero marketing copy)
    signIn: 'ورود کاربری',
    signUp: 'ثبت‌نام جدید',
    telegramCode: 'کد ۸ رقمی',
    username: 'نام کاربری',
    emailOptional: 'ایمیل',
    optionalTag: 'اختیاری',
    emailPlaceholder: 'name@example.com',
    password: 'رمز عبور',
    confirmPassword: 'تکرار رمز عبور',
    showPassword: 'نمایش رمز عبور',
    hidePassword: 'مخفی کردن رمز عبور',
    telegramCodeLabel: 'کد اتصال ۸ رقمی SentraVPN',
    continueBtn: 'ادامه',
    connectingServer: 'در حال ارتباط...',
    authMethodAria: 'روش احراز هویت',
    getCodeFromBot: 'کپی کد از بخش حساب کاربری در',
    authFailed: 'احراز هویت ناموفق بود.',
    otpFailed: 'تایید کد اتصال ناموفق بود.',
    errInvalidConnectCode: 'کد اتصال ۸ رقمی معتبر نیست. لطفاً آن را بررسی کنید.',
    errExpiredConnectCode: 'کد اتصال ۸ رقمی نامعتبر یا منقضی شده است.',
    errInvalidCredentials: 'نام کاربری یا رمز عبور اشتباه است.',
    errMissingCredentials: 'نام کاربری و رمز عبور الزامی است.',
    errAccountSuspended: 'حساب کاربری یا اشتراک شما غیرفعال یا تعلیق شده است.',
    errUsernameTaken: 'این نام کاربری قبلاً ثبت شده است.',
    errInvalidUsername: 'نام کاربری باید ۳ تا ۳۲ کاراکتر (حروف انگلیسی، عدد، نقطه یا زیرخط) باشد.',
    errInvalidPassword: 'رمز عبور باید حداقل ۸ کاراکتر باشد.',
    errPasswordMismatch: 'رمز عبور و تکرار رمز عبور مطابقت ندارند.',
    errInvalidEmail: 'فرمت ایمیل واردشده معتبر نیست.',
    errRateLimited: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً یک دقیقه دیگر دوباره تلاش کنید.',
    errDeviceLimitReached: 'ظرفیت دستگاه‌های هم‌زمان پر شده است. ابتدا یک دستگاه قدیمی را حذف کنید.',
    errSubscriptionNotFound: 'اشتراک فعالی برای این حساب یافت نشد.',
    errNetworkUnreachable: 'امکان برقراری ارتباط با سرور مرکزی سنترا وجود ندارد.',
    errDeviceOwnershipMismatch: 'این دستگاه متعلق به اشتراک شما نیست.',
    errDeviceNotFound: 'دستگاه مورد نظر روی اشتراک شما یافت نشد.',
    errMissingDeviceId: 'شناسه دستگاه ارسال نشده است.',

    // Navigation
    mainMenuAria: 'منوی اصلی',
    mobileNavAria: 'ناوبری موبایل',
    navHome: 'خانه',
    navHomeShort: 'خانه',
    navProfiles: 'سرورها و پروفایل‌ها',
    navProfilesShort: 'سرورها',
    navDonate: 'اهدای اوتباند / سابلینک',
    navDonateShort: 'اهدا',
    navSettings: 'تنظیمات',
    navSettingsShort: 'تنظیمات',
    navLogs: 'گزارش‌ها',
    navLogsShort: 'گزارش‌ها',
    lightMode: 'حالت روشن',
    darkMode: 'حالت تاریک',
    signOut: 'خروج',

    // Top bar
    activePlan: 'طرح',
    syncing: 'همگام‌سازی...',
    volume: 'مصرف',
    refresh: 'بروزرسانی',
    addConfig: 'افزودن کانفیگ',
    refreshAria: 'بروزرسانی سرورها و حساب',
    addConfigAria: 'افزودن کانفیگ شخصی',
    devicesRatio: '{used} از {max} دستگاه',
    quotaBreakdownWeb: 'وب‌گردی: {used} / {limit}',
    quotaBreakdownDownload: 'دانلود: {used} / {limit}',
    retry: 'تلاش مجدد',

    // Update Banner
    updateAvailable: 'نسخه جدید موجود است',
    updateVersion: 'نسخه {version} آماده دانلود است',
    downloadUpdate: 'دانلود',
    dismissUpdate: 'بستن اعلان بروزرسانی',

    // Android Battery Optimization Warning
    batteryOptBannerTitle: 'بهینه‌سازی باتری فعال است',
    batteryOptBannerDesc: 'اندروید ممکن است اتصال خودکار VPN را در پس‌زمینه متوقف کند.',
    batteryOptSettingsBtn: 'تنظیمات',
    batteryOptDismissAria: 'بستن هشدار بهینه‌سازی باتری',
    batteryOptSettingsTitle: 'بهینه‌سازی باتری اندروید',
    batteryOptSettingsDesc: 'برای پایداری اتصال خودکار VPN در پس‌زمینه، بهینه‌سازی باتری را برای Sentra غیرفعال کنید',
    batteryOptOpenSettings: 'باز کردن تنظیمات',
    batteryOptUnrestricted: 'بدون محدودیت',
    batteryOptOpenFailed: 'امکان باز کردن تنظیمات بهینه‌سازی باتری وجود ندارد.',

    // Home
    connectionModeAria: 'حالت اتصال',
    modeWeb: 'وب‌گردی',
    modeDownload: 'دانلود',
    modeGaming: 'گیمینگ',
    modeComingSoonBadge: 'به‌زودی',
    gamingComingSoonToast: '🎮 بخش گیمینگ به زودی اضافه می‌شود!',
    modeStaticIp: 'آی‌پی ثابت',
    connect: 'اتصال',
    connecting: 'در حال اتصال',
    disconnect: 'قطع اتصال',
    statusConnected: 'متصل',
    statusConnecting: 'در حال اتصال...',
    statusDisconnected: 'قطع',
    statusError: 'خطا در اتصال',
    connectAria: 'اتصال VPN',
    disconnectAria: 'قطع اتصال VPN',
    testActivePingAria: 'تست پینگ سرور فعال',
    autoSelect: 'انتخاب خودکار',
    autoFastestSub: 'سریع‌ترین سرور سالم',
    noServerSelected: 'سروری انتخاب نشده',
    selectServerHint: 'یک سرور از بخش سرورها انتخاب کنید',
    changeServer: 'سرورها',
    timeout: 'تایم‌اوت',
    sessionTimeLabel: 'زمان نشست',
    sessionTimeAria: 'مدت زمان تجمعی نشست اتصال فعلی',
    sessionTotalLabel: 'حجم نشست',
    sessionTotalAria: 'مجموع ترافیک مصرف‌شده در نشست فعلی',
    quickConnectTitle: 'اتصال سریع',
    quickConnectToggleAria: 'تغییر وضعیت اتصال سریع VPN',
    trafficChartTitle: 'ترافیک · ۶۰ ثانیه',
    trafficChartAria: 'نمودار زنده سرعت دانلود و آپلود در ۶۰ ثانیه اخیر',
    trafficDownloadLegend: 'دانلود',
    trafficUploadLegend: 'آپلود',
    trafficPeakLabel: 'بیشینه',
    trafficEmptyConnected: 'در انتظار داده‌های زنده ترافیک...',
    trafficEmptyDisconnected: 'برای مشاهده نمودار ترافیک ۶۰ ثانیه‌ای متصل شوید',
    trafficNowLabel: 'اکنون',
    trafficSecondsAgo: '{sec} ثانیه پیش',
    sitePingTitle: 'تست دسترسی سایت‌ها (Site Ping)',
    sitePingDesc: 'بررسی دسترسی واقعی و پینگ سایت‌های حساس (Gemini، ترید و سایت دلخواه)',
    sitePingTapToTest: 'برای تست بزنید',
    sitePingTesting: 'در حال تست...',
    sitePingBtn: 'تست پینگ',
    sitePingInputPlaceholder: 'مثلاً chatgpt.com یا bybit.com',
    sitePingInputAria: 'آدرس سایت دلخواه برای تست دسترسی',
    sitePingEmptyUrl: 'لطفاً آدرس یک سایت را وارد کنید.',
    sitePingInvalidUrl: 'آدرس سایت معتبر نیست (مثلاً chatgpt.com).',

    // Servers & Profiles
    serversTitle: 'سرورها',
    testAll: 'تست همه',
    testingAll: 'در حال تست...',
    searchServersPlaceholder: 'جستجوی سرور یا نام کشور...',
    searchServersAria: 'جستجوی سرورها',
    filterAll: 'همه',
    officialServer: 'رسمی',
    communityServer: 'کاربران',
    autoCardTitle: 'انتخاب خودکار (Auto)',
    autoCardDesc: 'تست همه نودهای فعال و انتخاب کم‌تاخیرترین سرور سالم',
    autoResolved: 'سریع‌ترین: {name}',
    autoTesting: 'در حال یافتن سریع‌ترین سرور...',
    noServersTitle: 'سرور فعالی دریافت نشده',
    noServersSearchTitle: 'سروری یافت نشد',
    noServersDesc: 'برای دریافت سرورهای فعال روی بروزرسانی بزنید.',
    noServersSearchDesc: 'عبارت جستجو یا نام کشور را تغییر دهید.',
    syncNow: 'همگام‌سازی',
    personalConfigsTitle: 'پروفایل‌های شخصی',
    addFromClipboard: 'افزودن کانفیگ',
    noPersonalTitle: 'پروفایل شخصی وجود ندارد',
    noPersonalDesc: 'لینک کانفیگ شخصی یا لینک اشتراک خود را اینجا اضافه کنید.',
    publishDonated: 'اهدا برای اشتراک رایگان',
    deleteConfigAria: 'حذف {name}',
    pingNodeAria: 'تست پینگ {name}',
    personalCountry: 'شخصی',
    pingOptTitle: 'بهینه‌سازی خودکار پینگ',
    pingOptToggleAria: 'تغییر وضعیت بهینه‌سازی خودکار پینگ',
    pingOptActiveDesc: 'مرتب‌سازی خودکار کم‌تاخیرترین سرورها هر {sec} ثانیه',
    pingOptRunningDesc: 'در حال تست پینگ و مرتب‌سازی سرورها...',
    pingOptPausedDesc: 'متوقف · ترتیب پیش‌فرض سرورها',
    pingOptJustNow: 'هم‌اکنون به‌روز شد',
    pingOptUpdatedAgo: '{sec} ثانیه پیش به‌روز شد',
    pingOptFastestTag: 'سریع‌ترین',
    countryNodesCount: '{count} سرور',
    countryTopNodes: '{shown} سرور برتر از {total}',
    healthScoreLabel: 'امتیاز {score}',
    verifiedByCore: 'تأیید شده توسط هسته',
    webPingTooltip: 'تأخیر تأییدشده توسط هسته مرکزی (پینگ زنده سوکت در نسخه نصبی ویندوز و اندروید فعال است)',
    webPingToast: 'تاخیر نودها بر اساس آخرین سنجش هسته مرکزی بروزرسانی شد.',

    // Donate Outbound / Sublink
    donateTitle: 'اهدای اوتباند / سابلینک',
    donateDesc: 'اوتباند یا لینک اشتراک (سابلینک) سالم خود را به شبکه اهدا کنید. پس از تایید، ۷ تا ۳۰ روز اشتراک Pro به حساب شما اضافه می‌شود.',
    quickPickPersonal: 'انتخاب از پروفایل‌های شما:',
    configUriLabel: 'لینک اوتباند / سابلینک (URI)',
    pasteClipboard: 'چسباندن',
    clipboardError: 'دسترسی به کلیپ‌بورد ممکن نیست؛ دستی وارد کنید.',
    serverNameOptional: 'نام سرور (اختیاری)',
    serverNamePlaceholder: 'مثلاً: Frankfurt Fast',
    noteOptional: 'توضیحات (اختیاری)',
    notePlaceholder: 'مثلاً: اعتبار ماهانه، ترافیک نامحدود',
    submitDonation: 'ارسال برای بررسی',
    submittingDonation: 'در حال تست و ارسال...',
    donationSubmittedDefault: 'برای بررسی ادمین ارسال شد.',
    donationSubmitError: 'ارسال ناموفق بود.',
    donationUriRequired: 'لینک اوتباند یا سابلینک معتبر وارد کنید.',
    donationUriUnsupported: 'فرمت لینک اوتباند/سابلینک پشتیبانی نمی‌شود.',
    myDonationsTitle: 'اوتباند/سابلینک‌های اهدایی من',
    refreshStatus: 'بروزرسانی',
    noDonationsTitle: 'هنوز اوتباند/سابلینکی اهدا نکرده‌اید',
    noDonationsDesc: 'وضعیت بررسی و پاداش اوتباند/سابلینک‌های ارسالی در اینجا نمایش داده می‌شود.',
    statusApproved: 'تایید شده',
    statusApprovedDays: 'تایید شده (+{days} روز Pro)',
    statusRejected: 'رد شده',
    statusPending: 'در انتظار بررسی',

    // Settings
    languageTitle: 'زبان برنامه (Language)',
    languageDesc: 'تغییر آنی زبان و جهت چیدمان رابط کاربری',
    langEnglish: 'English',
    langPersian: 'فارسی (Persian)',
    appearanceTitle: 'ظاهر برنامه',
    appearanceDesc: 'تغییر بین پوسته تاریک و روشن',
    reduceMotionTitle: 'حالت سبک / کاهش انیمیشن‌ها (مناسب سیستم‌های ضعیف)',
    reduceMotionDesc: 'غیرفعال کردن انیمیشن‌ها و افکت‌ها برای کاهش مصرف CPU و GPU',
    reduceMotionAria: 'تغییر حالت سبک و کاهش انیمیشن‌ها',
    routingTitle: 'مسیریابی و شبکه',
    routeTunnelTitle: 'تونل (TUN)',
    routeTunnelDesc: 'عبور کل ترافیک سیستم از تونل VPN',
    routeSysProxyTitle: 'پروکسی سیستم',
    routeSysProxyDesc: 'تنظیم خودکار پروکسی سیستم',
    routeLocalProxyTitle: 'پروکسی محلی',
    routeLocalProxyDesc: 'فقط پورت‌های محلی SOCKS5/HTTP',
    splitTunnelTitle: 'عبور مستقیم سایت‌های ایرانی (Split Tunneling)',
    splitTunnelDesc: 'عبور مستقیم سایت‌ها و بانک‌های داخلی (.ir)',
    splitTunnelAria: 'تغییر Split Tunneling',
    killSwitchTitle: 'محافظ قطع ناگهانی (Kill-Switch)',
    killSwitchDesc: 'جلوگیری از نشت آی‌پی در صورت قطعی تونل',
    killSwitchAria: 'تغییر Kill-Switch',
    autoReconnectTitle: 'اتصال خودکار مجدد (Auto-Reconnect)',
    autoReconnectDesc: 'برقراری خودکار VPN هنگام تغییر شبکه یا بیدار شدن دستگاه از حالت خواب',
    autoReconnectAria: 'تغییر اتصال خودکار مجدد',
    warpTitle: 'Cloudflare WARP',
    warpDesc: 'کاهش کپچا و بهبود دسترسی به سرویس‌ها',
    warpStaticDisabled: 'در حالت آی‌پی ثابت به‌صورت خودکار خاموش است',
    warpGamingDisabled: 'در حالت گیمینگ برای کمترین پینگ و جیتر به‌صورت خودکار خاموش است',
    warpAria: 'تغییر Cloudflare WARP',
    customDnsTitle: 'DNS اختصاصی',
    customDnsDesc: 'آدرس DoH یا سرور IPv4 (مثلاً 1.1.1.1)',
    advancedNetworkTitle: 'تنظیمات پیشرفته شبکه',
    advancedNetworkDesc: 'Cloudflare WARP، DNS اختصاصی و تست سرعت واقعی دانلود و آپلود',
    speedTestTitle: 'تست سرعت شبکه',
    speedTestDesc: 'اجرای پروب‌های متوالی دانلود و آپلود برای اندازه‌گیری سرعت واقعی',
    speedTestRunBtn: 'شروع تست سرعت',
    speedTestRetestBtn: 'تست مجدد',
    speedTestCancelBtn: 'لغو',
    speedTestPhaseLatency: 'اندازه‌گیری تاخیر ({step}/{total})...',
    speedTestPhaseDownload: 'تست سرعت دانلود ({step}/{total})...',
    speedTestPhaseUpload: 'تست سرعت آپلود ({step}/{total})...',
    speedTestDownloadLabel: 'دانلود',
    speedTestUploadLabel: 'آپلود',
    speedTestLatencyLabel: 'تاخیر',
    speedTestCompletedMeta: 'اندازه‌گیری با {probes} پروب · {transferred} انتقال داده در {sec} ثانیه',
    speedTestError: 'تست سرعت ناموفق بود. اتصال اینترنت خود را بررسی کنید.',
    speedTestCancelled: 'تست سرعت لغو شد.',
    doctorTitle: 'عیب‌یاب سریع (Connection Doctor)',
    doctorDesc: 'بررسی اینترنت، دسترسی به API مرکزی سنترا، سلامت هسته sing-box و پینگ سرورها',
    doctorRunBtn: 'شروع تست سلامت',
    doctorRunningBtn: 'در حال بررسی...',
    doctorRerunBtn: 'تست مجدد',
    doctorCheckInternet: 'اینترنت و DNS',
    doctorCheckApi: 'دسترسی به API مرکزی سنترا',
    doctorCheckCore: 'سلامت هسته sing-box',
    doctorCheckNodes: 'تست پینگ سرورهای فعال',
    doctorStatusPass: 'سالم',
    doctorStatusFail: 'خطا',
    doctorInternetOk: 'برقرار ({ms} ms)',
    doctorInternetFail: 'عدم دسترسی به اینترنت یا DNS',
    doctorInternetHint: 'اتصال اینترنت وای‌فای/دیتا را بررسی کنید یا DNS اختصاصی را روی 1.1.1.1 قرار دهید.',
    doctorApiOk: 'در دسترس ({ms} ms)',
    doctorApiFail: 'عدم دسترسی به سرور مرکزی سنترا',
    doctorApiHint: 'ممکن است اینترنت شما دسترسی به API را محدود کرده باشد؛ شبکه را تغییر دهید یا دوباره تلاش کنید.',
    doctorCoreOk: 'آماده ({version})',
    doctorCoreWeb: 'هسته بومی در نسخه نصبی ویندوز و اندروید فعال است',
    doctorCoreFail: 'هسته sing-box یافت نشد',
    doctorCoreHint: 'نسخه رسمی ویندوز یا اندروید را مجدداً نصب یا اکسترکت کنید.',
    doctorNodesOk: 'بهترین: {name} ({ms} ms · {ok} از {total} فعال)',
    doctorNodesEmpty: 'هنوز سروری همگام‌سازی نشده است',
    doctorNodesFail: 'هیچ‌کدام از {total} سرور تست‌شده پاسخ نداد',
    doctorNodesHint: 'روی «بروزرسانی» بزنید تا لیست جدید دریافت شود یا بین وای‌فای و اینترنت همراه جابه‌جا شوید.',
    doctorNodesWebOk: 'تأیید شده توسط هسته: {name} ({ms} ms · {ok} از {total} فعال)',
    doctorNodesWebEmpty: 'هنوز اطلاعات تاخیر هسته دریافت نشده است',
    devicesTitle: 'دستگاه‌های متصل',
    currentDeviceBadge: 'دستگاه فعلی',
    noDevicesText: 'اطلاعات دستگاه‌ها هنوز دریافت نشده است.',
    remove: 'حذف',
    removeDeviceAria: 'حذف دستگاه {name}',
    telegramLinkTitle: 'اتصال به تلگرام',
    telegramLinkDesc: 'دریافت اعلان‌ها و مدیریت اشتراک در ربات تلگرام',
    getLinkCode: 'دریافت کد اتصال',
    loadingCode: 'در حال دریافت...',
    sendCommandToBot: 'دستور زیر را برای ربات ارسال کنید:',
    copyCommand: 'کپی',
    copied: 'کپی شد',
    accountTitle: 'حساب کاربری',
    signedInAs: 'وارد شده با {username}',
    sessionSaved: 'نشست فعال روی این دستگاه',

    // Logs
    logsTitle: 'گزارش‌ها',
    copy: 'کپی',
    clear: 'پاک‌سازی',
    noLogs: 'هنوز گزارشی ثبت نشده است.',

    // Modals
    addModalTitle: 'افزودن پروفایل یا اشتراک',
    addModalDesc: 'لینک کانفیگ شخصی یا لینک اشتراک خود را در کادر زیر وارد کنید.',
    addModalUriLabel: 'لینک کانفیگ یا Subscription URL',
    addModalNameLabel: 'نام دلخواه (اختیاری)',
    addModalNamePlaceholder: 'در صورت خالی بودن از نام لینک استفاده می‌شود',
    cancel: 'انصراف',
    addBtn: 'افزودن',
    closeModalAria: 'بستن پنجره',
    invalidLink: 'لینک کانفیگ نامعتبر است.',

    donateModalTitle: 'اهدای اوتباند / سابلینک',
    donateModalDesc: 'این اوتباند/سابلینک تست و برای تایید ارسال می‌شود. پس از تایید ۷ تا ۳۰ روز اشتراک Pro دریافت می‌کنید.',
    donateModalNoteLabel: 'توضیحات (اختیاری)',
    donateModalNotePlaceholder: 'مثلاً: سرور آلمان، اعتبار ۱ ماهه',
    donateModalSubmit: 'ارسال',
    donateModalSubmitting: 'در حال ارسال...',

    // Account Hero & Upgrade + License Modal
    accountHeroTitle: 'حساب کاربری',
    accountConnectCodeLabel: 'کد اتصال ۸ رقمی',
    accountCopyCode: 'کپی کد اتصال',
    accountCodeCopied: 'کپی شد',
    accountPlanLabel: 'پلن فعلی',
    accountStatusActive: 'فعال',
    accountQuotaRemaining: 'باقیمانده: {remaining}',
    accountQuotaUnlimited: 'نامحدود',
    accountExpiryDate: 'انقضا {date}',
    upgradeSubscriptionBtn: 'ارتقای اشتراک',
    upgradeModalTitle: 'ارتقای اشتراک',
    upgradeModalSubtitle: 'انتخاب پلن ویژه یا فعال‌سازی آنی کد لایسنس اشتراک',
    upgradeProSummary: 'وب‌گردی و دانلود نامحدود · ۴ دستگاه هم‌زمان · آی‌پی ثابت و سرورهای Pro',
    upgradeFlowSummary: 'وب‌گردی نامحدود + ۲۰ گیگابایت دانلود · ۳ دستگاه هم‌زمان',
    upgradeInTelegramBtn: 'خرید و ارتقای پلن در ربات تلگرام',
    licenseSectionTitle: 'فعال‌سازی کد لایسنس',
    licenseSectionDesc: 'اگر کد لایسنس هدیه یا خریداری‌شده دارید، آن را وارد کنید تا اشتراک شما فوراً ارتقا یابد:',
    licenseInputPlaceholder: 'SENTRA-XXXX-XXXX',
    licenseSubmitBtn: 'تایید و فعال‌سازی کد لایسنس',
    licenseSubmittingBtn: 'در حال بررسی و فعال‌سازی...',
    licenseInvalidFormat: 'فرمت کد لایسنس معتبر نیست. نمونه صحیح: SENTRA-ABCD-1234',
    licenseSuccessDefault: 'کد لایسنس با موفقیت فعال شد و اشتراک شما ارتقا یافت.',

    // Dynamic feedback & toasts
    selectServerFirst: 'ابتدا یک سرور یا انتخاب خودکار را برگزینید.',
    noHealthyServerFound: 'هیچ سرور سالمی به تست پینگ پاسخ نداد.',
    autoSelectedToast: 'سریع‌ترین سرور انتخاب شد: {name} ({ms} ms)',
    serverSelectedToast: 'سرور «{name}» انتخاب شد',
    configAddedToast: 'کانفیگ «{name}» اضافه شد',
    configDeletedToast: 'پروفایل حذف شد.',
    deviceRemovedToast: 'دستگاه حذف شد.',
    currentDeviceRemovedToast: 'دستگاه فعلی حذف شد و از حساب خارج شدید.',
    deviceRemoveFailed: 'خطا در حذف دستگاه. لطفاً دوباره تلاش کنید.',
    webConnectPreviewTitle: 'اتصال در نسخه وب و خروجی سابسکریپشن',
    webConnectPreviewDesc: 'مرورگر امکان ایجاد تانل سیستمی VPN ندارد. لینک سابسکریپشن زیر را در Hiddify یا sing-box وارد کنید یا نسخه بومی Sentra Connect را دانلود نمایید.',
    webConnectActiveServer: 'سرور انتخاب‌شده',
    webConnectCopyHiddify: 'کپی لینک Hiddify',
    webConnectOpenHiddify: 'افزودن به Hiddify',
    webConnectCopyIosProfile: 'کپی لینک پروفایل iOS',
    webConnectOpenIosSetup: 'صفحه نصب آیفون (iOS)',
    webConnectDownloadWindows: 'دانلود نسخه ویندوز',
    webConnectDownloadAndroid: 'دانلود نسخه اندروید',
    webConnectCopied: 'کپی شد',
    webConnectNeedCode: 'کد اتصال ۸ رقمی هنوز همگام‌سازی نشده است. لطفاً بروزرسانی کنید.',
    sessionExpiredNotice: 'نشست کاربری منقضی شده است. دوباره وارد شوید.',
    modeChangeFailed: 'تغییر حالت اتصال ناموفق بود.',
    connectFailed: 'برقراری اتصال ناموفق بود.',
    signInRequired: 'ابتدا وارد حساب کاربری شوید.',
    reconnectingNetwork: 'شبکه تغییر کرد — در حال اتصال مجدد VPN...',
    reconnectingWake: 'دستگاه از خواب بیدار شد — در حال اتصال مجدد VPN...',
    reconnectedToast: 'اتصال VPN به‌صورت خودکار مجدداً برقرار شد.',
    reconnectFailedToast: 'اتصال خودکار مجدد ناموفق بود. لطفاً به‌صورت دستی متصل شوید.',
  },
} as const;

export type TranslationKey = keyof typeof translations.en;

export function t(
  lang: Language,
  key: TranslationKey,
  params?: Record<string, string | number>
): string {
  const dict = translations[lang] ?? translations.en;
  let value: string = dict[key] ?? translations.en[key];
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      value = value.replace(new RegExp(`\\{${k}\\}`, 'g'), String(v));
    }
  }
  return value;
}

const PERSIAN_SCRIPT_RE = /[\u0600-\u06FF]/;

const ERROR_CODE_TRANSLATION_MAP: Record<string, TranslationKey> = {
  INVALID_CONNECT_CODE: 'errInvalidConnectCode',
  EXPIRED_CONNECT_CODE: 'errExpiredConnectCode',
  INVALID_CREDENTIALS: 'errInvalidCredentials',
  MISSING_CREDENTIALS: 'errMissingCredentials',
  ACCOUNT_SUSPENDED: 'errAccountSuspended',
  USERNAME_TAKEN: 'errUsernameTaken',
  INVALID_USERNAME: 'errInvalidUsername',
  INVALID_PASSWORD: 'errInvalidPassword',
  PASSWORD_MISMATCH: 'errPasswordMismatch',
  INVALID_EMAIL: 'errInvalidEmail',
  RATE_LIMITED: 'errRateLimited',
  DEVICE_LIMIT_REACHED: 'errDeviceLimitReached',
  SUBSCRIPTION_NOT_FOUND: 'errSubscriptionNotFound',
  NETWORK_UNREACHABLE: 'errNetworkUnreachable',
  DEVICE_OWNERSHIP_MISMATCH: 'errDeviceOwnershipMismatch',
  DEVICE_NOT_FOUND: 'errDeviceNotFound',
  MISSING_DEVICE_ID: 'errMissingDeviceId',
  AUTH_EXPIRED: 'sessionExpiredNotice',
  INVALID_TOKEN: 'sessionExpiredNotice',
  MISSING_TOKEN: 'sessionExpiredNotice',
};

function matchKnownErrorKeyByMessage(rawMsg: string): TranslationKey | null {
  const normalized = rawMsg.trim();
  if (!normalized) return null;

  if (normalized.startsWith('AUTH_EXPIRED:')) return 'sessionExpiredNotice';
  if (/کد اتصال باید دقیقاً ۸ رقم/i.test(normalized) || /Connect code must be exactly 8 digits/i.test(normalized)) {
    return 'errInvalidConnectCode';
  }
  if (/کد اتصال ۸ رقمی نامعتبر یا منقضی/i.test(normalized)) return 'errExpiredConnectCode';
  if (/کد اتصال ۸ رقمی معتبر نیست|کد اتصال ۸ رقمی واردشده معتبر نیست|کد اتصال نامعتبر|کد اتصال معتبر نیست/i.test(normalized)) {
    return 'errInvalidConnectCode';
  }
  if (/نام کاربری یا رمز عبور اشتباه/i.test(normalized)) return 'errInvalidCredentials';
  if (/نام کاربری و رمز عبور الزامی/i.test(normalized)) return 'errMissingCredentials';
  if (/تعلیق شده|غیرفعال شده|غیرفعال است/i.test(normalized)) return 'errAccountSuspended';
  if (/نام کاربری قبلاً ثبت شده/i.test(normalized)) return 'errUsernameTaken';
  if (/نام کاربری باید/i.test(normalized)) return 'errInvalidUsername';
  if (/رمز عبور و تکرار رمز عبور مطابقت/i.test(normalized)) return 'errPasswordMismatch';
  if (/رمز عبور باید/i.test(normalized)) return 'errInvalidPassword';
  if (/ایمیل.*معتبر نیست/i.test(normalized)) return 'errInvalidEmail';
  if (/تلاش‌های ناموفق بیش از حد|درخواست‌های شما بیش از حد/i.test(normalized)) return 'errRateLimited';
  if (/ظرفیت دستگاه|حداکثر دستگاه|محدودیت دستگاه/i.test(normalized)) return 'errDeviceLimitReached';
  if (/اشتراک فعالی یافت نشد/i.test(normalized)) return 'errSubscriptionNotFound';
  if (/متعلق به اشتراک شما نیست/i.test(normalized)) return 'errDeviceOwnershipMismatch';
  if (/دستگاه مورد نظر روی اشتراک شما یافت نشد/i.test(normalized)) return 'errDeviceNotFound';
  if (/شناسه دستگاه ارسال نشده/i.test(normalized)) return 'errMissingDeviceId';
  if (
    /امکان برقراری ارتباط با سرور|Failed to fetch|NetworkError|Load failed|AbortError|timed out/i.test(
      normalized
    )
  ) {
    return 'errNetworkUnreachable';
  }
  return null;
}

export function localizeAuthError(
  err: unknown,
  lang: Language,
  fallbackKey: TranslationKey = 'authFailed'
): string {
  const errObj =
    err && typeof err === 'object'
      ? (err as { code?: unknown; status?: unknown; message?: unknown })
      : null;

  const code = typeof errObj?.code === 'string' ? errObj.code.trim().toUpperCase() : '';
  const status = typeof errObj?.status === 'number' ? errObj.status : undefined;
  const rawMessage =
    err instanceof Error
      ? err.message
      : typeof errObj?.message === 'string'
      ? errObj.message
      : typeof err === 'string'
      ? err
      : '';

  const cleanMessage = rawMessage.startsWith('AUTH_EXPIRED:')
    ? rawMessage.slice('AUTH_EXPIRED:'.length).trim()
    : rawMessage.trim();

  if (code && code in ERROR_CODE_TRANSLATION_MAP) {
    return t(lang, ERROR_CODE_TRANSLATION_MAP[code]);
  }

  const matchedKey = matchKnownErrorKeyByMessage(rawMessage);
  if (matchedKey) {
    return t(lang, matchedKey);
  }

  if (status === 429) return t(lang, 'errRateLimited');
  if (status === 403) return t(lang, 'errAccountSuspended');
  if (status === 409) return t(lang, 'errUsernameTaken');
  if (status === 404 && fallbackKey === 'otpFailed') return t(lang, 'errSubscriptionNotFound');
  if (status === 401) {
    return t(lang, fallbackKey === 'otpFailed' ? 'errExpiredConnectCode' : 'errInvalidCredentials');
  }

  if (cleanMessage) {
    if (lang === 'en' && PERSIAN_SCRIPT_RE.test(cleanMessage)) {
      return t('en', fallbackKey);
    }
    if (lang === 'fa' && !PERSIAN_SCRIPT_RE.test(cleanMessage) && /^(HTTP\s+\d+|Error)/i.test(cleanMessage)) {
      return t('fa', fallbackKey);
    }
    return cleanMessage;
  }

  return t(lang, fallbackKey);
}
