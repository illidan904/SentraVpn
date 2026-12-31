export interface Env {
  DB: D1Database;
  SENTRA_KV?: KVNamespace;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_WEBHOOK_SECRET?: string;
  ADMIN_TELEGRAM_ID?: string;
  ADMIN_CHAT_ID?: string;
  ADMIN_CHAT_IDS?: string;
  ADMIN_TELEGRAM_IDS?: string;
  ADMIN_TG_IDS?: string;
  BOT_USERNAME?: string;
  PUBLIC_BASE_URL?: string;
  ADMIN_SECRET?: string;
  QUALITY_SECRET?: string;
  QUALITY_ENGINE_SECRET?: string;
  HARVESTER_SECRET?: string;
  PRO_SUBSCRIPTION_PRICE?: string;
  ALLOWED_ORIGINS?: string;
  CORS_ORIGIN?: string;
  WIREGUARD_SERVER_PUBLIC_KEY?: string;
  WIREGUARD_PORT?: string;
  WIREGUARD_KEY_SALT?: string;
  SENTRY_DSN_WORKER?: string;
  SENTRY_WEBHOOK_SECRET?: string;
  RELEASES_CHANNEL_ID?: string;
  MINIAPP_URL?: string;
  TURSO_DATABASE_URL?: string;
  TURSO_AUTH_TOKEN?: string;
  GITHUB_TOKEN?: string;
  ADMIN_CARD_NUMBER?: string;
  ADMIN_CARD_HOLDER?: string;
  QA_BYPASS_SECRET?: string;
  SENTRA_TEST_CODE?: string;
  UPSTASH_REDIS_REST_URL?: string;
  UPSTASH_REDIS_REST_TOKEN?: string;
  FIREFOX_RELAY_CREDENTIALS?: string;
  PANEL_VAULT_KEY?: string;
  TIER_QUOTA_BROWSING_GB?: string;
  TIER_QUOTA_GAMING_GB?: string;
  TIER_QUOTA_DOWNLOAD_GB?: string;
  TIER_QUOTA_GENERAL_GB?: string;
  BRIDGE_SIGNING_PRIVATE_KEY?: string;
  BRIDGE_SIGNING_PUBLIC_KEY?: string;
  BRIDGE_FALLBACK_DNS_HOST?: string;
  NODE_STALE_MINUTES?: string;
  WARP_PRIVATE_KEY?: string;
  WARP_PEER_PUBLIC_KEY?: string;
  WARP_LOCAL_ADDRESS?: string;
  WARP_RESERVED_BYTES?: string;
  STATIC_EDGE_BASE_URL?: string;
}

export interface DomesticRelayRow {
  id: number;
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  config_json: string;
  compiled_outbound_json: string | null;
  raw_link: string | null;
  country_code: string;
  is_transit_only: number;
  is_active: number;
  created_at?: string;
  updated_at?: string;
}

export type ClientPlatform = 'windows' | 'android' | 'ios';

export interface ClientRuntimeParams {
  mixed_port: number;
  mtu: number;
  tun2socks_loglevel: 'debug' | 'info' | 'warn' | 'error' | 'silent';
  clash_api_port: number;
  telemetry_interval_sec: number;
}

export interface PaymentRow {
  id: number;
  user_id: number;
  plan: 'pro' | 'flow_plus' | 'gaming_dns' | 'sentra_unified_1m' | 'sentra_unified_3m';
  amount: number;
  receipt_file_id: string;
  file_unique_id?: string | null;
  status: 'pending' | 'approved' | 'rejected';
  admin_chat_id?: number | null;
  admin_msg_id?: number | null;
  reviewed_by?: number | null;
  reviewed_at?: string | null;
  created_at: string;
}

export type ConnectionMode = 'web_browsing' | 'download' | 'gaming' | 'static_ip';
export type PlanTier = 'free' | 'pro' | 'flow_plus' | 'sentra_unified';
export type PlanType = 'free' | 'gaming_dns' | 'pro' | 'flow_plus' | 'sentra_unified';

export interface WgGamingNodeRow {
  id: number;
  name: string;
  region: string;
  endpoint: string;
  public_key: string;
  private_key_or_template: string;
  allowed_ips: string;
  mtu: number;
  supported_games: string;
  is_active: number;
  created_at?: string;
  updated_at?: string;
}

export type CorePanelType = 'pasarguard' | 'marzban' | '3xui' | 'hiddify';

export interface CorePanelRow {
  id: number;
  name: string;
  panel_type: CorePanelType;
  base_url: string;
  username: string | null;
  secret: string;
  inbound_id: number;
  is_active: number;
  priority: number;
  last_health_ms: number | null;
  created_at: number;
}

export interface UserRow {
  id: number;
  user_uuid: string;
  telegram_id: number | null;
  username: string | null;
  email: string | null;
  password_hash: string | null;
  first_name: string;
  last_name: string | null;
  role: 'user' | 'admin' | 'reseller';
  status: 'active' | 'suspended' | 'banned';
  auth_code: string | null;
  auth_code_expires_at: string | null;
  link_code: string | null;
  link_code_expires_at: string | null;
  outbound_reward_banned: number;
  referral_code?: string | null;
  referred_by?: number | null;
  referral_count?: number;
  referral_bonus_days?: number;
  referral_rewarded_at?: string | null;
  panel_id?: number | null;
  core_username?: string | null;
  core_sub_url?: string | null;
  created_at: string;
  updated_at: string;
}

export interface SubscriptionRow {
  id: number;
  user_id: number;
  tier: string;
  plan_tier?: PlanTier | null;
  plan_type?: PlanType | null;
  gaming_trial_started_at?: number | null;
  gaming_dns_expires_at?: number | null;
  connect_code?: string | null;
  token: string;
  status: 'active' | 'expired' | 'depleted' | 'disabled';
  upload_bytes: number;
  download_bytes: number;
  used_bytes?: number;
  quota_bytes?: number;
  used_static_bytes?: number;
  quota_static_bytes?: number;
  used_gaming_bytes?: number;
  quota_gaming_bytes?: number;
  traffic_limit_bytes: number;
  speed_limit_bps: number;
  max_concurrent_devices: number;
  web_browsing_used_mb: number;
  download_used_mb: number;
  static_ip_used_mb: number;
  web_used_bytes?: number;
  download_used_bytes?: number;
  special_quota_bytes?: number;
  special_used_bytes?: number;
  has_used_special_trial?: number;
  account_rev?: number;
  expiry_warned_at?: string | null;
  quota_warned_at?: string | null;
  quota_exceeded_warned_at?: string | null;
  last_devices_reset_at?: string | null;
  last_quota_reset: string;
  panel_id?: number | null;
  core_username?: string | null;
  core_sub_url?: string | null;
  starts_at: string;
  expires_at: string;
  created_at: string;
  updated_at: string;
}

export interface OutboundRow {
  id: number;
  tag: string;
  protocol: string;
  mode_category: string;
  server_address: string;
  server_port: number;
  uuid: string | null;
  password: string | null;
  network_transport: string;
  tls_enabled: number;
  tls_sni: string | null;
  reality_public_key: string | null;
  reality_short_id: string | null;
  min_tier: string;
  country_code: string;
  is_active: number;
  weight: number;
}

export interface DonatedOutboundRow {
  id: number;
  donor_user_id: number | null;
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  config_json: string;
  compiled_outbound_json?: string | null;
  validation_error?: string | null;
  latency_ms: number;
  speed_mbps: number;
  assigned_tier: string;
  health_score: number;
  status: 'pending' | 'active' | 'inactive' | 'rejected' | 'quarantined';
  fail_count: number;
  consecutive_failures?: number;
  quarantine_until?: string | null;
  score_history_json?: string | null;
  client_fail_reports?: number;
  raw_link: string | null;
  rejection_reason: string | null;
  fingerprint_sha256: string | null;
  offline_since: string | null;
  is_official: number;
  label: string | null;
  display_name?: string | null;
  country_code: string;
  country_name: string;
  allow_web: number;
  allow_download: number;
  allow_gaming: number;
  allow_static_ip: number;
  gemini_ok: number;
  trading_safe: number;
  speed_score: number;
  jitter_ms: number;
  last_online_at: string | null;
  allocation_mode: string;
  bypass_conditions?: number;
  reliability_score?: number;
  uptime_score?: number;
  probe_success_count?: number;
  probe_total_count?: number;
  is_metered?: number;
  panel_type?: string | null;
  panel_api_url?: string | null;
  panel_credentials_json?: string | null;
  panel_inbound_id?: string | null;
  last_panel_usage_bytes?: number;
  is_harvested?: number;
  consecutive_passes?: number;
  avg_latency_ms?: number;
  quality_score?: number;
  last_verified_at?: string | null;
  last_checked_at: string;
  reward_granted?: number;
  created_at?: string;
  updated_at?: string;
}

export type ExternalSubPolicy = 'all' | 'metered_only' | 'pro_only' | 'disabled';

export interface PendingLoginRow {
  id: string;
  subscription_id: number;
  user_id: number;
  subscription_code: string;
  device_id: string;
  device_name: string;
  device_os: string;
  app_version: string;
  device_info: string;
  ip: string;
  country: string;
  status: 'pending' | 'approved' | 'denied' | 'expired';
  approved_at?: string | null;
  denied_at?: string | null;
  telegram_message_id?: number | null;
  expires_at: string;
  created_at: string;
}

export interface HealthReportNodeResult {
  outbound_id: number;
  latency_ms: number;
  jitter_ms: number;
  speed_mbps: number;
  speed_score: number;
  health_score: number;
  raw_score?: number;
  score_history_json?: string | null;
  consecutive_failures?: number;
  quarantine_until?: string | null;
  gemini_ok: boolean;
  trading_safe: boolean;
  is_healthy: boolean;
  security_passed: boolean;
  quarantined?: boolean;
  validation_error?: string | null;
  compiled_outbound_json?: string | null;
  error_msg?: string | null;
}

export interface SubscriptionSourceRow {
  id: number;
  category: string;
  sub_url: string;
  tag: string | null;
  submitted_by_user_id?: number | null;
  status?: 'pending' | 'active' | 'rejected';
  bypass_conditions?: number;
  total_nodes: number;
  healthy_nodes: number;
  last_sync_at: string | null;
  created_at?: string | null;
}

export interface AppReleaseFileRow {
  platform: 'android' | 'windows';
  version: string;
  github_url: string;
  telegram_file_id: string | null;
  updated_at: string | null;
}

export interface DiscoveredSubNodeReport {
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  config_json: string;
  compiled_outbound_json?: string | null;
  raw_link: string;
  fingerprint_sha256: string;
  country_code: string;
  country_name: string;
  latency_ms: number;
  jitter_ms: number;
  speed_mbps: number;
  speed_score: number;
  health_score: number;
  gemini_ok: boolean;
  trading_safe: boolean;
}

export interface SubscriptionSourceHealthReport {
  source_id: number;
  category: string;
  total_nodes: number;
  healthy_nodes: number;
  quarantined_nodes?: number;
  error_msg?: string | null;
  discovered_nodes?: DiscoveredSubNodeReport[];
}

export interface BundleCheckSummary {
  plan_tier: PlanTier;
  passed: boolean;
  node_count: number;
  error?: string | null;
}

export interface HealthReportPayload {
  checked_at?: string;
  runner?: string;
  results: HealthReportNodeResult[];
  subscription_reports?: SubscriptionSourceHealthReport[];
  bundle_checks?: BundleCheckSummary[];
}

export interface InternalQualitySyncNode {
  candidate_id?: number | null;
  source_id?: number | null;
  country_code: string;
  clean_name: string;
  display_name?: string | null;
  latency_ms: number;
  jitter_ms?: number;
  speed_mbps?: number;
  health_score?: number;
  gemini_ok?: boolean;
  trading_safe?: boolean;
  protocol: string;
  outbound_json: Record<string, unknown> | string;
  bypass_conditions?: boolean | number;
  raw_link?: string | null;
  fingerprint_sha256?: string | null;
  checked_at?: string;
}

export interface InternalQualitySyncSubStat {
  source_id: number;
  total_nodes: number;
  healthy_nodes: number;
}

export interface InternalQualitySyncPayload {
  checked_at?: string;
  runner?: string;
  max_per_country?: number;
  allow_empty_sync?: boolean;
  nodes: InternalQualitySyncNode[];
  subscription_sources?: InternalQualitySyncSubStat[];
}

