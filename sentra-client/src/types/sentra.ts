export type NavTab = 'home' | 'profiles' | 'gaming' | 'donate' | 'settings' | 'logs';
export type ConnectionStatus = 'disconnected' | 'connecting' | 'connected' | 'error';
export type RoutingMode = 'tunnel' | 'system_proxy' | 'proxy';
export type ConnectionModeId =
  | 'static_ip'
  | 'gaming_dns'
  | 'gaming_wireguard'
  | 'gaming'
  | 'web_browsing'
  | 'download';
export type ThemeMode = 'dark' | 'light';

export interface PersistedSession {
  auth_token: string;
  subscription_token: string;
  connect_code?: string | null;
  plan_tier?: 'free' | 'sentra_unified' | 'pro' | 'flow_plus' | string;
  username: string;
  tier: string;
  expires_at: string | null;
  used_bytes?: number;
  traffic_limit_bytes?: number;
  used_gb?: number;
  total_gb?: number;
  used_static_bytes?: number;
  quota_static_bytes?: number;
  used_gaming_bytes?: number;
  quota_gaming_bytes?: number;
}

export interface BootstrapUser {
  id: number;
  user_uuid?: string;
  username?: string | null;
  first_name?: string | null;
  telegram_id?: number | null;
  role: string;
  status: string;
}

export interface DualQuotaBucket {
  used_bytes: number;
  quota_bytes: number;
  remaining_bytes: number;
  used_gb: number;
  quota_gb: number;
  percent_used: number;
  depleted: boolean;
}

export interface BootstrapSubscription {
  tier: string;
  plan_tier?: 'free' | 'sentra_unified' | 'pro' | 'flow_plus' | string;
  plan_type?: 'free' | 'sentra_unified' | 'gaming_dns' | 'pro' | 'flow_plus' | string;
  plan_display_name?: string;
  gaming_trial_started_at?: number | null;
  gaming_dns_expires_at?: number | null;
  connect_code?: string | null;
  account_rev?: number;
  token: string;
  status: string;
  upload_bytes: number;
  download_bytes: number;
  used_bytes: number;
  quota_bytes?: number;
  quota_exceeded?: boolean;
  traffic_limit_bytes: number;
  remaining_bytes: number;
  used_gb?: number;
  total_gb?: number;
  used_static_bytes?: number;
  quota_static_bytes?: number;
  used_gaming_bytes?: number;
  quota_gaming_bytes?: number;
  static_ip_quota?: DualQuotaBucket;
  gaming_wireguard_quota?: DualQuotaBucket;
  web_used_bytes?: number;
  download_used_bytes?: number;
  special_quota_bytes?: number;
  special_used_bytes?: number;
  has_used_special_trial?: boolean;
  web_browsing_used_mb: number;
  download_used_mb: number;
  static_ip_used_mb: number;
  active_devices_count: number;
  max_concurrent_devices: number;
  remaining_days: number;
  expires_at: string;
}

export interface UserDeviceItem {
  id: number;
  device_id: string;
  device_name: string;
  platform: string;
  app_version?: string;
  last_active_at: string;
  last_seen_at?: string;
  created_at: string;
}

export interface ConnectionModeItem {
  id: string;
  name: string;
  icon?: string;
  status: 'active' | 'locked' | 'depleted' | string;
  badge?: string | null;
  daily_limit_mb: number;
  used_today_mb: number;
  remaining_today_mb: number;
  speed_desc?: string;
  security_desc?: string;
  description: string;
}

export interface LiveOutboundNode {
  id: string;
  db_id: number;
  name: string;
  tag: string;
  protocol: string;
  category: string;
  country_code: string;
  country_name: string;
  flag: string;
  latency_ms: number;
  health_score: number;
  is_official: boolean;
  is_online: boolean;
  server_address: string;
  server_port: number;
  uri?: string | null;
}

export interface SyncedClientPreferences {
  selected_mode?: ConnectionModeId;
  routing_mode?: RoutingMode;
  split_tunneling?: boolean;
  kill_switch?: boolean;
  auto_reconnect?: boolean;
  ping_optimization_enabled?: boolean;
  use_warp?: boolean;
  custom_dns?: string;
  selected_outbound_id?: string | null;
  auto_mode?: boolean;
  lang?: 'fa' | 'en';
  theme?: ThemeMode;
}

export interface SyncedClientState {
  personal_configs: PersonalConfigItem[];
  preferences: SyncedClientPreferences;
  updated_at: string | null;
}

export interface HeartbeatVerdictResponse {
  action: 'continue' | 'disconnect' | string;
  code?: string;
  message?: string;
  remaining_bytes?: number;
  used_bytes?: number;
  used_static_bytes?: number;
  quota_static_bytes?: number;
  used_gaming_bytes?: number;
  quota_gaming_bytes?: number;
  tier?: string;
  web_browsing_used_mb?: number;
  download_used_mb?: number;
  static_ip_used_mb?: number;
}

export interface LatestAppInfo {
  platform: 'android' | 'windows' | 'all';
  version: string;
  download_url: string;
  release_url: string;
  portable_zip_url?: string;
  android?: { version: string; download_url: string };
  windows?: { version: string; download_url: string; portable_zip_url: string };
}

export interface BootstrapResponse {
  success: boolean;
  server_time: string;
  bot_username: string;
  wg_gaming_enabled?: boolean;
  gaming_access?: GamingAccessInfo;
  latest_app?: LatestAppInfo;
  user: BootstrapUser;
  subscription: BootstrapSubscription;
  devices: UserDeviceItem[];
  modes: ConnectionModeItem[];
  outbounds: LiveOutboundNode[];
  client_state?: SyncedClientState;
}

export interface PersonalConfigItem {
  id: string;
  name: string;
  uri: string;
  protocol: string;
  server_address: string;
  server_port: number;
  country_code: string;
  flag: string;
  is_subscription: boolean;
  latency_ms: number | null;
  added_at: string;
}

export interface DonatedOutboundRecord {
  id: number;
  name: string;
  protocol: string;
  server_address: string;
  server_port: number;
  country_code: string;
  flag: string;
  latency_ms: number;
  status: 'pending' | 'approved' | 'rejected' | 'inactive' | string;
  reward_days: number;
  user_note?: string | null;
  rejection_reason?: string | null;
  created_at: string;
  approved_at?: string | null;
}

export interface ActiveServerSelection {
  kind: 'server' | 'personal';
  id: string;
  name: string;
  protocol: string;
  country_code: string;
  country_name: string;
  flag: string;
  server_address: string;
  server_port: number;
  latency_ms: number | null;
  uri?: string | null;
}

export interface TelemetrySnapshot {
  download_speed_bps: number;
  upload_speed_bps: number;
  total_download_bytes: number;
  total_upload_bytes: number;
  ping_ms: number | null;
  uptime_seconds: number;
}

export interface LogEntry {
  id: string;
  timestamp: string;
  level: 'INFO' | 'WARN' | 'ERROR' | 'SYNC';
  message: string;
}

export interface ActiveGamingDnsState {
  provider_id: string;
  provider_name: string;
  primary_dns: string;
  secondary_dns: string;
  game_id: string;
  game_name: string;
  applied_at: string;
  apply_mode: string;
  optimization_type?: 'anti_sanction_dns' | 'dns_ping_boost' | 'vpn_gaming' | string;
}

export interface GamingAccessInfo {
  allowed: boolean;
  access_source:
    | 'sentra_unified'
    | 'pro'
    | 'flow_plus'
    | 'gaming_dns'
    | 'free_trial_active'
    | 'free_trial_unstarted'
    | 'trial_expired'
    | string;
  plan_type: 'free' | 'sentra_unified' | 'gaming_dns' | 'pro' | 'flow_plus' | string;
  plan_tier: 'free' | 'sentra_unified' | 'pro' | 'flow_plus' | string;
  gaming_trial_started_at: number | null;
  gaming_trial_expires_at: number | null;
  trial_remaining_seconds: number;
  gaming_dns_expires_at: number | null;
  gaming_dns_remaining_seconds?: number;
  price_toman: number;
}

export interface WgGamingNode {
  id: number;
  name: string;
  region: string;
  endpoint: string;
  server?: string;
  server_port?: number;
  public_key: string;
  private_key_or_template: string;
  allowed_ips: string;
  mtu: number;
  recommended_mtu?: number;
  supported_games: string[] | string;
  game_specific_match?: boolean;
}

export interface WgGamingNodeBenchmark {
  node: WgGamingNode;
  latencyMs: number | null;
  jitterMs: number | null;
  packetLossPct: number;
  reachable: boolean;
  gameMatch: boolean;
  recommendedMtu: number;
  score: number;
}

export interface ActiveWgGamingState {
  node_id: number;
  node_name: string;
  region: string;
  endpoint: string;
  mtu: number;
  game_id: string;
  applied_at: string;
  apply_mode: string;
  conf_text: string;
}

export interface BridgeOutboundEntry {
  tag: string;
  protocol: string;
  server: string;
  port: number;
  uri?: string | null;
  outbound?: Record<string, unknown> | null;
}

export interface OfflineBridgePayload {
  version: number;
  issued_at: number;
  expires_at: number;
  relays: BridgeOutboundEntry[];
  nodes: BridgeOutboundEntry[];
}

export interface OfflineBridgeImportResult {
  ok: boolean;
  version: number;
  issued_at: number;
  expires_at: number;
  relays_count: number;
  nodes_count: number;
  relay_mode: boolean;
  domain?: string;
  blob_preview?: string;
}

export interface LanShareInfo {
  enabled: boolean;
  ip: string;
  port: number;
  username: string;
  password: string;
  qr_payload: string;
  peers_count: number;
}

export interface LanBridgeTarget {
  v: number;
  ip: string;
  port: number;
  u: string;
  p: string;
  proto: string;
}

export interface AllowedRelayTarget {
  id: string;
  host: string;
  port: number;
  protocol: string;
  label: string;
}

export interface VolunteerBridgeStats {
  enabled: boolean;
  is_paused_quota: boolean;
  active_peers: number;
  bytes_relayed_today: number;
  daily_cap_gb: number;
  max_mbps: number;
  target_host: string;
  target_port: number;
  ws_port: number;
  ws_token: string;
}

export interface SdpExchangeBundle {
  v: number;
  kind: 'offer' | 'answer';
  sdp: string;
  target_id?: string;
}
