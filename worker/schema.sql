PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS pp_devices (
  device_id TEXT PRIMARY KEY CHECK (length(device_id) = 32),
  user_id TEXT NOT NULL UNIQUE CHECK (length(user_id) = 8),
  display_name TEXT NOT NULL DEFAULT 'Pulse Player device',
  platform TEXT NOT NULL DEFAULT 'android',
  app_version TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  banned INTEGER NOT NULL DEFAULT 0 CHECK (banned IN (0,1)),
  ban_reason TEXT NOT NULL DEFAULT '',
  subscription_type TEXT NOT NULL DEFAULT 'free' CHECK (subscription_type IN ('free','custom','lifetime')),
  subscription_started_at TEXT,
  premium_until TEXT
);

CREATE TABLE IF NOT EXISTS pp_install_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES pp_devices(device_id) ON DELETE CASCADE,
  event_id TEXT NOT NULL UNIQUE,
  app_version TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pp_subscription_requests (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES pp_devices(device_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  payment_method_id TEXT NOT NULL,
  payment_method_name TEXT NOT NULL,
  payer_phone TEXT NOT NULL,
  transaction_id TEXT NOT NULL UNIQUE,
  app_version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  plan TEXT,
  created_at TEXT NOT NULL,
  reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS pp_app_settings (
  id TEXT PRIMARY KEY CHECK (id = 'default'),
  config TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pp_admin_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  device_id TEXT,
  details TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pp_login_attempts (
  ip TEXT PRIMARY KEY,
  window_started_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS pp_devices_last_seen_idx ON pp_devices(last_seen_at DESC);
CREATE INDEX IF NOT EXISTS pp_devices_subscription_idx ON pp_devices(subscription_type, premium_until);
CREATE INDEX IF NOT EXISTS pp_requests_status_idx ON pp_subscription_requests(status, created_at DESC);
CREATE INDEX IF NOT EXISTS pp_events_device_idx ON pp_install_events(device_id, created_at DESC);

INSERT OR IGNORE INTO pp_app_settings (id, config, updated_at)
VALUES (
  'default',
  '{"latestVersion":"1.1","latestVersionCode":17,"minimumSupportedVersionCode":0,"apkUrl":"","apkSha256":"","apkSize":0,"releaseNotes":"","premiumPriceBdt":50,"subscriptionDays":30,"maintenanceMode":false,"maintenanceMessage":"","paymentMethods":[],"announcements":[]}',
  CURRENT_TIMESTAMP
);
