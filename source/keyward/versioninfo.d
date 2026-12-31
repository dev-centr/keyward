/// Single-source product & version metadata for Keyward.
module keyward.versioninfo;

import std.string : strip;

enum string keywardVersion = import("VERSION").strip;
enum string appId = "keyward";
enum string appName = "Keyward";
enum string daemonName = "keywardd";
enum string repoSlug = "dev-centr/keyward";
enum string wingetId = "DevCentr.Keyward";
enum string aumid = "DevCentr.Keyward";
enum string protocolScheme = "keyward";
enum string ipcPipeName = "devcentr-keyward";
enum string ipcDefaultEndpoint = "auto://devcentr-keyward";
enum string issuesUrl = "https://github.com/dev-centr/keyward/issues";
enum string releasesUrl = "https://github.com/dev-centr/keyward/releases";
enum string daemonMutexName = `Local\DevCentr.KeywardDaemon.v1`;
enum string startupRunValueName = "DevCentrKeywardDaemon";
enum int defaultNotificationTtlSec = 600;
enum int defaultNotificationCooldownSec = 300;
enum int defaultPollIntervalSec = 30;
