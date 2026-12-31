/// KDL configuration and What's new changelog loader for Keyward.
module keyward.config;

import kdl;
import std.conv : to;
import std.file : exists, mkdirRecurse, readText, write;
import std.path : buildPath, dirName;
import std.process : environment;
import std.string : replace;

import keyward.versioninfo;

struct KeywardConfig
{
    string ipcEndpoint = ipcDefaultEndpoint;
    int pollIntervalSec = defaultPollIntervalSec;
    int notificationTtlSec = defaultNotificationTtlSec;
    int notificationCooldownSec = defaultNotificationCooldownSec;
    bool notifyOnHealthyShellStart = false;
    bool showWhatsNewAfterUpdate = true;
    string lastSeenChangelogVersion;
    bool isDark = true;
    bool startWithOs = false;
}

struct WhatsNewItem
{
    string icon;
    string title;
    string body;
    string settingTarget;
    string actionLabel;
}

struct WhatsNewRelease
{
    string versionText;
    string summary;
    string fullNotesHost;
    string fullNotesUrl;
    WhatsNewItem[] items;
}

string keywardConfigDir() @trusted
{
    version (Windows)
    {
        auto base = environment.get("LOCALAPPDATA", environment.get("APPDATA", "."));
        return buildPath(base, "DevCentr", "Keyward");
    }
    else
    {
        auto xdg = environment.get("XDG_CONFIG_HOME", "");
        return xdg.length ? buildPath(xdg, "devcentr", "keyward")
            : buildPath(environment.get("HOME", "."), ".config", "devcentr", "keyward");
    }
}

string keywardDataDir() @trusted
{
    version (Windows)
    {
        auto base = environment.get("LOCALAPPDATA", environment.get("APPDATA", "."));
        return buildPath(base, "DevCentr", "Keyward", "data");
    }
    else
    {
        auto xdg = environment.get("XDG_DATA_HOME", "");
        return xdg.length ? buildPath(xdg, "devcentr", "keyward")
            : buildPath(environment.get("HOME", "."), ".local", "share", "devcentr", "keyward");
    }
}

string keywardConfigPath() @trusted
{
    return buildPath(keywardConfigDir(), "config.kdl");
}

private string escapeKdlStr(string s) @safe pure
{
    return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "").replace("\n", " ");
}

private string nodeStr(const KdlDocument* doc, string key, string fb) @trusted
{
    auto n = doc.node(key);
    return (n !is null && n.arguments.length && n.arguments[0].kind == KdlValueKind.string_)
        ? n.arguments[0].asString : fb;
}

private int nodeInt(const KdlDocument* doc, string key, int fb, int minVal, int maxVal) @trusted
{
    auto n = doc.node(key);
    if (n is null || !n.arguments.length)
        return fb;
    try
    {
        long v = n.arguments[0].asInt;
        if (v < minVal) return minVal;
        if (v > maxVal) return maxVal;
        return cast(int) v;
    }
    catch (Exception)
    {
        return fb;
    }
}

private bool nodeBool(const KdlDocument* doc, string key, bool fb) @trusted
{
    auto n = doc.node(key);
    return (n !is null && n.arguments.length && n.arguments[0].kind == KdlValueKind.bool_)
        ? n.arguments[0].asBool : fb;
}

KeywardConfig loadConfig(string path = "") @trusted
{
    KeywardConfig cfg;
    auto target = path.length ? path : keywardConfigPath();
    if (!exists(target))
        return cfg;
    try
    {
        auto doc = parseKdl(readText(target));
        cfg.ipcEndpoint = nodeStr(&doc, "ipc-endpoint", cfg.ipcEndpoint);
        cfg.pollIntervalSec = nodeInt(&doc, "poll-interval-sec", cfg.pollIntervalSec, 5, 3600);
        cfg.notificationTtlSec = nodeInt(&doc, "notification-ttl-sec", cfg.notificationTtlSec, 30, 86400);
        cfg.notificationCooldownSec = nodeInt(&doc, "notification-cooldown-sec", cfg.notificationCooldownSec, 0, 86400);
        cfg.notifyOnHealthyShellStart = nodeBool(&doc, "notify-on-healthy-shell-start", cfg.notifyOnHealthyShellStart);
        cfg.showWhatsNewAfterUpdate = nodeBool(&doc, "show-whats-new-after-update", cfg.showWhatsNewAfterUpdate);
        cfg.lastSeenChangelogVersion = nodeStr(&doc, "last-seen-changelog-version", cfg.lastSeenChangelogVersion);
        cfg.isDark = nodeBool(&doc, "is-dark", cfg.isDark);
        cfg.startWithOs = nodeBool(&doc, "start-with-os", cfg.startWithOs);
    }
    catch (Exception) {}
    return cfg;
}

void saveConfig(const ref KeywardConfig cfg, string path = "") @trusted
{
    auto target = path.length ? path : keywardConfigPath();
    auto parent = dirName(target);
    if (!exists(parent))
        mkdirRecurse(parent);
    string txt = "// Keyward configuration (managed by dev-centr/keyward)\n"
        ~ "ipc-endpoint \"" ~ escapeKdlStr(cfg.ipcEndpoint) ~ "\"\n"
        ~ "poll-interval-sec " ~ cfg.pollIntervalSec.to!string ~ "\n"
        ~ "notification-ttl-sec " ~ cfg.notificationTtlSec.to!string ~ "\n"
        ~ "notification-cooldown-sec " ~ cfg.notificationCooldownSec.to!string ~ "\n"
        ~ "notify-on-healthy-shell-start " ~ (cfg.notifyOnHealthyShellStart ? "#true" : "#false") ~ "\n"
        ~ "show-whats-new-after-update " ~ (cfg.showWhatsNewAfterUpdate ? "#true" : "#false") ~ "\n"
        ~ "last-seen-changelog-version \"" ~ escapeKdlStr(cfg.lastSeenChangelogVersion) ~ "\"\n"
        ~ "is-dark " ~ (cfg.isDark ? "#true" : "#false") ~ "\n"
        ~ "start-with-os " ~ (cfg.startWithOs ? "#true" : "#false") ~ "\n";
    write(target, txt);
}

WhatsNewRelease[] loadWhatsNewReleases(string rawKdl = import("changelog.kdl")) @trusted
{
    WhatsNewRelease[] releases;
    try
    {
        auto doc = parseKdl(rawKdl);
        foreach (rn; doc.nodesNamed("release"))
        {
            WhatsNewRelease rel;
            if (rn.arguments.length) rel.versionText = rn.arguments[0].asString;
            if (auto s = rn.child("summary")) if (s.arguments.length) rel.summary = s.arguments[0].asString;
            if (auto h = rn.child("full-notes-host")) if (h.arguments.length) rel.fullNotesHost = h.arguments[0].asString;
            if (auto u = rn.child("full-notes-url")) if (u.arguments.length) rel.fullNotesUrl = u.arguments[0].asString;
            foreach (itn; rn.childrenNamed("item"))
            {
                WhatsNewItem it;
                if (auto n = itn.child("icon")) if (n.arguments.length) it.icon = n.arguments[0].asString;
                if (auto n = itn.child("title")) if (n.arguments.length) it.title = n.arguments[0].asString;
                if (auto n = itn.child("body")) if (n.arguments.length) it.body = n.arguments[0].asString;
                if (auto n = itn.child("setting-target")) if (n.arguments.length) it.settingTarget = n.arguments[0].asString;
                if (auto n = itn.child("action-label")) if (n.arguments.length) it.actionLabel = n.arguments[0].asString;
                rel.items ~= it;
            }
            releases ~= rel;
        }
    }
    catch (Exception) {}
    return releases;
}

unittest
{
    import std.file : tempDir, remove;
    auto p = buildPath(tempDir(), "keyward-cfg-test.kdl");
    scope (exit) { if (exists(p)) remove(p); }
    KeywardConfig cfg;
    cfg.notificationTtlSec = 900;
    cfg.notifyOnHealthyShellStart = true;
    cfg.isDark = false;
    cfg.lastSeenChangelogVersion = "0.1.0";
    saveConfig(cfg, p);
    auto loaded = loadConfig(p);
    assert(loaded.notificationTtlSec == 900);
    assert(loaded.notifyOnHealthyShellStart == true);
    assert(loaded.isDark == false);
    assert(loaded.lastSeenChangelogVersion == "0.1.0");
}
