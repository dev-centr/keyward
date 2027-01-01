/// FreeCLI entrypoint for Keyward (`keyward`) — GUI, CLI, and `keyward://` deep links.
module app;

import tgc.gcobj;

import std.algorithm : startsWith;
import std.conv : to;
import std.json : JSONValue;
import std.stdio : stderr, stdout, writefln, writeln;
import std.string : strip, toLower;

import prohelp.config : InterceptConfig;
import prohelp.intercept : interceptHelp;

import keyward.client;
import keyward.config;
import keyward.console_attach : attachParentConsoleIfAny;
import keyward.gui : dumpVisualShots, launchGui, runSelfTest, Screen;
import keyward.notify : NotificationManager;
import keyward.proto;
import keyward.ssh_backend;
import keyward.versioninfo;
import dui.cli_launch : CliLaunchSpec;
import dui.window.cli_launch_window : runCliWithLaunchWindow;

private immutable string embeddedHelpKdl = import("help.kdl");

private string flagValue(string[] args, string name, string fb = "") @safe
{
    auto eq = name ~ "=";
    for (size_t i = 0; i < args.length; i++)
    {
        if (args[i].startsWith(eq)) return args[i][eq.length .. $];
        if (args[i] == name && i + 1 < args.length) return args[i + 1];
    }
    return fb;
}

private bool hasFlag(string[] args, string name) @safe
{
    foreach (a; args) if (a == name) return true;
    return false;
}

private JSONValue statusToJson(const ref StatusResp s, bool daemonOnline) @safe
{
    JSONValue j = JSONValue.emptyObject;
    j["version"] = keywardVersion;
    j["daemonOnline"] = daemonOnline;
    j["daemonPid"] = s.daemonPid;
    j["agentRunning"] = s.agentRunning;
    j["pipeReachable"] = s.pipeReachable;
    j["serviceState"] = s.serviceState;
    j["startType"] = s.startType;
    j["socketPath"] = s.socketPath;
    j["loadedKeyCount"] = s.loadedKeyCount;
    j["discoveredKeyCount"] = s.discoveredKeyCount;
    j["hostCount"] = s.hostCount;
    j["healthLevel"] = s.healthLevel;
    j["headline"] = s.headline;
    j["detail"] = s.detail;
    j["ipcEndpoint"] = s.ipcEndpoint;
    j["notificationTtlSec"] = s.notificationTtlSec;
    j["shellPingCount"] = s.shellPingCount;
    return j;
}

private JSONValue keyToJson(const ref KeyEntry k) @safe
{
    JSONValue j = JSONValue.emptyObject;
    j["algorithm"] = k.algorithm;
    j["bits"] = k.bits;
    j["fingerprint"] = k.fingerprint;
    j["comment"] = k.comment;
    j["filePath"] = k.filePath;
    j["pubKeyPath"] = k.pubKeyPath;
    j["loadedInAgent"] = k.loadedInAgent;
    j["source"] = k.source;
    return j;
}

private JSONValue hostToJson(const ref HostEntry h) @safe
{
    JSONValue j = JSONValue.emptyObject;
    j["hostAlias"] = h.hostAlias;
    j["hostName"] = h.hostName;
    j["user"] = h.user;
    j["port"] = h.port;
    j["identityFile"] = h.identityFile;
    j["identitiesOnly"] = h.identitiesOnly;
    return j;
}

private Screen parseDeepLink(string uri) @safe pure
{
    auto low = uri.toLower;
    if (low.startsWith("keyward://keys")) return Screen.keys;
    if (low.startsWith("keyward://hosts")) return Screen.hosts;
    if (low.startsWith("keyward://notifications")) return Screen.notifications;
    if (low.startsWith("keyward://settings")) return Screen.settings;
    return Screen.overview;
}

int main(string[] args)
{
    if (args.length <= 1)
        return launchGui(Screen.overview);

    if (args[1].toLower.startsWith("keyward://"))
        return launchGui(parseDeepLink(args[1]));

    if (args[1] == "gui")
        return launchGui(Screen.overview);

    CliLaunchSpec spec;
    spec.toolName = "Keyward";
    spec.designatedGuiTitle = "Keyward";
    return runCliWithLaunchWindow(spec, () => runKeywardCli(args));
}

int runKeywardCli(string[] args)
{
    attachParentConsoleIfAny();

    if (args[1] == "--version" || args[1] == "-V")
    {
        writefln("%s %s", appName, keywardVersion);
        return 0;
    }
    if (args[1] == "--self-test")
        return runSelfTest();
    if (args[1].startsWith("--dump-shots="))
        return dumpVisualShots(args[1]["--dump-shots=".length .. $]);

    auto helpRes = interceptHelp(args, InterceptConfig.fromContent(embeddedHelpKdl, "help.kdl").withVersion(keywardVersion));
    if (helpRes.consumed)
        return helpRes.exitCode;

    auto cmd = args[1].strip.toLower;
    auto rest = args.length > 2 ? args[2 .. $] : [];
    auto cfg = loadConfig();
    auto cli = new KeywardClient(cfg.ipcEndpoint);

    try
    {
        switch (cmd)
        {
        case "gui":
            return launchGui(Screen.overview);

        case "status":
            StatusResp sr;
            bool online = cli.getStatus(sr).isOk;
            if (!online)
                sr = collectLiveStatus("standalone", 0, 0, cfg.notificationTtlSec, cfg.ipcEndpoint, 0);
            if (hasFlag(rest, "--json"))
                writeln(statusToJson(sr, online).toPrettyString());
            else
                writefln("Keyward %s | daemon=%s | %s | %s",
                    keywardVersion, online ? ("running (PID " ~ sr.daemonPid.to!string ~ ")") : "offline",
                    sr.healthLevel, sr.headline);
            return 0;

        case "check":
            int ttl = cfg.notificationTtlSec;
            auto ttlStr = flagValue(rest, "--ttl");
            if (ttlStr.length) try { ttl = ttlStr.to!int; } catch (Exception) {}
            bool dryRun = hasFlag(rest, "--dry-run");
            bool notify = hasFlag(rest, "--notify");
            StatusResp sr;
            bool online = cli.refreshStatus(sr).isOk;
            if (!online)
                sr = collectLiveStatus("standalone", 0, 0, ttl, cfg.ipcEndpoint, 0);
            NotifyRecord rec;
            if (notify)
            {
                if (online)
                    cli.notifyStatus("Keyward: SSH Agent", sr.headline, sr.healthLevel, ttl, true, dryRun, rec);
                else
                {
                    auto nm = new NotificationManager(ttl, 0);
                    rec = nm.dispatch("Keyward: SSH Agent", sr.headline, sr.healthLevel, ttl, true, dryRun, true);
                }
            }
            if (hasFlag(rest, "--json"))
            {
                auto j = statusToJson(sr, online);
                if (notify)
                {
                    JSONValue nj = JSONValue.emptyObject;
                    nj["id"] = rec.id;
                    nj["delivered"] = rec.delivered;
                    nj["suppressed"] = rec.suppressed;
                    nj["ttlSec"] = rec.ttlSec;
                    nj["expiresAtUnix"] = rec.expiresAtUnix;
                    nj["note"] = rec.note;
                    j["notification"] = nj;
                }
                writeln(j.toPrettyString());
            }
            else
            {
                writefln("%s: %s", sr.healthLevel, sr.headline);
                if (notify) writefln("Notification: %s", rec.note);
            }
            return sr.agentRunning ? 0 : 1;

        case "keys":
            auto sub = rest.length ? rest[0].toLower : "list";
            auto subArgs = rest.length > 1 ? rest[1 .. $] : [];
            if (sub == "list")
            {
                ListKeysResp kr;
                if (!cli.listKeys(kr).isOk)
                {
                    bool resp;
                    kr.loadedKeys = listLoadedKeys(resp);
                    kr.discoveredKeys = discoverKeys(loadSshHosts(), kr.loadedKeys);
                }
                if (hasFlag(subArgs, "--json") || hasFlag(rest, "--json"))
                {
                    JSONValue[] la, da;
                    foreach (ref k; kr.loadedKeys) la ~= keyToJson(k);
                    foreach (ref k; kr.discoveredKeys) da ~= keyToJson(k);
                    JSONValue j = JSONValue.emptyObject;
                    j["loaded"] = JSONValue(la);
                    j["discovered"] = JSONValue(da);
                    writeln(j.toPrettyString());
                }
                else
                {
                    writefln("Loaded keys (%d):", kr.loadedKeys.length);
                    foreach (ref k; kr.loadedKeys)
                        writefln("  %s %d %s %s", k.algorithm, k.bits, k.fingerprint, k.comment);
                    writefln("Discovered keys (%d):", kr.discoveredKeys.length);
                    foreach (ref k; kr.discoveredKeys)
                        writefln("  [%s] %s %s", k.loadedInAgent ? "loaded" : "disk", k.filePath, k.comment);
                }
                return 0;
            }
            if (sub == "add" && subArgs.length)
            {
                ActionResp ar;
                if (!cli.addKey(subArgs[0], 0, ar).isOk)
                    ar = addKeyToAgent(subArgs[0], 0);
                writeln(ar.message);
                return ar.ok ? 0 : 1;
            }
            if (sub == "remove" && subArgs.length)
            {
                ActionResp ar;
                if (!cli.removeKey(subArgs[0], ar).isOk)
                    ar = removeKeyFromAgent(subArgs[0]);
                writeln(ar.message);
                return ar.ok ? 0 : 1;
            }
            if (sub == "remove-all")
            {
                ActionResp ar;
                if (!cli.removeAllKeys(ar).isOk)
                    ar = removeAllKeysFromAgent();
                writeln(ar.message);
                return ar.ok ? 0 : 1;
            }
            if (sub == "generate" && subArgs.length)
            {
                auto ar = generateEd25519Key(subArgs[0], flagValue(subArgs, "--comment"));
                writeln(ar.message);
                return ar.ok ? 0 : 1;
            }
            stderr.writeln("Usage: keyward keys list|add <path>|remove <path>|remove-all|generate <name>");
            return 2;

        case "hosts":
            auto sub = rest.length ? rest[0].toLower : "list";
            auto subArgs = rest.length > 1 ? rest[1 .. $] : [];
            if (sub == "list")
            {
                ListHostsResp hr;
                if (!cli.listHosts(hr).isOk)
                {
                    hr.configPath = sshConfigPath();
                    hr.hosts = loadSshHosts();
                }
                if (hasFlag(subArgs, "--json") || hasFlag(rest, "--json"))
                {
                    JSONValue[] ha;
                    foreach (ref h; hr.hosts) ha ~= hostToJson(h);
                    JSONValue j = JSONValue.emptyObject;
                    j["configPath"] = hr.configPath;
                    j["hosts"] = JSONValue(ha);
                    writeln(j.toPrettyString());
                }
                else
                {
                    writefln("SSH config: %s (%d hosts)", hr.configPath, hr.hosts.length);
                    foreach (ref h; hr.hosts)
                        writefln("  %-24s %s%s:%d", h.hostAlias, h.user.length ? (h.user ~ "@") : "", h.hostName, h.port);
                }
                return 0;
            }
            if (sub == "test" && subArgs.length)
            {
                TestHostResp tr;
                if (!cli.testHost(subArgs[0], tr).isOk)
                    tr = testSshHost(subArgs[0]);
                writeln(tr.message);
                return tr.ok ? 0 : 1;
            }
            if (sub == "delete" && subArgs.length)
            {
                ActionResp ar;
                if (!cli.deleteHost(subArgs[0], ar).isOk)
                    ar = deleteSshHost(subArgs[0]);
                writeln(ar.message);
                return ar.ok ? 0 : 1;
            }
            stderr.writeln("Usage: keyward hosts list|test <alias>|delete <alias>");
            return 2;

        case "daemon":
            auto sub = rest.length ? rest[0].toLower : "status";
            if (sub == "start")
            {
                bool ok = cli.ensureDaemonRunning(2000);
                writeln(ok ? "keywardd running." : "Failed to start keywardd.");
                return ok ? 0 : 1;
            }
            if (sub == "stop")
            {
                ActionResp ar;
                auto r = cli.shutdown(ar);
                writeln(r.isOk ? ar.message : "keywardd is not running.");
                return 0;
            }
            if (sub == "restart")
            {
                ActionResp ar;
                cli.shutdown(ar);
                import core.thread : Thread;
                import core.time : msecs;
                Thread.sleep(250.msecs);
                bool ok = cli.ensureDaemonRunning(2000);
                writeln(ok ? "keywardd restarted." : "Failed to restart keywardd.");
                return ok ? 0 : 1;
            }
            if (sub == "status")
            {
                StatusResp sr;
                bool online = cli.getStatus(sr).isOk;
                if (hasFlag(rest, "--json"))
                    writeln(statusToJson(sr, online).toPrettyString());
                else
                    writefln("keywardd: %s", online ? ("running (PID " ~ sr.daemonPid.to!string ~ ")") : "offline");
                return online ? 0 : 1;
            }
            if (sub == "install-startup")
            {
                bool ok = setDaemonStartupEnabled(true);
                writeln(ok ? "Enabled keywardd auto-start at sign-in." : "Could not enable auto-start.");
                return ok ? 0 : 1;
            }
            if (sub == "uninstall-startup")
            {
                bool ok = setDaemonStartupEnabled(false);
                writeln(ok ? "Disabled keywardd auto-start at sign-in." : "Could not disable auto-start.");
                return ok ? 0 : 1;
            }
            stderr.writeln("Usage: keyward daemon start|stop|restart|status|install-startup|uninstall-startup");
            return 2;

        case "profile-snippet":
            writeln(`# Keyward detached SSH agent monitor (zero-delay startup, 10-min expiring toasts)`);
            writeln(`if ($env:CI -ne 'true') {`);
            writeln(`    $__kw = Join-Path $env:LOCALAPPDATA 'Programs\DevCentr\Keyward\keywardd.exe'`);
            writeln(`    if (Test-Path -LiteralPath $__kw) {`);
            writeln(`        $__psi = [System.Diagnostics.ProcessStartInfo]::new($__kw, '--on-shell-open')`);
            writeln(`        $__psi.UseShellExecute = $true`);
            writeln(`        $__psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden`);
            writeln(`        try { [void][System.Diagnostics.Process]::Start($__psi) } catch { }`);
            writeln(`    }`);
            writeln(`}`);
            return 0;

        default:
            stderr.writefln("Unknown command '%s'. Run `keyward ?` for help.", cmd);
            return 2;
        }
    }
    catch (Exception exc)
    {
        stderr.writefln("keyward error: %s", exc.msg);
        return 1;
    }
}
