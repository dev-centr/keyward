/// Expiring OS notifications (default 10-minute TTL) + cooldown deduplication + history ring.
module keyward.notify;

import core.sync.mutex : Mutex;
import std.conv : to;
import std.datetime : Clock;
import std.file : exists;
import std.format : format;
import std.path : buildPath, dirName;
import std.process : Config, environment, spawnProcess;
import std.string : replace, strip;

import keyward.proto;
import keyward.versioninfo;

version (Windows)
{
    import core.sys.windows.windows;
    import std.utf : toUTF16z;

    pragma(lib, "advapi32");

    private enum HKEY HKEY_CURRENT_USER_ = cast(HKEY) 0x80000001;
    private enum DWORD KEY_SET_VALUE_ = 0x0002;
    private enum DWORD REG_SZ_ = 1;
    private enum DWORD REG_OPTION_NON_VOLATILE_ = 0;

    extern (Windows) nothrow @nogc
    {
        LONG RegCreateKeyExW(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void*, HKEY*, LPDWORD);
        LONG RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const(BYTE)*, DWORD);
        LONG RegCloseKey(HKEY);
    }

    private void regSetSz(string subKey, string valueName, string data) @trusted
    {
        HKEY hk = null;
        if (RegCreateKeyExW(HKEY_CURRENT_USER_, subKey.toUTF16z, 0, null,
            REG_OPTION_NON_VOLATILE_, KEY_SET_VALUE_, null, &hk, null) != 0 || hk is null)
            return;
        scope (exit) RegCloseKey(hk);
        import std.utf : toUTF16;
        auto wdata = (data ~ "\0").toUTF16;
        RegSetValueExW(hk, valueName.length ? valueName.toUTF16z : null, 0, REG_SZ_,
            cast(const(BYTE)*) wdata.ptr, cast(DWORD)(wdata.length * wchar.sizeof));
    }

    /// Register HKCU AppUserModelId + `keyward://` protocol handler (no admin needed).
    void registerWindowsNotificationIdentity(string keywardExePath, string icoPath = "") @trusted
    {
        try
        {
            auto baseKey = `Software\Classes\AppUserModelId\` ~ aumid;
            regSetSz(baseKey, "DisplayName", appName);
            if (icoPath.length && exists(icoPath))
                regSetSz(baseKey, "IconUri", icoPath);
            else if (keywardExePath.length)
            {
                auto cand = buildPath(dirName(keywardExePath), "keyward.ico");
                if (exists(cand))
                    regSetSz(baseKey, "IconUri", cand);
            }

            if (keywardExePath.length && exists(keywardExePath))
            {
                auto protoKey = `Software\Classes\` ~ protocolScheme;
                regSetSz(protoKey, "", "URL:Keyward Protocol");
                regSetSz(protoKey, "URL Protocol", "");
                regSetSz(protoKey ~ `\DefaultIcon`, "", `"` ~ keywardExePath ~ `",0`);
                regSetSz(protoKey ~ `\shell\open\command`, "", `"` ~ keywardExePath ~ `" "%1"`);
            }
        }
        catch (Exception) {}
    }

    private string xmlEscape(string s) @safe pure
    {
        import std.array : appender;
        auto a = appender!string();
        foreach (char c; s)
        {
            // Strip XML-illegal control characters (keep tab, LF, CR).
            if (cast(ubyte) c < 0x20 && c != '\t' && c != '\n' && c != '\r')
                continue;
            switch (c)
            {
            case '&': a ~= "&amp;"; break;
            case '<': a ~= "&lt;"; break;
            case '>': a ~= "&gt;"; break;
            case '"': a ~= "&quot;"; break;
            case '\'': a ~= "&apos;"; break;
            default: a ~= c; break;
            }
        }
        return a.data;
    }

    private string psSingleQuote(string s) @safe pure
    {
        return "'" ~ s.replace("'", "''") ~ "'";
    }

    /// Dispatch a native Windows 10/11 Toast with explicit ExpirationTime (default 600s / 10 min)
    /// and click-to-open `keyward://open` action, asynchronously with zero console window.
    bool sendWindowsToast(string title, string body, int ttlSec, string launchUri = "keyward://open", bool syncWait = false) @trusted
    {
        import std.base64 : Base64;
        import std.string : representation;

        if (ttlSec <= 0)
            ttlSec = defaultNotificationTtlSec;

        auto xml = `<toast launch="` ~ xmlEscape(launchUri) ~ `" activationType="protocol">`
            ~ `<visual><binding template="ToastGeneric">`
            ~ `<text>` ~ xmlEscape(title) ~ `</text>`
            ~ `<text>` ~ xmlEscape(body) ~ `</text>`
            ~ `</binding></visual>`
            ~ `<actions><action content="Open Keyward" arguments="` ~ xmlEscape(launchUri) ~ `" activationType="protocol"/></actions>`
            ~ `</toast>`;

        auto script =
            "$ErrorActionPreference='Stop'\n"
            ~ "$xmlText = " ~ psSingleQuote(xml) ~ "\n"
            ~ "$aumid = " ~ psSingleQuote(aumid) ~ "\n"
            ~ "$ttl = " ~ ttlSec.to!string ~ "\n"
            ~ "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null\n"
            ~ "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime] | Out-Null\n"
            ~ "$doc = [Windows.Data.Xml.Dom.XmlDocument]::new()\n"
            ~ "$doc.LoadXml($xmlText)\n"
            ~ "$toast = [Windows.UI.Notifications.ToastNotification]::new($doc)\n"
            ~ "$toast.ExpirationTime = [DateTimeOffset]::Now.AddSeconds($ttl)\n"
            ~ "$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid)\n"
            ~ "$notifier.Show($toast)\n";

        // Encode as UTF-16LE Base64 for safe zero-escaping invocation.
        import std.utf : toUTF16;
        auto w = script.toUTF16;
        auto rawBytes = (cast(const(ubyte)*) w.ptr)[0 .. w.length * 2];
        auto b64 = Base64.encode(rawBytes);

        try
        {
            auto argv = [
                `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
                "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-WindowStyle", "Hidden",
                "-EncodedCommand", b64
            ];
            if (syncWait)
            {
                import std.process : execute;
                auto r = execute(argv, null, Config.suppressConsole);
                return r.status == 0;
            }
            else
            {
                // CRITICAL: bInheritHandles = FALSE so detached toast helper NEVER inherits caller pipes.
                string cmd = `"` ~ argv[0].idup ~ `"`;
                foreach (a; argv[1 .. $])
                    cmd ~= " " ~ a.idup;
                auto wcmd = (cmd ~ "\0").toUTF16.dup;
                STARTUPINFOW si;
                si.cb = STARTUPINFOW.sizeof;
                PROCESS_INFORMATION pi;
                enum DWORD CREATE_NO_WINDOW_ = 0x08000000;
                enum DWORD CREATE_NEW_PROCESS_GROUP_ = 0x00000200;
                if (!CreateProcessW(null, wcmd.ptr, null, null, FALSE,
                    CREATE_NO_WINDOW_ | CREATE_NEW_PROCESS_GROUP_, null, null, &si, &pi))
                    return false;
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return true;
            }
        }
        catch (Exception)
        {
            return false;
        }
    }
}
else
{
    void registerWindowsNotificationIdentity(string, string = "") @safe {}
}

private string escapeAppleScript(string s) @safe pure
{
    import std.array : appender;
    auto a = appender!string();
    foreach (char c; s)
    {
        if (cast(ubyte) c < 0x20)
        {
            if (c == '\n' || c == '\r' || c == '\t')
                a ~= ' ';
            continue;
        }
        if (c == '\\' || c == '"')
            a ~= '\\';
        a ~= c;
    }
    return a.data;
}

class NotificationManager
{
    private Mutex mu;
    private NotifyRecord[] history;
    private long[string] lastSentByKey;
    private ulong nextId = 1;
    enum size_t maxHistory = 64;

    int defaultTtlSec = defaultNotificationTtlSec;
    int cooldownSec = defaultNotificationCooldownSec;

    this(int defaultTtl = defaultNotificationTtlSec, int cooldown = defaultNotificationCooldownSec) @trusted
    {
        this.mu = new Mutex();
        this.defaultTtlSec = defaultTtl > 0 ? defaultTtl : defaultNotificationTtlSec;
        this.cooldownSec = cooldown >= 0 ? cooldown : defaultNotificationCooldownSec;
    }

    NotifyRecord dispatch(string title, string body, string level, int ttlSec = 0,
        bool force = false, bool dryRun = false, bool syncWait = false, string dedupeKey = "") @trusted
    {
        const now = Clock.currTime.toUnixTime;
        const effectiveTtl = ttlSec > 0 ? ttlSec : defaultTtlSec;
        const key = dedupeKey.length ? dedupeKey : (level ~ ":" ~ title);

        NotifyRecord rec;
        bool shouldSend = true;
        synchronized (mu)
        {
            rec.id = "n-" ~ (nextId++).to!string;
            rec.title = title;
            rec.body = body;
            rec.level = level.length ? level : "info";
            rec.sentAtUnix = now;
            rec.ttlSec = effectiveTtl;
            rec.expiresAtUnix = now + effectiveTtl;

            if (!force && cooldownSec > 0)
            {
                if (auto prev = key in lastSentByKey)
                {
                    if (now - *prev < cooldownSec)
                    {
                        shouldSend = false;
                        rec.suppressed = true;
                        rec.delivered = false;
                        rec.note = format("Suppressed (cooldown %ds remaining)", cooldownSec - (now - *prev));
                    }
                }
            }
        }

        if (shouldSend)
        {
            version (KeywardTest)
            {
                rec.delivered = true;
                rec.note = format("Recorded (test mode, expires in %ds)", effectiveTtl);
            }
            else
            {
                if (dryRun)
                {
                    rec.delivered = true;
                    rec.note = format("Dry run (would expire in %ds)", effectiveTtl);
                }
                else
                {
                    bool ok = false;
                    version (Windows)
                        ok = sendWindowsToast(title, body, effectiveTtl, "keyward://open", syncWait);
                    else version (linux)
                    {
                        try
                        {
                            import std.stdio : File;
                            auto nulIn = File("/dev/null", "r");
                            auto nulOut = File("/dev/null", "w");
                            auto nulErr = File("/dev/null", "w");
                            scope (exit) { nulIn.close(); nulOut.close(); nulErr.close(); }
                            auto ms = (effectiveTtl * 1000).to!string;
                            spawnProcess(["notify-send", "-a", appName, "-t", ms, "--", title, body], nulIn, nulOut, nulErr, null, Config.detached);
                            ok = true;
                        }
                        catch (Exception) {}
                    }
                    else version (OSX)
                    {
                        try
                        {
                            import std.stdio : File;
                            auto nulIn = File("/dev/null", "r");
                            auto nulOut = File("/dev/null", "w");
                            auto nulErr = File("/dev/null", "w");
                            scope (exit) { nulIn.close(); nulOut.close(); nulErr.close(); }
                            auto escT = escapeAppleScript(title);
                            auto escB = escapeAppleScript(body);
                            spawnProcess(["osascript", "-e", `display notification "` ~ escB ~ `" with title "` ~ escT ~ `"`], nulIn, nulOut, nulErr, null, Config.detached);
                            ok = true;
                        }
                        catch (Exception) {}
                    }
                    rec.delivered = ok;
                    rec.note = ok
                        ? format("Dispatched (auto-expires in %d min)", (effectiveTtl + 59) / 60)
                        : "OS notification dispatch failed";
                }
            }
        }

        synchronized (mu)
        {
            // Only start cooldown after successful dispatch; prune map to avoid unbounded growth.
            if (shouldSend && rec.delivered)
            {
                if (lastSentByKey.length > 128)
                    lastSentByKey.clear();
                lastSentByKey[key] = now;
            }
            history ~= rec;
            if (history.length > maxHistory)
                history = history[$ - maxHistory .. $];
        }
        return rec;
    }

    NotifyRecord[] listRecent() @trusted
    {
        synchronized (mu)
        {
            // Return newest-first copy.
            NotifyRecord[] outArr;
            outArr.length = history.length;
            foreach (i, ref r; history)
                outArr[history.length - 1 - i] = r;
            return outArr;
        }
    }
}

unittest
{
    auto nm = new NotificationManager(600, 300);
    auto r1 = nm.dispatch("ssh-agent", "Running (1 key)", "ok", 0, false, true);
    assert(r1.delivered && !r1.suppressed && r1.ttlSec == 600);
    assert(r1.expiresAtUnix - r1.sentAtUnix == 600);

    // Same key within cooldown is suppressed.
    auto r2 = nm.dispatch("ssh-agent", "Running (1 key)", "ok", 0, false, true);
    assert(r2.suppressed && !r2.delivered);

    // Forced bypasses cooldown.
    auto r3 = nm.dispatch("ssh-agent", "Running (1 key)", "ok", 120, true, true);
    assert(r3.delivered && !r3.suppressed && r3.ttlSec == 120);

    auto recent = nm.listRecent();
    assert(recent.length == 3);
    assert(recent[0].id == r3.id);
}
