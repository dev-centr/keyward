/// Cross-platform OpenSSH agent, key discovery, and ~/.ssh/config backend.
/// SECURITY: Never reads, logs, stores, or transmits private key contents.
module keyward.ssh_backend;

import std.algorithm : canFind, endsWith, sort, startsWith;
import std.array : appender, join, split;
import std.conv : to;
import std.datetime : Clock, MonoTime;
import std.file : dirEntries, exists, isDir, isFile, mkdirRecurse, readText, remove, rename, SpanMode, write;
import std.format : format;
import std.path : baseName, buildPath, dirName, expandTilde, isAbsolute;
import std.process : Config, environment, execute, pipeProcess, ProcessPipes, wait;
import std.socket : getAddress, Socket, SocketOption, SocketOptionLevel, SocketType, ProtocolType;
import std.string : indexOf, lastIndexOf, lineSplitter, replace, strip, toLower, toUpper;

import keyward.proto;

version (Windows)
{
    import core.sys.windows.windows;
    import std.utf : toUTF16z;

    pragma(lib, "advapi32");

    private enum DWORD SC_MANAGER_CONNECT_ = 0x0001;
    private enum DWORD SERVICE_QUERY_STATUS_ = 0x0004;
    private enum DWORD SERVICE_QUERY_CONFIG_ = 0x0001;
    private enum DWORD SERVICE_START_ = 0x0010;
    private enum DWORD SERVICE_RUNNING_ = 0x00000004;
    private enum DWORD SERVICE_STOPPED_ = 0x00000001;
    private enum DWORD SERVICE_AUTO_START_ = 2;
    private enum DWORD SERVICE_DEMAND_START_ = 3;
    private enum DWORD SERVICE_DISABLED_ = 4;

    private struct SERVICE_STATUS_
    {
        DWORD dwServiceType;
        DWORD dwCurrentState;
        DWORD dwControlsAccepted;
        DWORD dwWin32ExitCode;
        DWORD dwServiceSpecificExitCode;
        DWORD dwCheckPoint;
        DWORD dwWaitHint;
    }

    private struct QUERY_SERVICE_CONFIGW_
    {
        DWORD dwServiceType;
        DWORD dwStartType;
        DWORD dwErrorControl;
        LPWSTR lpBinaryPathName;
        LPWSTR lpLoadOrderGroup;
        DWORD dwTagId;
        LPWSTR lpDependencies;
        LPWSTR lpServiceStartName;
        LPWSTR lpDisplayName;
    }

    extern (Windows) nothrow @nogc
    {
        SC_HANDLE OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
        SC_HANDLE OpenServiceW(SC_HANDLE, LPCWSTR, DWORD);
        BOOL QueryServiceStatus(SC_HANDLE, SERVICE_STATUS_*);
        BOOL QueryServiceConfigW(SC_HANDLE, QUERY_SERVICE_CONFIGW_*, DWORD, LPDWORD);
        BOOL StartServiceW(SC_HANDLE, DWORD, LPCWSTR*);
        BOOL CloseServiceHandle(SC_HANDLE);
        BOOL WaitNamedPipeW(LPCWSTR, DWORD);
        BOOL MoveFileExW(LPCWSTR, LPCWSTR, DWORD);
    }

    private enum DWORD MOVEFILE_REPLACE_EXISTING_ = 0x1;
    private enum DWORD MOVEFILE_WRITE_THROUGH_ = 0x8;

    private alias SC_HANDLE = HANDLE;
}

string sshDir() @trusted
{
    version (Windows)
    {
        auto home = environment.get("USERPROFILE", environment.get("HOME", "."));
        return buildPath(home, ".ssh");
    }
    else
    {
        return buildPath(environment.get("HOME", "."), ".ssh");
    }
}

string sshConfigPath() @trusted
{
    return buildPath(sshDir(), "config");
}

string resolveSshPath(string raw) @trusted
{
    auto p = raw.strip;
    if (p.length >= 2 && p[0] == '"' && p[$ - 1] == '"')
        p = p[1 .. $ - 1];
    if (p.startsWith("~/") || p.startsWith("~\\"))
    {
        version (Windows)
            auto home = environment.get("USERPROFILE", environment.get("HOME", "."));
        else
            auto home = environment.get("HOME", ".");
        return buildPath(home, p[2 .. $]);
    }
    return p;
}

private string runHidden(string[] argv, out int exitCode, string[string] extraEnv = null) @trusted
{
    try
    {
        auto r = execute(argv, extraEnv, Config.suppressConsole);
        exitCode = r.status;
        return r.output;
    }
    catch (Exception ex)
    {
        exitCode = -1;
        return ex.msg;
    }
}

struct AgentProbe
{
    bool agentRunning;
    bool pipeReachable;
    string serviceState = "unknown";
    string startType = "n/a";
    string agentPath;
    string socketPath;
}

AgentProbe probeSshAgent() @trusted
{
    AgentProbe p;
    version (Windows)
    {
        p.socketPath = `\\.\pipe\openssh-ssh-agent`;
        p.agentPath = `C:\Windows\System32\OpenSSH\ssh-agent.exe`;
        if (!exists(p.agentPath))
            p.agentPath = "ssh-agent.exe";

        // Fast native SCM query (zero child process spawn).
        auto scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT_);
        if (scm !is null)
        {
            scope (exit) CloseServiceHandle(scm);
            auto svc = OpenServiceW(scm, "ssh-agent"w.ptr, SERVICE_QUERY_STATUS_ | SERVICE_QUERY_CONFIG_);
            if (svc !is null)
            {
                scope (exit) CloseServiceHandle(svc);
                SERVICE_STATUS_ st;
                if (QueryServiceStatus(svc, &st))
                {
                    if (st.dwCurrentState == SERVICE_RUNNING_)
                    {
                        p.serviceState = "running";
                        p.agentRunning = true;
                    }
                    else if (st.dwCurrentState == SERVICE_STOPPED_)
                        p.serviceState = "stopped";
                    else
                        p.serviceState = "transitioning";
                }
                DWORD needed = 0;
                QueryServiceConfigW(svc, null, 0, &needed);
                if (needed > 0 && needed < 16384)
                {
                    auto buf = new ubyte[](needed);
                    auto cfg = cast(QUERY_SERVICE_CONFIGW_*) buf.ptr;
                    if (QueryServiceConfigW(svc, cfg, needed, &needed))
                    {
                        switch (cfg.dwStartType)
                        {
                        case SERVICE_AUTO_START_: p.startType = "auto"; break;
                        case SERVICE_DEMAND_START_: p.startType = "manual"; break;
                        case SERVICE_DISABLED_: p.startType = "disabled"; break;
                        default: p.startType = "other"; break;
                        }
                    }
                }
            }
            else
            {
                p.serviceState = "missing";
            }
        }

        // Check named pipe reachability (also true if user runs Git/1Password/KeePassXC agent).
        p.pipeReachable = WaitNamedPipeW(`\\.\pipe\openssh-ssh-agent`w.ptr, 20) != 0;
        if (!p.pipeReachable)
        {
            auto sockEnv = environment.get("SSH_AUTH_SOCK", "");
            if (sockEnv.length)
            {
                p.socketPath = sockEnv;
                p.pipeReachable = true;
                p.agentRunning = true;
            }
        }
        if (p.pipeReachable)
            p.agentRunning = true;
    }
    else
    {
        auto sock = environment.get("SSH_AUTH_SOCK", "");
        p.socketPath = sock;
        p.serviceState = "unix";
        p.agentPath = "ssh-agent";
        if (sock.length && exists(sock))
        {
            p.pipeReachable = true;
            p.agentRunning = true;
        }
    }
    return p;
}

/// Parse `ssh-add -l` lines like:
///   256 SHA256:abc... ryan-personal (ED25519)
KeyEntry[] parseSshAddList(string output) @safe pure
{
    KeyEntry[] entries;
    foreach (rawLine; output.lineSplitter)
    {
        auto line = rawLine.strip;
        if (!line.length)
            continue;
        auto low = line.toLower;
        if (low.canFind("no identities") || low.canFind("could not open") || low.canFind("error connecting"))
            continue;

        // First token: bit length
        auto sp1 = line.indexOf(' ');
        if (sp1 <= 0)
            continue;
        int bits = 0;
        try { bits = line[0 .. sp1].to!int; } catch (Exception) { continue; }
        auto rest = line[sp1 + 1 .. $].strip;

        // Second token: fingerprint
        auto sp2 = rest.indexOf(' ');
        if (sp2 <= 0)
            continue;
        auto fp = rest[0 .. sp2].strip;
        rest = rest[sp2 + 1 .. $].strip;

        // Trailing "(ALG)"
        string alg = "UNKNOWN";
        string comment = rest;
        if (rest.length >= 3 && rest[$ - 1] == ')')
        {
            auto lp = rest.lastIndexOf('(');
            if (lp >= 0)
            {
                alg = rest[lp + 1 .. $ - 1].strip.toUpper;
                comment = rest[0 .. lp].strip;
            }
        }

        KeyEntry e;
        e.algorithm = alg;
        e.bits = bits;
        e.fingerprint = fp;
        e.comment = comment;
        e.loadedInAgent = true;
        e.source = "agent";
        entries ~= e;
    }
    return entries;
}

KeyEntry[] listLoadedKeys(out bool agentResponsive) @trusted
{
    int code = 0;
    auto outStr = runHidden(["ssh-add", "-l"], code);
    if (code == 0)
    {
        agentResponsive = true;
        return parseSshAddList(outStr);
    }
    if (code == 1 && outStr.toLower.canFind("no identities"))
    {
        agentResponsive = true;
        return null;
    }
    agentResponsive = false;
    return null;
}

/// Inspect a single key file via its `.pub` file and `ssh-keygen -lf` (never reads private key).
bool inspectKeyFile(string privPath, string sourceTag, out KeyEntry entry) @trusted
{
    auto resolved = resolveSshPath(privPath);
    string pubPath = resolved.endsWith(".pub") ? resolved : (resolved ~ ".pub");
    string target = exists(pubPath) ? pubPath : resolved;
    if (!exists(target) || !isFile(target))
        return false;

    entry = KeyEntry.init;
    entry.filePath = resolved.endsWith(".pub") ? resolved[0 .. $ - 4] : resolved;
    entry.pubKeyPath = exists(pubPath) ? pubPath : "";
    entry.source = sourceTag;

    // Only invoke ssh-keygen on the public key so we never prompt for a passphrase.
    if (exists(pubPath))
    {
        int code = 0;
        auto outStr = runHidden(["ssh-keygen", "-lf", pubPath], code);
        if (code == 0)
        {
            auto parsed = parseSshAddList(outStr);
            if (parsed.length)
            {
                entry.algorithm = parsed[0].algorithm;
                entry.bits = parsed[0].bits;
                entry.fingerprint = parsed[0].fingerprint;
                entry.comment = parsed[0].comment;
                entry.source = sourceTag;
                entry.loadedInAgent = false;
                return true;
            }
        }
    }
    entry.comment = baseName(entry.filePath);
    entry.algorithm = "KEY";
    return true;
}

private bool isExcludedSshDirFile(string name) @safe pure
{
    auto low = name.toLower;
    return low == "config" || low == "known_hosts" || low == "known_hosts2" || low == "known_hosts.old"
        || low == "authorized_keys" || low == "authorized_keys2"
        || low == "environment" || low == "rc"
        || low.endsWith(".pub") || low.endsWith(".bak") || low.endsWith(".tmp") || low.endsWith(".old");
}

KeyEntry[] discoverKeys(const HostEntry[] hosts, const KeyEntry[] loaded) @trusted
{
    KeyEntry[] result;
    bool[string] seenPath;
    bool[string] loadedFp;
    foreach (ref lk; loaded)
        if (lk.fingerprint.length)
            loadedFp[lk.fingerprint] = true;

    void addCandidate(string rawPath, string sourceTag)
    {
        auto norm = resolveSshPath(rawPath).replace("\\", "/").toLower;
        if (!norm.length || (norm in seenPath) !is null)
            return;
        KeyEntry ke;
        if (!inspectKeyFile(rawPath, sourceTag, ke))
            return;
        seenPath[norm] = true;
        if (ke.fingerprint.length && (ke.fingerprint in loadedFp) !is null)
            ke.loadedInAgent = true;
        result ~= ke;
    }

    foreach (ref h; hosts)
        if (h.identityFile.length)
            addCandidate(h.identityFile, "ssh-config");

    auto dir = sshDir();
    if (exists(dir) && isDir(dir))
    {
        try
        {
            foreach (de; dirEntries(dir, SpanMode.shallow))
            {
                if (!de.isFile)
                    continue;
                auto bn = baseName(de.name);
                if (isExcludedSshDirFile(bn))
                    continue;
                addCandidate(de.name, "ssh-dir");
            }
        }
        catch (Exception) {}
    }

    return result;
}

/// Parse `~/.ssh/config` into structured HostEntry blocks (preserving unknown directives).
HostEntry[] parseSshConfigText(string text) @safe
{
    HostEntry[] hosts;
    HostEntry current;
    bool inHost = false;
    string[] extras;

    void flush()
    {
        if (!inHost)
            return;
        current.extraLines = extras.join("\n");
        hosts ~= current;
        current = HostEntry.init;
        extras = null;
        inHost = false;
    }

    foreach (rawLine; text.lineSplitter)
    {
        auto trimmed = rawLine.strip;
        if (!trimmed.length || trimmed.startsWith("#"))
        {
            if (inHost && trimmed.length)
                extras ~= rawLine;
            continue;
        }
        // Split directive key and value (whitespace or '=').
        size_t sep = 0;
        while (sep < trimmed.length && trimmed[sep] != ' ' && trimmed[sep] != '\t' && trimmed[sep] != '=')
            sep++;
        if (sep == 0 || sep >= trimmed.length)
        {
            if (inHost)
                extras ~= rawLine;
            continue;
        }
        auto key = trimmed[0 .. sep].toLower;
        auto val = trimmed[sep .. $].strip;
        if (val.startsWith("="))
            val = val[1 .. $].strip;

        if (key == "host")
        {
            flush();
            inHost = true;
            current.hostAlias = val;
            current.port = 22;
        }
        else if (inHost)
        {
            switch (key)
            {
            case "hostname":
                current.hostName = val;
                break;
            case "user":
                current.user = val;
                break;
            case "port":
                try { current.port = val.to!int; } catch (Exception) { extras ~= rawLine; }
                break;
            case "identityfile":
                current.identityFile = val;
                break;
            case "identitiesonly":
                current.identitiesOnly = (val.toLower == "yes" || val.toLower == "true");
                break;
            default:
                extras ~= rawLine;
                break;
            }
        }
    }
    flush();
    return hosts;
}

private string sanitizeSshField(string s) @safe pure
{
    return s.replace("\r", "").replace("\n", "").strip;
}

string formatSshConfig(const HostEntry[] hosts) @safe
{
    auto app = appender!string();
    foreach (i, ref h; hosts)
    {
        if (i > 0)
            app ~= "\n";
        app ~= "Host " ~ sanitizeSshField(h.hostAlias) ~ "\n";
        if (sanitizeSshField(h.hostName).length)
            app ~= "    HostName " ~ sanitizeSshField(h.hostName) ~ "\n";
        if (sanitizeSshField(h.user).length)
            app ~= "    User " ~ sanitizeSshField(h.user) ~ "\n";
        if (h.port > 0 && h.port != 22)
            app ~= "    Port " ~ h.port.to!string ~ "\n";
        if (sanitizeSshField(h.identityFile).length)
        {
            auto idf = sanitizeSshField(h.identityFile);
            if (idf.canFind(" ") && !(idf.startsWith("\"") && idf[$ - 1] == '"'))
                idf = "\"" ~ idf ~ "\"";
            app ~= "    IdentityFile " ~ idf ~ "\n";
        }
        if (h.identitiesOnly)
            app ~= "    IdentitiesOnly yes\n";
        if (h.extraLines.length)
        {
            foreach (el; h.extraLines.lineSplitter)
            {
                auto clean = sanitizeSshField(el);
                if (clean.length)
                    app ~= "    " ~ clean ~ "\n";
            }
        }
    }
    return app.data;
}

HostEntry[] loadSshHosts(string path = "") @trusted
{
    auto target = path.length ? path : sshConfigPath();
    if (!exists(target))
        return null;
    try
        return parseSshConfigText(readText(target));
    catch (Exception)
        return null;
}

ActionResp saveSshHostsAtomic(const HostEntry[] hosts, string path = "") @trusted
{
    import std.process : thisProcessID;
    auto target = path.length ? path : sshConfigPath();
    auto tmp = format("%s.keyward.%d.%d.tmp", target, thisProcessID, Clock.currTime.toUnixTime);
    try
    {
        auto parent = dirName(target);
        if (!exists(parent))
            mkdirRecurse(parent);
        auto payload = formatSshConfig(hosts);
        version (Posix)
        {
            import core.sys.posix.fcntl : open, O_CREAT, O_EXCL, O_WRONLY;
            import core.sys.posix.unistd : close, posixWrite = write;
            import std.conv : octal;
            import std.string : toStringz;
            int fd = open(tmp.toStringz, O_WRONLY | O_CREAT | O_EXCL, octal!"600");
            if (fd < 0)
                return ActionResp(false, "Failed creating temp file for SSH config.", 1);
            scope (exit) close(fd);
            auto written = posixWrite(fd, payload.ptr, payload.length);
            if (written != cast(ptrdiff_t) payload.length)
            {
                remove(tmp);
                return ActionResp(false, "Incomplete write to temp SSH config.", 1);
            }
            rename(tmp, target);
        }
        else
        {
            write(tmp, payload);
            if (!MoveFileExW(tmp.toUTF16z, target.toUTF16z, MOVEFILE_REPLACE_EXISTING_ | MOVEFILE_WRITE_THROUGH_))
            {
                auto err = GetLastError();
                if (exists(tmp)) remove(tmp);
                return ActionResp(false, format("Atomic replace failed (Win32 error %d).", err), 1);
            }
        }
        return ActionResp(true, "Saved " ~ hosts.length.to!string ~ " host(s) to " ~ target, 0);
    }
    catch (Exception ex)
    {
        try { if (exists(tmp)) remove(tmp); } catch (Exception) {}
        return ActionResp(false, "Failed saving SSH config: " ~ ex.msg, 1);
    }
}

ActionResp upsertSshHost(const ref HostEntry entry, string originalAlias = "", string path = "") @trusted
{
    if (!entry.hostAlias.strip.length)
        return ActionResp(false, "Host alias is required.", 2);
    auto hosts = loadSshHosts(path);
    auto matchKey = originalAlias.strip.length ? originalAlias.strip : entry.hostAlias.strip;
    bool replaced;
    foreach (ref h; hosts)
    {
        if (h.hostAlias == matchKey)
        {
            h = entry;
            replaced = true;
            break;
        }
    }
    if (!replaced)
        hosts ~= entry;
    auto res = saveSshHostsAtomic(hosts, path);
    if (res.ok)
        res.message = (replaced ? "Updated host " : "Added host ") ~ entry.hostAlias.strip;
    return res;
}

ActionResp deleteSshHost(string aliasName, string path = "") @trusted
{
    auto hosts = loadSshHosts(path);
    HostEntry[] kept;
    bool removed;
    foreach (ref h; hosts)
    {
        if (h.hostAlias == aliasName.strip)
            removed = true;
        else
            kept ~= h;
    }
    if (!removed)
        return ActionResp(false, "Host not found: " ~ aliasName, 1);
    auto res = saveSshHostsAtomic(kept, path);
    if (res.ok)
        res.message = "Deleted host " ~ aliasName;
    return res;
}

TestHostResp testSshHost(string aliasName) @trusted
{
    TestHostResp r;
    r.hostAlias = aliasName;
    if (!aliasName.strip.length)
    {
        r.message = "Host alias is required.";
        return r;
    }
    auto firstToken = aliasName.strip.split(" ")[0];
    if (firstToken.startsWith("-"))
    {
        r.message = "Host alias cannot start with '-'.";
        return r;
    }
    int code = 0;
    auto outStr = runHidden(["ssh", "-G", "--", firstToken], code);
    if (code != 0)
    {
        r.message = "ssh -G failed: " ~ outStr.strip;
        return r;
    }
    r.resolvedPort = 22;
    foreach (line; outStr.lineSplitter)
    {
        auto sp = line.indexOf(' ');
        if (sp <= 0) continue;
        auto k = line[0 .. sp].toLower;
        auto v = line[sp + 1 .. $].strip;
        if (k == "hostname") r.resolvedHost = v;
        else if (k == "user") r.resolvedUser = v;
        else if (k == "port") { try { r.resolvedPort = v.to!int; } catch (Exception) {} }
        else if (k == "identityfile" && !r.identityFile.length) r.identityFile = v;
    }
    if (!r.resolvedHost.length || r.resolvedHost == "*")
    {
        r.message = "Cannot TCP-probe wildcard host pattern.";
        return r;
    }

    auto t0 = MonoTime.currTime;
    try
    {
        auto addrs = getAddress(r.resolvedHost, cast(ushort) r.resolvedPort);
        if (!addrs.length)
        {
            r.message = "DNS resolution returned no addresses.";
            return r;
        }
        auto sock = new Socket(addrs[0].addressFamily, SocketType.STREAM, ProtocolType.TCP);
        scope (exit) sock.close();
        sock.connect(addrs[0]);
        r.tcpLatencyMs = (MonoTime.currTime - t0).total!"msecs";
        r.ok = true;
        r.message = format("TCP reachable at %s:%d (%d ms)", r.resolvedHost, r.resolvedPort, r.tcpLatencyMs);
    }
    catch (Exception ex)
    {
        r.tcpLatencyMs = (MonoTime.currTime - t0).total!"msecs";
        r.message = format("TCP connect failed (%s:%d): %s", r.resolvedHost, r.resolvedPort, ex.msg);
    }
    return r;
}

ActionResp addKeyToAgent(string filePath, int lifetimeSec = 0) @trusted
{
    auto resolved = resolveSshPath(filePath);
    if (!exists(resolved))
        return ActionResp(false, "Key file not found: " ~ resolved, 1);
    string[] argv = ["ssh-add"];
    if (lifetimeSec > 0)
        argv ~= ["-t", lifetimeSec.to!string];
    argv ~= ["--", resolved];
    int code = 0;
    auto outStr = runHidden(argv, code, ["SSH_ASKPASS_REQUIRE": "never"]);
    if (code == 0)
        return ActionResp(true, "Loaded key: " ~ baseName(resolved), 0);
    return ActionResp(false, outStr.strip.length ? outStr.strip : "Failed loading key (may require passphrase in terminal).", code);
}

ActionResp removeKeyFromAgent(string filePathOrPub) @trusted
{
    auto resolved = resolveSshPath(filePathOrPub);
    int code = 0;
    auto outStr = runHidden(["ssh-add", "-d", "--", resolved], code);
    if (code == 0)
        return ActionResp(true, "Removed key: " ~ baseName(resolved), 0);
    return ActionResp(false, outStr.strip.length ? outStr.strip : "Failed removing key.", code);
}

ActionResp removeAllKeysFromAgent() @trusted
{
    int code = 0;
    auto outStr = runHidden(["ssh-add", "-D"], code);
    return ActionResp(code == 0, code == 0 ? "Removed all keys from ssh-agent." : outStr.strip, code);
}

ActionResp generateEd25519Key(string keyName, string comment) @trusted
{
    auto clean = keyName.strip.replace("/", "").replace("\\", "").replace("..", "").replace(":", "");
    if (!clean.length || clean.startsWith("-"))
        return ActionResp(false, "Valid key filename is required (cannot start with '-').", 2);
    foreach (char c; clean)
        if (cast(ubyte) c < 0x20 || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            return ActionResp(false, "Key filename contains invalid characters.", 2);
    auto upper = clean.toUpper;
    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL"
        || (upper.length == 4 && (upper.startsWith("COM") || upper.startsWith("LPT")) && upper[3] >= '1' && upper[3] <= '9'))
        return ActionResp(false, "Key filename cannot be a reserved Windows device name.", 2);
    auto dir = sshDir();
    if (!exists(dir))
        mkdirRecurse(dir);
    auto target = buildPath(dir, clean);
    if (exists(target))
        return ActionResp(false, "Key already exists: " ~ target, 1);
    int code = 0;
    auto outStr = runHidden(["ssh-keygen", "-t", "ed25519", "-C", comment.strip, "-f", target, "-N", ""], code);
    if (code == 0)
        return ActionResp(true, "Generated unencrypted Ed25519 key at " ~ target ~ " (add passphrase with `ssh-keygen -p -f <key>` if needed).", 0);
    return ActionResp(false, outStr.strip.length ? outStr.strip : "ssh-keygen failed.", code);
}

ActionResp startSshAgentService() @trusted
{
    version (Windows)
    {
        auto scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT_);
        if (scm !is null)
        {
            scope (exit) CloseServiceHandle(scm);
            auto svc = OpenServiceW(scm, "ssh-agent"w.ptr, SERVICE_START_ | SERVICE_QUERY_STATUS_);
            if (svc !is null)
            {
                scope (exit) CloseServiceHandle(svc);
                SERVICE_STATUS_ st;
                if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING_)
                    return ActionResp(true, "ssh-agent service is already running.", 0);
                if (StartServiceW(svc, 0, null))
                    return ActionResp(true, "Started ssh-agent Windows service.", 0);
                auto err = GetLastError();
                if (err == ERROR_ACCESS_DENIED)
                    return ActionResp(false, "Administrator permission required to start ssh-agent service (or set StartupType Automatic).", cast(int) err);
            }
        }
        int code = 0;
        auto outStr = runHidden(["sc.exe", "start", "ssh-agent"], code);
        if (code == 0)
            return ActionResp(true, "Started ssh-agent service.", 0);
        return ActionResp(false, outStr.strip.length ? outStr.strip : "Could not start ssh-agent service.", code);
    }
    else
    {
        return ActionResp(false, "On Unix, start ssh-agent in your login session (`eval \"$(ssh-agent -s)\"`).", 1);
    }
}

StatusResp collectLiveStatus(string daemonVersion, long daemonPid, long daemonStartedAt,
    int defaultTtlSec, string ipcEndpoint, int shellPingCount) @trusted
{
    auto probe = probeSshAgent();
    bool responsive = false;
    auto loaded = listLoadedKeys(responsive);
    auto hosts = loadSshHosts();
    auto discovered = discoverKeys(hosts, loaded);

    StatusResp s;
    s.agentRunning = probe.agentRunning || responsive;
    s.pipeReachable = probe.pipeReachable || responsive;
    s.serviceState = probe.serviceState;
    s.startType = probe.startType;
    s.agentPath = probe.agentPath;
    s.socketPath = probe.socketPath;
    s.loadedKeyCount = cast(int) loaded.length;
    s.discoveredKeyCount = cast(int) discovered.length;
    s.hostCount = cast(int) hosts.length;
    s.checkedAtUnix = Clock.currTime.toUnixTime;
    s.daemonVersion = daemonVersion;
    s.daemonPid = daemonPid;
    s.daemonStartedAtUnix = daemonStartedAt;
    s.notificationTtlSec = defaultTtlSec;
    s.ipcEndpoint = ipcEndpoint;
    s.shellPingCount = shellPingCount;

    if (!s.agentRunning)
    {
        s.healthLevel = "error";
        s.headline = "ssh-agent is not running";
        s.detail = format("Service: %s (%s). Start ssh-agent or open Keyward to fix.", s.serviceState, s.startType);
    }
    else if (s.loadedKeyCount == 0)
    {
        s.healthLevel = "warn";
        s.headline = "ssh-agent running with 0 keys loaded";
        s.detail = format("%d discovered key(s) ready to load in Keyward.", s.discoveredKeyCount);
    }
    else
    {
        s.healthLevel = "ok";
        s.headline = format("ssh-agent healthy (%d key%s loaded)", s.loadedKeyCount, s.loadedKeyCount == 1 ? "" : "s");
        s.detail = format("%d host(s) in ~/.ssh/config · pipe %s", s.hostCount, s.socketPath);
    }
    return s;
}

unittest
{
    auto keys = parseSshAddList("256 SHA256:PqDLTkJh/Oac5aCx6Z2v/hIWp0pBaOkmKEgmTtyqULA ryan-personal (ED25519)\n");
    assert(keys.length == 1);
    assert(keys[0].bits == 256);
    assert(keys[0].algorithm == "ED25519");
    assert(keys[0].comment == "ryan-personal");
    assert(keys[0].fingerprint.startsWith("SHA256:"));

    auto cfg = "Host *\n    IdentityFile \"Z:/code/.ssh/ryan-personal\"\n    IdentitiesOnly yes\n\nHost logerrit gerrit.libreoffice.org\n    HostName gerrit.libreoffice.org\n    User AMDphreak\n    Port 29418\n";
    auto hosts = parseSshConfigText(cfg);
    assert(hosts.length == 2);
    assert(hosts[0].identitiesOnly == true);
    assert(hosts[1].port == 29418);
    assert(hosts[1].user == "AMDphreak");
    auto roundTrip = parseSshConfigText(formatSshConfig(hosts));
    assert(roundTrip.length == 2);
    assert(roundTrip[1].port == 29418);
}
