/// Client RPC wrapper talking to `keywardd` via `protorpc` + daemon launcher + startup registry.
module keyward.client;

import core.thread : Thread;
import core.time : msecs;
import std.file : exists, isFile, thisExePath;
import std.path : buildPath, dirName;
import std.process : Config, environment, spawnProcess;

import protorpc.envelope : RpcResult;
import protorpc.router : callProto, connect;

import keyward.proto;
import keyward.versioninfo;

version (Windows)
{
    import core.sys.windows.windows;
    import std.utf : toUTF16, toUTF16z;

    pragma(lib, "advapi32");

    private enum HKEY HKEY_CURRENT_USER_ = cast(HKEY) 0x80000001;
    private enum DWORD KEY_SET_VALUE_ = 0x0002;
    private enum DWORD KEY_QUERY_VALUE_ = 0x0001;
    private enum DWORD REG_SZ_ = 1;
    private enum string runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`;

    extern (Windows) nothrow @nogc
    {
        LONG RegOpenKeyExW(HKEY, LPCWSTR, DWORD, DWORD, HKEY*);
        LONG RegSetValueExW(HKEY, LPCWSTR, DWORD, DWORD, const(BYTE)*, DWORD);
        LONG RegDeleteValueW(HKEY, LPCWSTR);
        LONG RegQueryValueExW(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
        LONG RegCloseKey(HKEY);
    }

    bool isDaemonStartupEnabled() @trusted
    {
        HKEY hk = null;
        if (RegOpenKeyExW(HKEY_CURRENT_USER_, runKeyPath.toUTF16z, 0, KEY_QUERY_VALUE_, &hk) != 0 || hk is null)
            return false;
        scope (exit) RegCloseKey(hk);
        DWORD sz = 0;
        return RegQueryValueExW(hk, startupRunValueName.toUTF16z, null, null, null, &sz) == 0 && sz > 0;
    }

    bool setDaemonStartupEnabled(bool enable, string daemonExe = "") @trusted
    {
        HKEY hk = null;
        if (RegOpenKeyExW(HKEY_CURRENT_USER_, runKeyPath.toUTF16z, 0, KEY_SET_VALUE_, &hk) != 0 || hk is null)
            return false;
        scope (exit) RegCloseKey(hk);
        if (!enable)
        {
            auto rc = RegDeleteValueW(hk, startupRunValueName.toUTF16z);
            return rc == 0 || rc == 2;
        }
        auto exe = daemonExe.length ? daemonExe : findDaemonExe();
        if (!exe.length)
            return false;
        auto val = `"` ~ exe ~ `" --daemon`;
        auto w = (val ~ "\0").toUTF16;
        return RegSetValueExW(hk, startupRunValueName.toUTF16z, 0, REG_SZ_,
            cast(const(BYTE)*) w.ptr, cast(DWORD)(w.length * wchar.sizeof)) == 0;
    }
}
else
{
    bool isDaemonStartupEnabled() @safe { return false; }
    bool setDaemonStartupEnabled(bool, string = "") @safe { return false; }
}

/// Locate the companion `keywardd` executable next to `keyward`, in Programs, or in shims.
string findDaemonExe() @trusted
{
    version (Windows)
        enum exeFile = "keywardd.exe";
    else
        enum exeFile = "keywardd";

    try
    {
        auto sibling = buildPath(dirName(thisExePath()), exeFile);
        if (exists(sibling) && isFile(sibling))
            return sibling;
    }
    catch (Exception) {}

    version (Windows)
    {
        auto localApp = environment.get("LOCALAPPDATA", "");
        if (localApp.length)
        {
            auto installed = buildPath(localApp, "Programs", "DevCentr", "Keyward", exeFile);
            if (exists(installed) && isFile(installed))
                return installed;
        }
        auto up = environment.get("USERPROFILE", "");
        if (up.length)
        {
            auto shim = buildPath(up, ".local", "bin", exeFile);
            if (exists(shim) && isFile(shim))
                return shim;
        }
    }
    return "";
}

bool launchDaemonDetached(string[] extraArgs = null) @trusted
{
    auto exe = findDaemonExe();
    if (!exe.length)
        return false;
    version (Windows)
    {
        import core.sys.windows.windows;
        import std.utf : toUTF16;
        // Build properly quoted Windows command line.
        string cmd = `"` ~ exe ~ `"`;
        foreach (a; extraArgs)
            cmd ~= ` "` ~ a ~ `"`;
        auto wcmd = (cmd ~ "\0").toUTF16.dup;
        STARTUPINFOW si;
        si.cb = STARTUPINFOW.sizeof;
        PROCESS_INFORMATION pi;
        // CRITICAL: bInheritHandles = FALSE so the detached daemon NEVER inherits
        // the caller's stdout/stderr pipe handles (prevents `keyward daemon start | ...` hangs).
        enum DWORD CREATE_NO_WINDOW_ = 0x08000000;
        enum DWORD CREATE_NEW_PROCESS_GROUP_ = 0x00000200;
        if (!CreateProcessW(null, wcmd.ptr, null, null, FALSE,
            CREATE_NO_WINDOW_ | CREATE_NEW_PROCESS_GROUP_, null, null, &si, &pi))
            return false;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }
    else
    {
        import std.stdio : File;
        string[] argv = [exe];
        foreach (a; extraArgs)
            argv ~= a;
        try
        {
            auto nulIn = File("/dev/null", "r");
            auto nulOut = File("/dev/null", "w");
            auto nulErr = File("/dev/null", "w");
            scope (exit) { nulIn.close(); nulOut.close(); nulErr.close(); }
            spawnProcess(argv, nulIn, nulOut, nulErr, null, Config.detached);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}

final class KeywardClient
{
    string endpoint;

    this(string endpoint = ipcDefaultEndpoint) @safe pure nothrow
    {
        this.endpoint = endpoint.length ? endpoint : ipcDefaultEndpoint;
    }

    private string effectiveEndpoint() const @trusted
    {
        version (Posix)
        {
            if (endpoint == ipcDefaultEndpoint)
            {
                auto rtDir = environment.get("XDG_RUNTIME_DIR", "");
                if (!rtDir.length)
                    rtDir = buildPath(environment.get("HOME", "/tmp"), ".local", "state", "devcentr", "keyward");
                return "unix://" ~ buildPath(rtDir, ipcPipeName ~ ".sock");
            }
        }
        return endpoint;
    }

    private RpcResult call(Req, Resp)(string method, const ref Req req, out Resp resp) @trusted
    {
        auto tr = connect(effectiveEndpoint());
        scope (exit) tr.close();
        return callProto!(Req, Resp)(tr, method, req, resp);
    }

    bool ping(out StatusResp st) @trusted
    {
        EmptyReq req;
        return call(Method.getStatus, req, st).isOk;
    }

    RpcResult getStatus(out StatusResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.getStatus, req, resp);
    }

    RpcResult refreshStatus(out StatusResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.refreshStatus, req, resp);
    }

    RpcResult listKeys(out ListKeysResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.listKeys, req, resp);
    }

    RpcResult addKey(string filePath, int lifetimeSec, out ActionResp resp) @trusted
    {
        auto req = AddKeyReq(filePath, lifetimeSec);
        return call(Method.addKey, req, resp);
    }

    RpcResult removeKey(string filePathOrPub, out ActionResp resp) @trusted
    {
        auto req = RemoveKeyReq(filePathOrPub);
        return call(Method.removeKey, req, resp);
    }

    RpcResult removeAllKeys(out ActionResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.removeAllKeys, req, resp);
    }

    RpcResult listHosts(out ListHostsResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.listHosts, req, resp);
    }

    RpcResult upsertHost(const ref HostEntry host, string originalAlias, out ActionResp resp) @trusted
    {
        auto req = UpsertHostReq(host, originalAlias);
        return call(Method.upsertHost, req, resp);
    }

    RpcResult deleteHost(string hostAlias, out ActionResp resp) @trusted
    {
        auto req = DeleteHostReq(hostAlias);
        return call(Method.deleteHost, req, resp);
    }

    RpcResult testHost(string hostAlias, out TestHostResp resp) @trusted
    {
        auto req = TestHostReq(hostAlias);
        return call(Method.testHost, req, resp);
    }

    RpcResult startAgent(out ActionResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.startAgent, req, resp);
    }

    RpcResult notifyStatus(string title, string body, string level, int ttlSec, bool force, bool dryRun, out NotifyRecord resp) @trusted
    {
        auto req = NotifyReq(title, body, level, ttlSec, force, dryRun);
        return call(Method.notifyStatus, req, resp);
    }

    RpcResult shellPing(string shellName, long clientPid, bool notifyIfHealthy, int ttlSec, bool dryRun, out NotifyRecord resp) @trusted
    {
        auto req = ShellPingReq(shellName, clientPid, notifyIfHealthy, ttlSec, dryRun);
        return call(Method.shellPing, req, resp);
    }

    RpcResult listNotifications(out ListNotificationsResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.listNotifications, req, resp);
    }

    RpcResult shutdown(out ActionResp resp) @trusted
    {
        EmptyReq req;
        return call(Method.shutdown, req, resp);
    }

    bool ensureDaemonRunning(int timeoutMs = 1500) @trusted
    {
        StatusResp dummy;
        if (ping(dummy))
            return true;
        if (!launchDaemonDetached())
            return false;
        int waited = 0;
        while (waited < timeoutMs)
        {
            Thread.sleep(50.msecs);
            waited += 50;
            if (ping(dummy))
                return true;
        }
        return false;
    }
}
