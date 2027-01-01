/// Headless background daemon entrypoint (`keywardd`).
/// Zero-console subsystem on Windows; single-instance mutex + `protorpc` Named Pipe / Unix Socket server.
module daemon_main;

import tgc.gcobj;

import core.thread : Thread;
import core.time : msecs;
import std.algorithm : startsWith;
import std.file : exists, thisExePath;
import std.path : buildPath, dirName;
import std.process : thisProcessID;
import std.stdio : stderr, writefln, writeln;

import protorpc.transport;

import keyward.client;
import keyward.config;
import keyward.console_attach : attachParentConsoleIfAny;
import keyward.daemon;
import keyward.notify : registerWindowsNotificationIdentity;
import keyward.proto;
import keyward.versioninfo;
import dui.cli_launch : CliLaunchSpec;
import dui.window.cli_launch_window : cliLaunchNoticeFlag, runCliWithLaunchWindow, runServiceWithLaunchWindow;

version (Windows)
{
    import core.sys.windows.windows;
    import std.utf : toUTF16z;

    private enum DWORD ERROR_ALREADY_EXISTS_ = 183;

    private HANDLE acquireSingleInstanceMutex(out bool alreadyRunning) @trusted
    {
        auto h = CreateMutexW(null, FALSE, daemonMutexName.toUTF16z);
        alreadyRunning = (h !is null && GetLastError() == ERROR_ALREADY_EXISTS_);
        return h;
    }
}

private bool hasArg(string[] args, string flag) @safe pure
{
    foreach (a; args)
        if (a == flag) return true;
    return false;
}

int main(string[] args)
{
    CliLaunchSpec spec;
    spec.toolName = "Keyward daemon";
    spec.designatedGuiTitle = "Keyward";
    if (args.length > 1 && args[1] == cliLaunchNoticeFlag)
        return runCliWithLaunchWindow(spec, () => 0);
    const bool versionOrHelp = hasArg(args, "--version") || hasArg(args, "-V")
        || hasArg(args, "--help") || hasArg(args, "-h");
    // A shell profile starts this with --on-shell-open. Leave that path alone.
    if (hasArg(args, "--on-shell-open"))
        return runKeywardDaemon(args);
    if (versionOrHelp)
        return runCliWithLaunchWindow(spec, () => runKeywardDaemon(args));
    return runServiceWithLaunchWindow(spec, () => runKeywardDaemon(args));
}

int runKeywardDaemon(string[] args)
{
    const bool onShellOpen = hasArg(args, "--on-shell-open");
    const bool notifyHealthy = hasArg(args, "--notify-healthy");
    const bool versionFlag = hasArg(args, "--version") || hasArg(args, "-V");
    const bool helpFlag = hasArg(args, "--help") || hasArg(args, "-h");

    if (versionFlag || helpFlag)
    {
        attachParentConsoleIfAny();
        if (versionFlag)
            writefln("%s %s (companion daemon for %s)", daemonName, keywardVersion, appName);
        else
            writeln("Usage: keywardd [--daemon] [--on-shell-open] [--notify-healthy] [--version]");
        return 0;
    }

    auto cfg = loadConfig();

    // Fast path: when invoked detached from a shell profile and daemon is already alive,
    // send a single ShellPing over local IPC and exit immediately.
    version (Windows)
    {
    bool alreadyRunning = false;
    auto mtx = acquireSingleInstanceMutex(alreadyRunning);
    if (mtx is null)
        return 1;
    if (alreadyRunning)
    {
        CloseHandle(mtx);
        if (onShellOpen)
        {
            auto cli = new KeywardClient(cfg.ipcEndpoint);
            NotifyRecord ignored;
            cli.shellPing("pwsh", thisProcessID, notifyHealthy, cfg.notificationTtlSec, false, ignored);
        }
        return 0;
    }
    scope (exit) CloseHandle(mtx);

        // Register AUMID + keyward:// click-to-open handler pointing to sibling keyward.exe.
        try
        {
            auto dir = dirName(thisExePath());
            auto guiExe = buildPath(dir, "keyward.exe");
            auto ico = buildPath(dir, "keyward.ico");
            registerWindowsNotificationIdentity(guiExe, ico);
        }
        catch (Exception) {}
    }
    else
    {
        if (onShellOpen)
        {
            auto cli = new KeywardClient(cfg.ipcEndpoint);
            StatusResp st;
            if (cli.ping(st))
            {
                NotifyRecord ignored;
                cli.shellPing("shell", thisProcessID, notifyHealthy, cfg.notificationTtlSec, false, ignored);
                return 0;
            }
        }
    }

    auto daemon = new KeywardDaemon(cfg);
    daemon.startMonitorLoop();
    scope (exit) daemon.stopMonitorLoop();

    if (onShellOpen)
    {
        auto req = ShellPingReq("pwsh", thisProcessID, notifyHealthy, cfg.notificationTtlSec, false);
        daemon.handleShellPing(req);
    }

    version (Windows)
    {
        auto server = new PipeServer(ipcPipeName, daemon.dispatcher);
        server.startBackground();
        scope (exit) server.stop();

        while (!daemon.shouldStop)
            Thread.sleep(200.msecs);
    }
    else version (Posix)
    {
        import std.process : environment;
        import std.file : mkdirRecurse;
        auto rtDir = environment.get("XDG_RUNTIME_DIR", "");
        if (!rtDir.length)
            rtDir = buildPath(environment.get("HOME", "/tmp"), ".local", "state", "devcentr", "keyward");
        if (!exists(rtDir)) mkdirRecurse(rtDir);
        auto sockPath = buildPath(rtDir, ipcPipeName ~ ".sock");
        auto server = new UnixServer(sockPath, daemon.dispatcher);
        server.startBackground();
        scope (exit) server.stop();

        while (!daemon.shouldStop)
            Thread.sleep(200.msecs);
    }

    return 0;
}
