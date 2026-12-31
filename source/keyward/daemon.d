/// Background SSH agent monitor daemon (`keywardd`) serving typed `protorpc` IPC.
module keyward.daemon;

import core.sync.mutex : Mutex;
import core.thread : Thread;
import core.time : msecs;
import std.datetime : Clock;
import std.file : exists, thisExePath;
import std.path : buildPath, dirName;
import std.process : thisProcessID;

import protorpc.envelope : RpcDispatcher, RpcResult, StatusCode;
import protorpc.router : registerProto;
import protorpc.transport : registerMemEndpoint, unregisterMemEndpoint;

import keyward.config;
import keyward.notify;
import keyward.proto;
import keyward.ssh_backend;
import keyward.versioninfo;

final class KeywardDaemon
{
    private KeywardConfig cfg;
    private NotificationManager notifier;
    private RpcDispatcher dispatcher_;
    private Mutex stateMu;
    private StatusResp cachedStatus;
    private string lastHealthLevel;
    private int lastLoadedKeys = -1;
    private long startedAtUnix;
    private int shellPingCount;
    private shared bool stopRequested;
    private Thread monitorThread;

    this(KeywardConfig cfg) @trusted
    {
        this.cfg = cfg;
        this.notifier = new NotificationManager(cfg.notificationTtlSec, cfg.notificationCooldownSec);
        this.stateMu = new Mutex();
        this.startedAtUnix = Clock.currTime.toUnixTime;
        this.dispatcher_ = new RpcDispatcher();
        wireHandlers();
    }

    RpcDispatcher dispatcher() @safe pure nothrow { return dispatcher_; }
    bool shouldStop() const @safe @nogc pure nothrow { return stopRequested; }
    void requestStop() @safe @nogc pure nothrow { stopRequested = true; }

    private void refreshInternal(bool emitTransitionToast = false) @trusted
    {
        int pings;
        synchronized (stateMu) pings = shellPingCount;
        auto fresh = collectLiveStatus(keywardVersion, thisProcessID, startedAtUnix,
            cfg.notificationTtlSec, cfg.ipcEndpoint, pings);

        bool notifyNow = false;
        string nTitle, nBody, nLevel;
        synchronized (stateMu)
        {
            if (emitTransitionToast && lastHealthLevel.length)
            {
                if (fresh.healthLevel != lastHealthLevel || (lastLoadedKeys >= 0 && fresh.loadedKeyCount != lastLoadedKeys))
                {
                    notifyNow = true;
                    nTitle = "Keyward: SSH Agent Update";
                    nBody = fresh.headline;
                    nLevel = fresh.healthLevel;
                }
            }
            cachedStatus = fresh;
            lastHealthLevel = fresh.healthLevel;
            lastLoadedKeys = fresh.loadedKeyCount;
        }
        if (notifyNow)
            notifier.dispatch(nTitle, nBody, nLevel, cfg.notificationTtlSec, false, false, false, "health:" ~ nLevel);
    }

    StatusResp currentStatus(bool forceRefresh = false) @trusted
    {
        bool needRefresh = forceRefresh;
        synchronized (stateMu)
            if (cachedStatus.checkedAtUnix == 0)
                needRefresh = true;
        if (needRefresh)
            refreshInternal(false);
        synchronized (stateMu)
        {
            cachedStatus.shellPingCount = shellPingCount;
            return cachedStatus;
        }
    }

    NotifyRecord handleShellPing(const ref ShellPingReq req) @trusted
    {
        synchronized (stateMu)
            shellPingCount++;
        auto st = currentStatus(true);
        const ttl = req.ttlSec > 0 ? req.ttlSec : cfg.notificationTtlSec;
        const bool isIssue = st.healthLevel != "ok";
        if (isIssue || req.notifyIfHealthy || cfg.notifyOnHealthyShellStart)
        {
            auto title = isIssue ? "Keyward: Attention Needed" : "Keyward: SSH Agent Ready";
            auto body = st.headline;
            return notifier.dispatch(title, body, st.healthLevel, ttl, false, req.dryRun, false, "health:" ~ st.healthLevel);
        }
        NotifyRecord silent;
        silent.title = "SSH Agent OK";
        silent.body = st.headline;
        silent.level = "ok";
        silent.ttlSec = ttl;
        silent.suppressed = true;
        silent.note = "Healthy shell start (silent; enable alerts in Keyward to notify when healthy).";
        return silent;
    }

    private void wireHandlers() @trusted
    {
        registerProto!(EmptyReq, StatusResp)(dispatcher_, Method.getStatus,
            (const ref EmptyReq, out StatusResp resp) @trusted {
                resp = currentStatus(false);
                return RpcResult.ok();
            });

        registerProto!(EmptyReq, StatusResp)(dispatcher_, Method.refreshStatus,
            (const ref EmptyReq, out StatusResp resp) @trusted {
                resp = currentStatus(true);
                return RpcResult.ok();
            });

        registerProto!(EmptyReq, ListKeysResp)(dispatcher_, Method.listKeys,
            (const ref EmptyReq, out ListKeysResp resp) @trusted {
                bool responsive = false;
                auto loaded = listLoadedKeys(responsive);
                auto hosts = loadSshHosts();
                auto discovered = discoverKeys(hosts, loaded);
                resp.loadedKeys = loaded;
                resp.discoveredKeys = discovered;
                return RpcResult.ok();
            });

        registerProto!(AddKeyReq, ActionResp)(dispatcher_, Method.addKey,
            (const ref AddKeyReq req, out ActionResp resp) @trusted {
                resp = addKeyToAgent(req.filePath, req.lifetimeSec);
                refreshInternal(false);
                return RpcResult.ok();
            });

        registerProto!(RemoveKeyReq, ActionResp)(dispatcher_, Method.removeKey,
            (const ref RemoveKeyReq req, out ActionResp resp) @trusted {
                resp = removeKeyFromAgent(req.filePathOrPub);
                refreshInternal(false);
                return RpcResult.ok();
            });

        registerProto!(EmptyReq, ActionResp)(dispatcher_, Method.removeAllKeys,
            (const ref EmptyReq, out ActionResp resp) @trusted {
                resp = removeAllKeysFromAgent();
                refreshInternal(false);
                return RpcResult.ok();
            });

        registerProto!(EmptyReq, ListHostsResp)(dispatcher_, Method.listHosts,
            (const ref EmptyReq, out ListHostsResp resp) @trusted {
                resp.configPath = sshConfigPath();
                resp.hosts = loadSshHosts();
                return RpcResult.ok();
            });

        registerProto!(UpsertHostReq, ActionResp)(dispatcher_, Method.upsertHost,
            (const ref UpsertHostReq req, out ActionResp resp) @trusted {
                resp = upsertSshHost(req.host, req.originalAlias);
                refreshInternal(false);
                return RpcResult.ok();
            });

        registerProto!(DeleteHostReq, ActionResp)(dispatcher_, Method.deleteHost,
            (const ref DeleteHostReq req, out ActionResp resp) @trusted {
                resp = deleteSshHost(req.hostAlias);
                refreshInternal(false);
                return RpcResult.ok();
            });

        registerProto!(TestHostReq, TestHostResp)(dispatcher_, Method.testHost,
            (const ref TestHostReq req, out TestHostResp resp) @trusted {
                resp = testSshHost(req.hostAlias);
                return RpcResult.ok();
            });

        registerProto!(EmptyReq, ActionResp)(dispatcher_, Method.startAgent,
            (const ref EmptyReq, out ActionResp resp) @trusted {
                resp = startSshAgentService();
                refreshInternal(false);
                return RpcResult.ok();
            });

        registerProto!(NotifyReq, NotifyRecord)(dispatcher_, Method.notifyStatus,
            (const ref NotifyReq req, out NotifyRecord resp) @trusted {
                auto st = currentStatus(false);
                auto title = req.title.length ? req.title : "Keyward: SSH Agent";
                auto body = req.body.length ? req.body : st.headline;
                auto level = req.level.length ? req.level : st.healthLevel;
                resp = notifier.dispatch(title, body, level, req.ttlSec, req.force, req.dryRun, false);
                return RpcResult.ok();
            });

        registerProto!(ShellPingReq, NotifyRecord)(dispatcher_, Method.shellPing,
            (const ref ShellPingReq req, out NotifyRecord resp) @trusted {
                resp = handleShellPing(req);
                return RpcResult.ok();
            });

        registerProto!(EmptyReq, ListNotificationsResp)(dispatcher_, Method.listNotifications,
            (const ref EmptyReq, out ListNotificationsResp resp) @trusted {
                resp.records = notifier.listRecent();
                resp.defaultTtlSec = notifier.defaultTtlSec;
                resp.cooldownSec = notifier.cooldownSec;
                return RpcResult.ok();
            });

        registerProto!(EmptyReq, ActionResp)(dispatcher_, Method.shutdown,
            (const ref EmptyReq, out ActionResp resp) @trusted {
                stopRequested = true;
                resp = ActionResp(true, "Keyward daemon shutting down.", 0);
                return RpcResult.ok();
            });
    }

    void startMonitorLoop() @trusted
    {
        refreshInternal(false);
        monitorThread = new Thread({
            int elapsedMs = 0;
            const int pollMs = (cfg.pollIntervalSec >= 5 ? cfg.pollIntervalSec : 30) * 1000;
            while (!stopRequested)
            {
                Thread.sleep(250.msecs);
                elapsedMs += 250;
                if (elapsedMs >= pollMs)
                {
                    elapsedMs = 0;
                    // Re-read config so TTL/cooldown/poll edits take effect live.
                    auto nextCfg = loadConfig();
                    cfg = nextCfg;
                    notifier.defaultTtlSec = nextCfg.notificationTtlSec;
                    notifier.cooldownSec = nextCfg.notificationCooldownSec;
                    refreshInternal(true);
                }
            }
        });
        monitorThread.isDaemon = true;
        monitorThread.start();
    }

    void stopMonitorLoop() @trusted
    {
        stopRequested = true;
        if (monitorThread !is null)
        {
            try { monitorThread.join(false); } catch (Exception) {}
            monitorThread = null;
        }
    }
}

unittest
{
    import protorpc.router : callProto, connect;

    KeywardConfig cfg;
    cfg.ipcEndpoint = "mem://keyward-unit-test";
    auto d = new KeywardDaemon(cfg);
    registerMemEndpoint("keyward-unit-test", d.dispatcher);
    scope (exit) unregisterMemEndpoint("keyward-unit-test");

    auto tr = connect("mem://keyward-unit-test");
    scope (exit) tr.close();

    StatusResp st;
    EmptyReq empty;
    assert(callProto(tr, Method.getStatus, empty, st).isOk);
    assert(st.daemonVersion == keywardVersion);
    assert(st.notificationTtlSec == 600);

    NotifyRecord rec;
    auto ping = ShellPingReq("pwsh", 1234, true, 600, true);
    assert(callProto(tr, Method.shellPing, ping, rec).isOk);
    assert(rec.ttlSec == 600);

    ListNotificationsResp list;
    assert(callProto(tr, Method.listNotifications, empty, list).isOk);
    assert(list.records.length >= 1);
}
