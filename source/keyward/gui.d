/// Native DevCentr Dew/DUI desktop GUI, UiTestProbe anchors, headless `--self-test`,
/// and offscreen `--dump-shots` renderer for Keyward.
module keyward.gui;

import std.algorithm : max;
import std.conv : to;
import std.datetime : Clock;
import std.file : exists, mkdirRecurse, readText;
import std.format : format;
import std.path : buildPath;
import std.process : browse, thisProcessID;
import std.stdio : stderr, stdout, writefln;
import std.string : strip;

import app_essentials;
import dew;
import dew.inspect : auditLayout, LayoutIssueKind;
import devcentr.ui : AppThemeOverride, defaultDarkThemeId, defaultLightThemeId, DevCentrSidebarFooter,
    resolvePresetTokens, signalAppReadyFromArgs, ThemeSelectorCard, ThemeSelectorOptions, ThemeSyncClient;
import dui;
import dui.backdrop_settings : BackdropSettingsCard;
import dui.icons_lucide;
import dui.layout.stack : Card, SectionHeader, Separator;
import dui.navigation.deep_link : DeepLinkController, settingAnchor;
import dui.render_settings : RenderingSettingsCard;
import dui.settings_shell : SettingsCategorySpec, SettingsChromeActions, SettingsShell, SettingsShellState;
import dui.updates_diagnostics;
import dui.whats_new : toWhatsNewReleases, WhatsNewActions, WhatsNewCards;
import dui.window.backdrop : BackdropSettings;
import dui.window.frame_chrome : applyWindowBackdrop;
import protorpc.probe;

import keyward.client;
import keyward.config;
import keyward.proto;
import keyward.ssh_backend;
import keyward.ui_kit : beginKitBuild, ButtonWrap, fixIntrinsicSizes, LongCol, NavRow, ScrollArea_;
import keyward.versioninfo;

enum ColorRgba keywardCobalt = ColorRgba.rgb(14, 165, 233); // #0EA5E9

enum Screen : ubyte { overview, keys, hosts, notifications, settings }
enum SettingsTab : ubyte { appearance, daemon, updates, whatsNew }

/// Compile-time validated UI test probe anchors (`UiTestProbe` / `DewTestProbe`).
struct KeywardProbeHost
{
    @probeAnchor("nav.overview") enum navOverview = "nav.overview";
    @probeAnchor("nav.keys") enum navKeys = "nav.keys";
    @probeAnchor("nav.hosts") enum navHosts = "nav.hosts";
    @probeAnchor("nav.notifications") enum navNotifications = "nav.notifications";
    @probeAnchor("nav.settings") enum navSettings = "nav.settings";
    @probeAnchor("overview.refresh") enum overviewRefresh = "overview.refresh";
    @probeAnchor("overview.start_agent") enum overviewStartAgent = "overview.start_agent";
    @probeAnchor("overview.test_notify") enum overviewTestNotify = "overview.test_notify";
    @probeAnchor("keys.generate") enum keysGenerate = "keys.generate";
    @probeAnchor("hosts.save") enum hostsSave = "hosts.save";
    @probeAnchor("hosts.test") enum hostsTest = "hosts.test";
    @probeAnchor("notifications.send_test") enum notifySendTest = "notifications.send_test";

    UiSnapshot probeSnapshot() @safe
    {
        UiSnapshot snap;
        snap.appTitle = appName;
        snap.appVersion = keywardVersion;
        snap.themeMode = "dark";
        snap.root = UiNodeSnapshot(1, "VStack", "root", appName, UiRect(0, 0, 1120, 720), true, false, false, [
            UiNodeSnapshot(2, "NavRow", navOverview, "Overview", UiRect(10, 52, 200, 32), true, true, true),
            UiNodeSnapshot(3, "NavRow", navKeys, "Keys", UiRect(10, 88, 200, 32), true, false, false),
            UiNodeSnapshot(4, "NavRow", navHosts, "Hosts", UiRect(10, 124, 200, 32), true, false, false),
            UiNodeSnapshot(5, "NavRow", navNotifications, "Notifications", UiRect(10, 160, 200, 32), true, false, false),
            UiNodeSnapshot(6, "NavRow", navSettings, "Settings", UiRect(10, 676, 200, 32), true, false, false),
        ]);
        return snap;
    }

    UiCommandResult probeDispatch(const UiCommand cmd) @safe
    {
        return UiCommandResult(true, "dispatched:" ~ cmd.anchorId, 1);
    }

    mixin AssertTestableUi!KeywardProbeHost;
}

struct GuiState
{
    KeywardConfig cfg;
    string dataDir;
    KeywardClient client;

    Screen screen = Screen.overview;
    SettingsTab settingsTab = SettingsTab.appearance;

    bool daemonConnected;
    long ipcLatencyMs;
    StatusResp status;
    KeyEntry[] loadedKeys;
    KeyEntry[] discoveredKeys;
    HostEntry[] hosts;
    string sshCfgPath;
    NotifyRecord[] notifications;

    string selectedHostAlias;
    string statusNotice = "Ready";
    string hostTestOutput;

    State!string keyGenName = State!string("id_ed25519_keyward");
    State!string keyGenComment = State!string("");

    State!string hostAliasDraft = State!string("");
    State!string hostNameDraft = State!string("");
    State!string hostUserDraft = State!string("");
    State!string hostPortDraft = State!string("22");
    State!string hostIdentityDraft = State!string("");
    State!bool hostIdentitiesOnly = State!bool(true);
    string hostOriginalAlias;

    State!string ttlDraft = State!string("600");
    State!string cooldownDraft = State!string("300");
    State!string pollDraft = State!string("30");
    State!string endpointDraft = State!string(ipcDefaultEndpoint);
    State!bool notifyOnHealthy = State!bool(false);
    State!bool startWithOs = State!bool(false);
    State!bool showWhatsNewOnUpdate = State!bool(true);
    State!bool updAutoCheck = State!bool(true);
    State!bool updVerboseLogs = State!bool(false);
    State!int tick = State!int(0);

    WhatsNewRelease[] releases;
    bool isDark = true;
    void* hostHwnd;
    RenderPolicy renderPolicy;
    BackdropSettings backdropSettings;
    SettingsShellState settingsShell;
    AppEssentials essentials;
    DeepLinkController deepLink;
    ThemeSyncClient themeSync;
    void delegate() @trusted onHostInvalidate;
    void delegate() @trusted onHostWakePacer;
}

private void initThemeSync(ref GuiState st, DuiApp* appPtr = null, void delegate(bool) @trusted onThemeApplied = null) @trusted
{
    if (st.themeSync !is null) return;
    AppThemeOverride defOv;
    defOv.appId = appId;
    defOv.followGlobal = true;
    defOv.chroma = ChromaAccent(true, keywardCobalt, ChromaTarget.chromeOutline, 0.85f);
    auto sp = &st;
    st.themeSync = new ThemeSyncClient(appId, defOv,
        (ThemeTokens nextTokens, bool dark, long) @trusted {
            sp.isDark = dark;
            if (appPtr !is null)
            {
                const float lerpMs = appPtr.anims.reducedMotion ? 0f : sp.themeSync.lerpDurationMs;
                appPtr.theme.setTokens(nextTokens, dark ? ThemeMode.dark : ThemeMode.light, lerpMs);
                appPtr.dew.windowBackground = appPtr.theme.current.colors.windowBackground;
            }
            if (onThemeApplied !is null) onThemeApplied(dark);
            if (appPtr !is null) appPtr.requestRebuild();
            if (sp.onHostWakePacer !is null) sp.onHostWakePacer();
            if (sp.onHostInvalidate !is null) sp.onHostInvalidate();
        });
    if (appPtr !is null)
    {
        bool dark;
        auto initToks = st.themeSync.resolveCurrentTokens(dark);
        st.isDark = dark;
        appPtr.theme.setTokens(initToks, dark ? ThemeMode.dark : ThemeMode.light, 0f);
        appPtr.dew.windowBackground = initToks.colors.windowBackground;
    }
}

private void initEssentials(ref GuiState st) @trusted
{
    if (st.essentials !is null) return;
    auto cfgDir = keywardConfigDir();
    if (!exists(cfgDir)) mkdirRecurse(cfgDir);
    if (!exists(st.dataDir)) mkdirRecurse(st.dataDir);
    BuildInfo b;
    b.appId = appId;
    b.appName = appName;
    b.appVersion = keywardVersion;
    b.toolkit = "D + dui / dew / protorpc / tgc";
    b.repoSlug = repoSlug;
    b.wingetId = wingetId;
    b.issuesUrl = issuesUrl;
    b.logsDir = buildPath(st.dataDir, "logs");
    b.configDir = cfgDir;
    b.dataDir = st.dataDir;
    st.essentials = new AppEssentials(b, false);
    auto snap = st.essentials.snapshot();
    st.updAutoCheck = snap.autoCheckEnabled;
    st.updVerboseLogs = snap.verboseLogging;
}

private void loadHostIntoDraft(ref GuiState st, const ref HostEntry h) @trusted
{
    st.selectedHostAlias = h.hostAlias;
    st.hostOriginalAlias = h.hostAlias;
    st.hostAliasDraft = h.hostAlias;
    st.hostNameDraft = h.hostName;
    st.hostUserDraft = h.user;
    st.hostPortDraft = (h.port > 0 ? h.port : 22).to!string;
    st.hostIdentityDraft = h.identityFile;
    st.hostIdentitiesOnly = h.identitiesOnly;
}

private void refreshData(ref GuiState st, bool forceAgentRefresh = false) @trusted
{
    import std.datetime : MonoTime;
    if (st.client is null)
        st.client = new KeywardClient(st.cfg.ipcEndpoint);

    auto t0 = MonoTime.currTime;
    StatusResp sr;
    auto res = forceAgentRefresh ? st.client.refreshStatus(sr) : st.client.getStatus(sr);
    st.ipcLatencyMs = (MonoTime.currTime - t0).total!"msecs";

    if (res.isOk)
    {
        st.daemonConnected = true;
        st.status = sr;
        ListKeysResp kr;
        if (st.client.listKeys(kr).isOk)
        {
            st.loadedKeys = kr.loadedKeys;
            st.discoveredKeys = kr.discoveredKeys;
        }
        ListHostsResp hr;
        if (st.client.listHosts(hr).isOk)
        {
            st.hosts = hr.hosts;
            st.sshCfgPath = hr.configPath;
        }
        ListNotificationsResp nr;
        if (st.client.listNotifications(nr).isOk)
            st.notifications = nr.records;
    }
    else
    {
        st.daemonConnected = false;
        st.status = collectLiveStatus("standalone", thisProcessID, 0,
            st.cfg.notificationTtlSec, st.cfg.ipcEndpoint, 0);
        bool responsive;
        st.loadedKeys = listLoadedKeys(responsive);
        st.hosts = loadSshHosts();
        st.sshCfgPath = sshConfigPath();
        st.discoveredKeys = discoverKeys(st.hosts, st.loadedKeys);
    }

    if (st.hosts.length && !st.selectedHostAlias.length)
        loadHostIntoDraft(st, st.hosts[0]);
}

private void copyTextToClipboard(string txt) @trusted
{
    version (Windows)
    {
        import core.sys.windows.windows;
        import std.utf : toUTF16;
        if (!OpenClipboard(null)) return;
        scope (exit) CloseClipboard();
        EmptyClipboard();
        auto w = (txt ~ "\0").toUTF16;
        auto hMem = GlobalAlloc(GMEM_MOVEABLE, w.length * wchar.sizeof);
        if (hMem is null) return;
        auto p = GlobalLock(hMem);
        if (p !is null)
        {
            (cast(wchar*) p)[0 .. w.length] = w[];
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        }
    }
}

// D foreach closure factories (prevent loop-variable aliasing).
private ClickHandler makeNavClick(GuiState* sp, Screen target) @trusted
{
    return () @trusted {
        sp.screen = target;
        sp.tick = sp.tick.value + 1;
    };
}

private ClickHandler makeRemoveKeyClick(GuiState* sp, string fpOrPub) @trusted
{
    return () @trusted {
        ActionResp r;
        if (sp.daemonConnected)
            sp.client.removeKey(fpOrPub, r);
        else
            r = removeKeyFromAgent(fpOrPub);
        sp.statusNotice = r.message;
        refreshData(*sp, true);
        sp.tick = sp.tick.value + 1;
    };
}

private ClickHandler makeLoadKeyClick(GuiState* sp, string fp) @trusted
{
    return () @trusted {
        ActionResp r;
        if (sp.daemonConnected)
            sp.client.addKey(fp, 0, r);
        else
            r = addKeyToAgent(fp, 0);
        sp.statusNotice = r.message;
        refreshData(*sp, true);
        sp.tick = sp.tick.value + 1;
    };
}

private ClickHandler makeCopyPubKeyClick(GuiState* sp, string pubPath) @trusted
{
    return () @trusted {
        try
        {
            import std.algorithm : endsWith;
            import std.string : toLower;
            if (pubPath.length && pubPath.toLower.endsWith(".pub") && exists(pubPath))
            {
                copyTextToClipboard(readText(pubPath).strip);
                sp.statusNotice = "Copied public key to clipboard.";
            }
            else
                sp.statusNotice = "No .pub file found alongside this key.";
        }
        catch (Exception ex)
        {
            sp.statusNotice = "Copy failed: " ~ ex.msg;
        }
        sp.tick = sp.tick.value + 1;
    };
}

private ClickHandler makeSelectHostClick(GuiState* sp, HostEntry h) @trusted
{
    return () @trusted {
        loadHostIntoDraft(*sp, h);
        sp.hostTestOutput = "";
        sp.tick = sp.tick.value + 1;
    };
}

private ClickHandler makeTtlPresetClick(GuiState* sp, int ttlSec) @trusted
{
    return () @trusted {
        sp.cfg.notificationTtlSec = ttlSec;
        sp.ttlDraft = ttlSec.to!string;
        saveConfig(sp.cfg);
        sp.statusNotice = format("Notification expiry set to %d min.", ttlSec / 60);
        sp.tick = sp.tick.value + 1;
    };
}

private Widget buildTopBar(ref GuiState st) @trusted
{
    string healthBadge = st.status.healthLevel == "ok" ? "Agent healthy"
        : (st.status.healthLevel == "warn" ? "No keys loaded" : "Agent offline");
    return HStack(
        Label(appName, LabelStyle.title3).margin(0),
        Badge("v" ~ keywardVersion, BadgeVariant.accent),
        Spacer(),
        Badge(st.daemonConnected ? format("IPC %d ms", st.ipcLatencyMs) : "Standalone",
            st.daemonConnected ? BadgeVariant.secondary : BadgeVariant.outline),
        Badge(healthBadge, st.status.healthLevel == "ok" ? BadgeVariant.accent : BadgeVariant.outline)
    ).spacing(8).paddingXY(14, 8).height(44f).width(Length.percent(100)).alignItems(AlignItems.Center);
}

private Widget buildLeftSidebar(ref GuiState st) @trusted
{
    auto sp = &st;
    Widget[] rows = [
        NavRow(lucideShield(), "Overview", st.screen == Screen.overview, makeNavClick(sp, Screen.overview), "nav:overview"),
        NavRow(lucideCode(), "Keys", st.screen == Screen.keys, makeNavClick(sp, Screen.keys), "nav:keys",
            null, st.loadedKeys.length ? st.loadedKeys.length.to!string : null),
        NavRow(lucideTerminal(), "Hosts", st.screen == Screen.hosts, makeNavClick(sp, Screen.hosts), "nav:hosts",
            null, st.hosts.length ? st.hosts.length.to!string : null),
        NavRow(lucideActivity(), "Notifications", st.screen == Screen.notifications, makeNavClick(sp, Screen.notifications), "nav:notifications",
            null, st.notifications.length ? st.notifications.length.to!string : null),
    ];

    auto scroll = ScrollArea_("kw-nav",
        VStack(rows).spacing(4).paddingXY(10, 8).width(Length.percent(100)).alignItems(AlignItems.Stretch));
    auto footer = DevCentrSidebarFooter(() @safe {
        sp.screen = Screen.settings;
        sp.tick = sp.tick.value + 1;
    }, st.screen == Screen.settings, "nav:settings");

    return hintSurface(
        VStack(scroll, footer).spacing(4).paddingXY(0, 6).width(220f).height(Length.percent(100))
            .clipContent(true).alignItems(AlignItems.Stretch),
        SurfaceRole.sidebar);
}

private Widget metricTile(string label, string value, string sub) @trusted
{
    return hintSurface(
        VStack(
            Label(label, LabelStyle.caption),
            Label(value, LabelStyle.title2),
            Label(sub, LabelStyle.secondary)
        ).spacing(4).padding(14).alignItems(AlignItems.Start),
        SurfaceRole.card, true, 10
    ).flexGrow(1).minWidth(0);
}

private Widget buildOverviewPane(ref GuiState st, float paneW) @trusted
{
    auto sp = &st;
    const float innerW = max(280f, paneW - 108f);
    auto hero = Card([
        HStack(
            Badge(st.status.healthLevel == "ok" ? "HEALTHY" : (st.status.healthLevel == "warn" ? "WARNING" : "OFFLINE"),
                st.status.healthLevel == "ok" ? BadgeVariant.accent : BadgeVariant.outline),
            Badge(st.daemonConnected ? format("keywardd PID %d", st.status.daemonPid) : "daemon offline",
                BadgeVariant.secondary),
            Spacer(),
            Label(st.statusNotice, LabelStyle.caption)
        ).spacing(6).width(Length.percent(100)).alignItems(AlignItems.Center),
        Label(st.status.headline.length ? st.status.headline : "Checking SSH agent…", LabelStyle.title3)
            .wrap(true).width(Length.percent(100)),
        Label(st.status.detail.length ? st.status.detail : "Monitoring local OpenSSH pipe and loaded keys.", LabelStyle.secondary)
            .wrap(true).width(Length.percent(100)),
        ButtonWrap([
            StyledButton("Refresh", ButtonVariant.accent, () @safe {
                refreshData(*sp, true);
                sp.statusNotice = "Status refreshed.";
                sp.tick = sp.tick.value + 1;
            }),
            StyledButton("Start ssh-agent", ButtonVariant.secondary, () @safe {
                ActionResp r;
                if (sp.daemonConnected) sp.client.startAgent(r);
                else r = startSshAgentService();
                sp.statusNotice = r.message;
                refreshData(*sp, true);
                sp.tick = sp.tick.value + 1;
            }),
            StyledButton("Test 10m Notification", ButtonVariant.bordered, () @safe {
                NotifyRecord rec;
                if (sp.daemonConnected)
                    sp.client.notifyStatus("Keyward: SSH Agent", sp.status.headline, sp.status.healthLevel, sp.cfg.notificationTtlSec, true, false, rec);
                else
                {
                    import keyward.notify : NotificationManager;
                    auto nm = new NotificationManager(sp.cfg.notificationTtlSec, 0);
                    rec = nm.dispatch("Keyward: SSH Agent", sp.status.headline, sp.status.healthLevel, sp.cfg.notificationTtlSec, true, false);
                }
                sp.statusNotice = rec.note;
                refreshData(*sp, false);
                sp.tick = sp.tick.value + 1;
            }),
            StyledButton(st.daemonConnected ? "Restart Daemon" : "Start Daemon", ButtonVariant.bordered, () @safe {
                if (sp.daemonConnected)
                {
                    import core.thread : Thread;
                    import core.time : msecs;
                    ActionResp dummy;
                    sp.client.shutdown(dummy);
                    Thread.sleep(450.msecs);
                }
                auto ok = launchDaemonDetached();
                sp.statusNotice = ok ? "Launched keywardd detached." : "keywardd.exe not found next to keyward.exe.";
                if (ok) sp.client.ensureDaemonRunning(1500);
                refreshData(*sp, true);
                sp.tick = sp.tick.value + 1;
            }),
        ], ["Refresh", "Start ssh-agent", "Test 10m Notification", "Restart Daemon"], innerW)
    ]);

    auto metrics = HStack(
        metricTile("Loaded keys", st.loadedKeys.length.to!string, "active in ssh-agent"),
        metricTile("Discovered keys", st.discoveredKeys.length.to!string, "~/.ssh + config"),
        metricTile("SSH hosts", st.hosts.length.to!string, "entries in config"),
        metricTile("Notification TTL", format("%d min", (st.cfg.notificationTtlSec + 59) / 60), "auto-expiry")
    ).spacing(10).width(Length.percent(100)).alignItems(AlignItems.Stretch);

    string pwshSnippet = `$kw = "$env:LOCALAPPDATA\Programs\DevCentr\Keyward\keywardd.exe"; `
        ~ `if (Test-Path -LiteralPath $kw) { $psi = [Diagnostics.ProcessStartInfo]::new($kw, '--on-shell-open'); `
        ~ `$psi.UseShellExecute = $true; $psi.WindowStyle = 'Hidden'; [void][Diagnostics.Process]::Start($psi) }`;

    auto shellCard = Card([
        SectionHeader("Zero-delay Shell Startup"),
        Label("Replace blocking ssh-add -l calls in your PowerShell profile with this detached keywardd launch. Shell startup stays instant while warnings auto-expire in Action Center after 10 minutes.", LabelStyle.secondary)
            .wrap(true).width(Length.percent(100)),
        hintSurface(
            Label(pwshSnippet, LabelStyle.caption).wrap(true).paddingXY(10, 8).width(Length.percent(100)),
            SurfaceRole.muted, true, 6),
        HStack(
            StyledButton("Copy pwsh Snippet", ButtonVariant.secondary, () @safe {
                copyTextToClipboard(pwshSnippet);
                sp.statusNotice = "Copied PowerShell snippet to clipboard.";
                sp.tick = sp.tick.value + 1;
            }),
            Spacer()
        ).width(Length.percent(100)).alignItems(AlignItems.Center),
        Label(format("IPC: %s  ·  Pipe: %s  ·  Shell pings: %d",
            st.cfg.ipcEndpoint, st.status.socketPath, st.status.shellPingCount), LabelStyle.caption)
            .wrap(true).width(Length.percent(100))
    ]);

    return ScrollArea_("kw-overview",
        VStack(hero, metrics, shellCard).spacing(12).padding(16).width(Length.percent(100)).alignItems(AlignItems.Stretch))
        .width(paneW);
}

private Widget buildKeysPane(ref GuiState st, float paneW) @trusted
{
    auto sp = &st;
    Widget[] loadedCards = [SectionHeader(format("Loaded in ssh-agent (%d)", st.loadedKeys.length))];
    if (!st.loadedKeys.length)
    {
        loadedCards ~= Card([
            Label("No keys currently loaded in ssh-agent.", LabelStyle.secondary)
        ]);
    }
    else
    {
        foreach (ref k; st.loadedKeys)
        {
            auto target = k.filePath.length ? k.filePath : k.pubKeyPath;
            Widget[] rowBtns;
            if (target.length)
                rowBtns ~= StyledButton("Remove", ButtonVariant.bordered, makeRemoveKeyClick(sp, target));
            loadedCards ~= Card([
                HStack(
                    Badge(k.algorithm.length ? k.algorithm : "KEY", BadgeVariant.accent),
                    Badge(format("%d bit", k.bits), BadgeVariant.secondary),
                    Label(k.comment.length ? k.comment : "(no comment)", LabelStyle.headline),
                    Spacer(),
                    rowBtns.length ? rowBtns[0] : Badge("agent", BadgeVariant.outline)
                ).spacing(8).width(Length.percent(100)).alignItems(AlignItems.Center),
                Label(k.fingerprint, LabelStyle.caption).wrap(true).width(Length.percent(100))
            ]);
        }
    }

    Widget[] discCards = [SectionHeader(format("Discovered on Disk (%d)", st.discoveredKeys.length))];
    if (!st.discoveredKeys.length)
    {
        discCards ~= Card([
            Label("No SSH key files discovered in ~/.ssh or IdentityFile directives.", LabelStyle.secondary)
        ]);
    }
    else
    {
        foreach (ref k; st.discoveredKeys)
        {
            const(char)[][] actLabels = [k.loadedInAgent ? "Reload" : "Load into Agent"];
            Widget[] acts = [
                StyledButton(actLabels[0],
                    k.loadedInAgent ? ButtonVariant.secondary : ButtonVariant.accent,
                    makeLoadKeyClick(sp, k.filePath)),
            ];
            if (k.pubKeyPath.length)
            {
                acts ~= StyledButton("Copy Public Key", ButtonVariant.bordered, makeCopyPubKeyClick(sp, k.pubKeyPath));
                actLabels ~= "Copy Public Key";
            }
            if (k.loadedInAgent)
            {
                acts ~= StyledButton("Unload", ButtonVariant.bordered, makeRemoveKeyClick(sp, k.filePath));
                actLabels ~= "Unload";
            }
            discCards ~= Card([
                HStack(
                    Badge(k.algorithm.length ? k.algorithm : "KEY", BadgeVariant.secondary),
                    Badge(k.loadedInAgent ? "Loaded" : "On disk", k.loadedInAgent ? BadgeVariant.accent : BadgeVariant.outline),
                    Badge(k.source, BadgeVariant.outline),
                    Label(k.comment.length ? k.comment : k.filePath, LabelStyle.headline),
                    Spacer()
                ).spacing(6).width(Length.percent(100)).alignItems(AlignItems.Center),
                Label(k.filePath, LabelStyle.caption).wrap(true).width(Length.percent(100)),
                k.fingerprint.length ? Label(k.fingerprint, LabelStyle.secondary).wrap(true).width(Length.percent(100))
                    : Label("No .pub metadata found", LabelStyle.caption),
                ButtonWrap(acts, actLabels, max(320f, paneW - 60f))
            ]);
        }
    }

    auto genCard = Card([
        SectionHeader("Generate Ed25519 Key"),
        HStack(
            VStack(Label("Filename", LabelStyle.caption), boundTextField(st.keyGenName, "id_ed25519_work").width(220)).spacing(3),
            VStack(Label("Comment", LabelStyle.caption), boundTextField(st.keyGenComment, "you@machine").width(260)).spacing(3),
            StyledButton("Generate", ButtonVariant.accent, () @safe {
                auto r = generateEd25519Key(sp.keyGenName.value, sp.keyGenComment.value);
                sp.statusNotice = r.message;
                refreshData(*sp, true);
                sp.tick = sp.tick.value + 1;
            })
        ).spacing(10).alignItems(AlignItems.End),
        Label("Private keys stay strictly on disk and are never read or transmitted by Keyward.", LabelStyle.caption)
            .wrap(true).width(Length.percent(100))
    ]);

    Widget[] all = loadedCards ~ discCards ~ [genCard];
    return ScrollArea_("kw-keys", LongCol(all, 10f).padding(16)).width(paneW);
}

private Widget buildHostsPane(ref GuiState st, float paneW) @trusted
{
    auto sp = &st;
    const float listW = 240f;
    const float editorW = max(300f, paneW - listW - 1f);
    Widget[] listRows = [
        HStack(
            Label("~/.ssh/config", LabelStyle.caption),
            Spacer(),
            StyledButton("New Host", ButtonVariant.secondary, () @safe {
                sp.selectedHostAlias = "";
                sp.hostOriginalAlias = "";
                sp.hostAliasDraft = "";
                sp.hostNameDraft = "";
                sp.hostUserDraft = "";
                sp.hostPortDraft = "22";
                sp.hostIdentityDraft = "";
                sp.hostIdentitiesOnly = true;
                sp.hostTestOutput = "";
                sp.tick = sp.tick.value + 1;
            })
        ).width(Length.percent(100)).alignItems(AlignItems.Center)
    ];

    foreach (ref h; st.hosts)
    {
        auto active = h.hostAlias == st.selectedHostAlias;
        auto box = VStack(
            Label(h.hostAlias, LabelStyle.headline).wrap(true).width(Length.percent(100)),
            Label(format("%s%s:%d",
                h.user.length ? (h.user ~ "@") : "",
                h.hostName.length ? h.hostName : "(pattern)",
                h.port > 0 ? h.port : 22), LabelStyle.caption).wrap(true).width(Length.percent(100))
        ).paddingXY(10, 8).spacing(2).width(Length.percent(100)).alignItems(AlignItems.Stretch)
         .focusable().cursor(CursorShape.Pointer).onClick(makeSelectHostClick(sp, h));
        listRows ~= hintSurface(box, active ? SurfaceRole.listRowSelected : SurfaceRole.listRow, false, 6);
    }

    auto left = ScrollArea_("kw-hosts-list",
        VStack(listRows).spacing(4).padding(10).width(Length.percent(100)).alignItems(AlignItems.Stretch))
        .width(listW);

    auto editor = Card([
        SectionHeader(st.hostOriginalAlias.length ? ("Edit Host: " ~ st.hostOriginalAlias) : "New SSH Host"),
        Label("Host Alias", LabelStyle.caption),
        boundTextField(st.hostAliasDraft, "e.g. prod-api or github.com").width(Length.percent(100)),
        Label("HostName", LabelStyle.caption),
        boundTextField(st.hostNameDraft, "e.g. ssh.example.com").width(Length.percent(100)),
        HStack(
            VStack(Label("User", LabelStyle.caption), boundTextField(st.hostUserDraft, "git").width(220)).spacing(3),
            VStack(Label("Port", LabelStyle.caption), boundTextField(st.hostPortDraft, "22").width(90)).spacing(3)
        ).spacing(10),
        Label("IdentityFile", LabelStyle.caption),
        boundTextField(st.hostIdentityDraft, "~/.ssh/id_ed25519").width(Length.percent(100)),
        SwitchControl(st.hostIdentitiesOnly, "IdentitiesOnly yes"),
        ButtonWrap([
            StyledButton("Save Host", ButtonVariant.accent, () @safe {
                HostEntry entry;
                entry.hostAlias = sp.hostAliasDraft.value.strip;
                entry.hostName = sp.hostNameDraft.value.strip;
                entry.user = sp.hostUserDraft.value.strip;
                try { entry.port = sp.hostPortDraft.value.strip.to!int; } catch (Exception) { entry.port = 22; }
                entry.identityFile = sp.hostIdentityDraft.value.strip;
                entry.identitiesOnly = sp.hostIdentitiesOnly.value;
                ActionResp r;
                if (sp.daemonConnected) sp.client.upsertHost(entry, sp.hostOriginalAlias, r);
                else r = upsertSshHost(entry, sp.hostOriginalAlias);
                sp.statusNotice = r.message;
                if (r.ok) { sp.selectedHostAlias = entry.hostAlias; sp.hostOriginalAlias = entry.hostAlias; }
                refreshData(*sp, false);
                sp.tick = sp.tick.value + 1;
            }),
            StyledButton("Test Connection", ButtonVariant.secondary, () @safe {
                auto target = sp.hostAliasDraft.value.strip;
                TestHostResp tr;
                if (sp.daemonConnected) sp.client.testHost(target, tr);
                else tr = testSshHost(target);
                sp.hostTestOutput = tr.message;
                sp.statusNotice = tr.ok ? "Host reachable." : "Host test failed.";
                sp.tick = sp.tick.value + 1;
            }),
            StyledButton("Delete Host", ButtonVariant.bordered, () @safe {
                if (!sp.hostOriginalAlias.length) return;
                ActionResp r;
                if (sp.daemonConnected) sp.client.deleteHost(sp.hostOriginalAlias, r);
                else r = deleteSshHost(sp.hostOriginalAlias);
                sp.statusNotice = r.message;
                sp.selectedHostAlias = "";
                sp.hostOriginalAlias = "";
                refreshData(*sp, false);
                sp.tick = sp.tick.value + 1;
            })
        ], ["Save Host", "Test Connection", "Delete Host"], 640f),
        st.hostTestOutput.length
            ? hintSurface(Label(st.hostTestOutput, LabelStyle.secondary).wrap(true).paddingXY(10, 6).width(Length.percent(100)),
                SurfaceRole.muted, true, 6)
            : Label("Click Test Connection to resolve ssh -G and measure TCP handshake latency.", LabelStyle.caption)
    ]);

    return HStack(
        left,
        Separator(true),
        ScrollArea_("kw-hosts-editor", VStack(editor).padding(16).width(Length.percent(100)).alignItems(AlignItems.Stretch)).width(editorW)
    ).width(paneW).height(Length.percent(100)).alignItems(AlignItems.Stretch);
}

private Widget buildNotificationsPane(ref GuiState st, float paneW) @trusted
{
    auto sp = &st;
    auto controls = Card([
        SectionHeader("Expiring Toast Notifications"),
        Label("Windows Action Center toasts automatically expire after the selected TTL so stale ssh-agent alerts never pile up.", LabelStyle.secondary)
            .wrap(true).width(Length.percent(100)),
        ButtonWrap([
            StyledButton("5 min", st.cfg.notificationTtlSec == 300 ? ButtonVariant.accent : ButtonVariant.secondary, makeTtlPresetClick(sp, 300)),
            StyledButton("10 min (default)", st.cfg.notificationTtlSec == 600 ? ButtonVariant.accent : ButtonVariant.secondary, makeTtlPresetClick(sp, 600)),
            StyledButton("15 min", st.cfg.notificationTtlSec == 900 ? ButtonVariant.accent : ButtonVariant.secondary, makeTtlPresetClick(sp, 900)),
            StyledButton("30 min", st.cfg.notificationTtlSec == 1800 ? ButtonVariant.accent : ButtonVariant.secondary, makeTtlPresetClick(sp, 1800)),
        ], ["5 min", "10 min (default)", "15 min", "30 min"], 640f),
        SwitchControl(st.notifyOnHealthy, "Notify even when ssh-agent is healthy on shell start"),
        HStack(
            StyledButton("Send Test Notification", ButtonVariant.accent, () @safe {
                sp.cfg.notifyOnHealthyShellStart = sp.notifyOnHealthy.value;
                saveConfig(sp.cfg);
                NotifyRecord rec;
                if (sp.daemonConnected)
                    sp.client.notifyStatus("Keyward: Test Alert",
                        format("Auto-expires in %d minutes. Click to open Keyward.", (sp.cfg.notificationTtlSec + 59) / 60),
                        "info", sp.cfg.notificationTtlSec, true, false, rec);
                else
                {
                    import keyward.notify : NotificationManager;
                    auto nm = new NotificationManager(sp.cfg.notificationTtlSec, 0);
                    rec = nm.dispatch("Keyward: Test Alert", "Test toast from Keyward standalone.", "info", sp.cfg.notificationTtlSec, true, false);
                }
                sp.statusNotice = rec.note;
                refreshData(*sp, false);
                sp.tick = sp.tick.value + 1;
            }),
            Spacer()
        ).width(Length.percent(100))
    ]);

    Widget[] hist = [SectionHeader(format("Recent Alerts (%d)", st.notifications.length))];
    if (!st.notifications.length)
    {
        hist ~= Card([Label("No notifications recorded yet. Send a test toast or run `keyward check --notify`.", LabelStyle.secondary)]);
    }
    else
    {
        const now = Clock.currTime.toUnixTime;
        foreach (ref n; st.notifications)
        {
            const rem = n.expiresAtUnix > now ? (n.expiresAtUnix - now) : 0;
            hist ~= Card([
                HStack(
                    Badge(n.level, n.level == "ok" ? BadgeVariant.accent : BadgeVariant.outline),
                    Label(n.title, LabelStyle.headline),
                    Spacer(),
                    Label(n.suppressed ? "suppressed" : format("expires in %ds", rem), LabelStyle.caption)
                ).spacing(8).width(Length.percent(100)).alignItems(AlignItems.Center),
                Label(n.body, LabelStyle.secondary).wrap(true).width(Length.percent(100)),
                Label(n.note, LabelStyle.caption)
            ]);
        }
    }

    return ScrollArea_("kw-notify", LongCol([controls] ~ hist, 10f).padding(16)).width(paneW);
}

private Widget buildSettingsScreen(ref GuiState st, float viewW, void delegate() @safe onThemeToggle) @trusted
{
    static immutable SettingsCategorySpec[4] cats = [
        SettingsCategorySpec("appearance", "Appearance", "Themes, backdrop glass, and rendering.", null, "Find appearance…"),
        SettingsCategorySpec("daemon", "Daemon & Alerts", "IPC endpoint, polling, TTL, and startup.", null, "Filter daemon…"),
        SettingsCategorySpec("updates", "Updates & Diagnostics", "Version, updates, debug info, and logs.", null, "Filter updates…"),
        SettingsCategorySpec("whatsNew", "What's new", "Release highlights.", null, "Filter highlights…"),
    ];
    string activeId = st.settingsTab == SettingsTab.appearance ? "appearance"
        : (st.settingsTab == SettingsTab.daemon ? "daemon"
        : (st.settingsTab == SettingsTab.updates ? "updates" : "whatsNew"));
    st.settingsShell.activeCategoryId = activeId;
    const float bodyW = max(320f, viewW - 236f - 64f);
    auto sp = &st;

    Widget body;
    final switch (st.settingsTab)
    {
    case SettingsTab.appearance:
        initThemeSync(st);
        ThemeSelectorOptions sopts;
        sopts.showFullPaletteByDefault = false;
        sopts.maxWidth = bodyW;
        body = VStack(
            ThemeSelectorCard(st.themeSync, sopts, () @trusted { sp.tick = sp.tick.value + 1; }),
            BackdropSettingsCard(sp.backdropSettings, (BackdropSettings next) @trusted {
                sp.backdropSettings = next;
                if (sp.hostHwnd !is null)
                {
                    auto toks = resolvePresetTokens(sp.isDark ? defaultDarkThemeId : defaultLightThemeId, sp.isDark);
                    applyWindowBackdrop(sp.hostHwnd, cast(int) next.material, sp.isDark ? ThemeMode.dark : ThemeMode.light, toks.colors);
                }
                sp.tick = sp.tick.value + 1;
            }, null, bodyW),
            RenderingSettingsCard(sp.renderPolicy, (RenderPolicy next) @trusted {
                sp.renderPolicy = next;
                sp.tick = sp.tick.value + 1;
            }, &st.deepLink, "settings.rendering", bodyW)
        ).spacing(12).width(Length.percent(100)).alignItems(AlignItems.Stretch);
        break;
    case SettingsTab.daemon:
        body = settingAnchor(st.deepLink, "settings.daemon", Card([
            SectionHeader("keywardd IPC & Notification Policy"),
            Label("IPC Endpoint (protorpc)", LabelStyle.headline),
            boundTextField(st.endpointDraft, ipcDefaultEndpoint).width(Length.percent(100)),
            HStack(
                VStack(Label("Notification TTL (sec)", LabelStyle.caption), boundTextField(st.ttlDraft, "600").width(120)).spacing(3),
                VStack(Label("Cooldown (sec)", LabelStyle.caption), boundTextField(st.cooldownDraft, "300").width(120)).spacing(3),
                VStack(Label("Poll interval (sec)", LabelStyle.caption), boundTextField(st.pollDraft, "30").width(120)).spacing(3)
            ).spacing(12),
            SwitchControl(st.notifyOnHealthy, "Notify on healthy shell start"),
            SwitchControl(st.startWithOs, "Start keywardd automatically at sign-in"),
            ButtonWrap([
                StyledButton("Save Settings", ButtonVariant.accent, () @safe {
                    sp.cfg.ipcEndpoint = sp.endpointDraft.value.strip.length ? sp.endpointDraft.value.strip : ipcDefaultEndpoint;
                    try { sp.cfg.notificationTtlSec = max(30, sp.ttlDraft.value.strip.to!int); } catch (Exception) {}
                    try { sp.cfg.notificationCooldownSec = max(0, sp.cooldownDraft.value.strip.to!int); } catch (Exception) {}
                    try { sp.cfg.pollIntervalSec = max(5, sp.pollDraft.value.strip.to!int); } catch (Exception) {}
                    sp.cfg.notifyOnHealthyShellStart = sp.notifyOnHealthy.value;
                    sp.cfg.startWithOs = sp.startWithOs.value;
                    setDaemonStartupEnabled(sp.cfg.startWithOs);
                    saveConfig(sp.cfg);
                    sp.statusNotice = "Saved settings.";
                    sp.tick = sp.tick.value + 1;
                }),
                StyledButton("Stop Daemon", ButtonVariant.bordered, () @safe {
                    ActionResp r;
                    sp.client.shutdown(r);
                    sp.statusNotice = r.ok ? "Daemon stopped." : r.message;
                    refreshData(*sp, false);
                    sp.tick = sp.tick.value + 1;
                })
            ], ["Save Settings", "Stop Daemon"], 520f)
        ]));
        break;
    case SettingsTab.updates:
        initEssentials(st);
        auto snap = st.essentials.snapshot();
        UpdatesDiagnosticsModel m;
        m.appName = snap.appName;
        m.currentVersion = snap.currentVersion;
        m.buildId = snap.buildId;
        m.installChannel = snap.installChannel;
        m.updatePolicy = snap.updatePolicy;
        m.updateStatus = snap.updateStatus;
        m.statusMessage = snap.statusMessage;
        m.latestVersion = snap.latestVersion;
        m.osVersion = snap.osVersion;
        m.toolkit = snap.toolkit;
        m.daemonStatus = st.daemonConnected ? format("keywardd running (PID %d, %d ms IPC)", st.status.daemonPid, st.ipcLatencyMs) : "standalone (daemon offline)";
        m.configDir = snap.configDir;
        m.dataDir = snap.dataDir;
        m.logFilePath = snap.logFilePath;
        m.logsDir = snap.logsDir;
        UpdatesDiagnosticsActions act;
        auto ess = st.essentials;
        act.onCheckForUpdates = () @trusted { ess.checkForUpdates(); sp.tick = sp.tick.value + 1; };
        act.onCopyDebugInfo = () @trusted { ess.copyDebugInfo(); };
        act.onExportDebugDump = () @trusted { ess.exportDebugDumpFile(); };
        act.onOpenLogFile = () @trusted { ess.openLogFile(); };
        act.onOpenLogsFolder = () @trusted { ess.openLogsFolder(); };
        body = UpdatesDiagnosticsSection(m, act, st.updAutoCheck, st.updVerboseLogs, &st.deepLink);
        break;
    case SettingsTab.whatsNew:
        if (!st.releases.length) st.releases = loadWhatsNewReleases();
        auto mapped = toWhatsNewReleases(st.releases);
        WhatsNewActions wa;
        wa.onOpenUrl = (string url) @safe {
            import std.algorithm : startsWith;
            if (url.startsWith("https://") || url.startsWith("http://"))
                try { browse(url); } catch (Exception) {}
        };
        wa.onOpenSetting = (string t) @safe {
            sp.settingsTab = (t == "settings.daemon") ? SettingsTab.daemon
                : (t == "settings.updates" ? SettingsTab.updates
                : (t == "settings.whatsNew" ? SettingsTab.whatsNew : SettingsTab.appearance));
            sp.tick = sp.tick.value + 1;
        };
        body = VStack(
            Card([SwitchControl(st.showWhatsNewOnUpdate, "Show What's new after updates")]),
            WhatsNewCards(appName, mapped, wa)
        ).spacing(12).width(Length.percent(100)).alignItems(AlignItems.Stretch);
        break;
    }

    SettingsChromeActions acts;
    acts.onBack = () @safe { sp.screen = Screen.overview; sp.tick = sp.tick.value + 1; };
    acts.backLabel = "Back to Overview";
    acts.onOpenUniConfig = () @trusted { try { browse(keywardConfigPath()); } catch (Exception) {} };
    acts.onToggleLightDark = onThemeToggle;
    acts.isDark = st.isDark;
    acts.title = "Settings";
    acts.appBadge = appName;

    return SettingsShell(cats[], st.settingsShell, body, acts, (string id) @safe {
        sp.settingsTab = id == "daemon" ? SettingsTab.daemon
            : (id == "updates" ? SettingsTab.updates
            : (id == "whatsNew" ? SettingsTab.whatsNew : SettingsTab.appearance));
        sp.tick = sp.tick.value + 1;
    }, null, 236f, true, true);
}

private Widget buildRoot(ref GuiState st, float viewW, void delegate() @safe onThemeToggle) @trusted
{
    beginKitBuild(viewW);
    auto topBar = buildTopBar(st);
    Widget mainBody;
    if (st.screen == Screen.settings)
    {
        mainBody = buildSettingsScreen(st, viewW, onThemeToggle).flexGrow(1).minHeight(0);
    }
    else
    {
        const float paneW = max(360f, viewW - 221f);
        Widget content;
        final switch (st.screen)
        {
        case Screen.overview: content = buildOverviewPane(st, paneW); break;
        case Screen.keys: content = buildKeysPane(st, paneW); break;
        case Screen.hosts: content = buildHostsPane(st, paneW); break;
        case Screen.notifications: content = buildNotificationsPane(st, paneW); break;
        case Screen.settings: content = buildOverviewPane(st, paneW); break;
        }
        mainBody = HStack(
            buildLeftSidebar(st),
            Separator(true),
            content.height(Length.percent(100))
        ).width(Length.percent(100)).flexGrow(1).minHeight(0).alignItems(AlignItems.Stretch);
    }
    return VStack(topBar, Separator(false), mainBody)
        .width(Length.percent(100)).height(Length.percent(100)).alignItems(AlignItems.Stretch);
}

private void seedDemoState(ref GuiState st) @trusted
{
    st.daemonConnected = true;
    st.ipcLatencyMs = 1;
    st.status.agentRunning = true;
    st.status.pipeReachable = true;
    st.status.serviceState = "running";
    st.status.startType = "auto";
    st.status.socketPath = `\\.\pipe\openssh-ssh-agent`;
    st.status.healthLevel = "ok";
    st.status.headline = "ssh-agent healthy (1 key loaded)";
    st.status.detail = "4 host(s) in ~/.ssh/config · pipe \\\\.\\pipe\\openssh-ssh-agent";
    st.status.daemonPid = 12345;
    st.status.notificationTtlSec = 600;
    st.status.shellPingCount = 3;

    st.loadedKeys = [KeyEntry("ED25519", 256, "SHA256:PqDLTkJh/Oac5aCx6Z2v/hIWp0pBaOkmKEgmTtyqULA", "ryan-personal", `Z:\code\.ssh\ryan-personal`, `Z:\code\.ssh\ryan-personal.pub`, true, "agent")];
    st.discoveredKeys = st.loadedKeys;
    st.hosts = [
        HostEntry("github.com", "github.com", "git", 22, `Z:/code/.ssh/ryan-personal`, true, ""),
        HostEntry("code.videolan.org", "code.videolan.org", "git", 22, `Z:/code/.ssh/ryan-personal`, true, ""),
        HostEntry("logerrit", "gerrit.libreoffice.org", "AMDphreak", 29418, `Z:/code/.ssh/ryan-personal`, true, ""),
    ];
    loadHostIntoDraft(st, st.hosts[0]);
    const now = Clock.currTime.toUnixTime;
    st.notifications = [
        NotifyRecord("n-1", "Keyward: SSH Agent Ready", "ssh-agent healthy (1 key loaded)", "ok", now - 30, now + 570, 600, true, false, "Dispatched (auto-expires in 10 min)")
    ];
}

int runSelfTest() @trusted
{
    version (Windows) { import keyward.win32_host : installGdiTextMeasure; installGdiTextMeasure(); }
    GuiState st;
    st.cfg = loadConfig();
    st.dataDir = keywardDataDir();
    seedDemoState(st);
    DuiApp app;
    auto sp = &st;
    auto ap = &app;
    initThemeSync(st, ap);
    app.init((ref UiBuilder ui) @trusted => buildRoot(*sp, ap.dew.width > 0 ? ap.dew.width : 1120f, () @safe {
        sp.isDark = !sp.isDark;
        ap.theme.setMode(sp.isDark ? ThemeMode.dark : ThemeMode.light);
        sp.tick = sp.tick.value + 1;
    }), null);

    int totalSevere = 0;
    struct VC { string name; Screen scr; SettingsTab tab; bool dark; float w, h; }
    foreach (c; [
        VC("overview-dark-1120", Screen.overview, SettingsTab.appearance, true, 1120f, 720f),
        VC("overview-light-860", Screen.overview, SettingsTab.appearance, false, 860f, 600f),
        VC("keys-dark-1120", Screen.keys, SettingsTab.appearance, true, 1120f, 720f),
        VC("hosts-light-1120", Screen.hosts, SettingsTab.appearance, false, 1120f, 720f),
        VC("notify-dark-1120", Screen.notifications, SettingsTab.appearance, true, 1120f, 720f),
        VC("settings-appear-dark", Screen.settings, SettingsTab.appearance, true, 1120f, 720f),
        VC("settings-daemon-light", Screen.settings, SettingsTab.daemon, false, 1120f, 720f),
        VC("settings-updates-dark", Screen.settings, SettingsTab.updates, true, 1120f, 720f),
        VC("settings-whatsnew-light", Screen.settings, SettingsTab.whatsNew, false, 1120f, 720f),
    ])
    {
        st.screen = c.scr;
        st.settingsTab = c.tab;
        st.isDark = c.dark;
        app.theme.setMode(c.dark ? ThemeMode.dark : ThemeMode.light);
        app.dew.syncFromFramebuffer(cast(uint) c.w, cast(uint) c.h, ScaleFactor(1, 1));
        app.requestRebuild();
        app.rebuild();
        fixIntrinsicSizes(app.dew.ui.store, app.dew.root);
        layoutTree(app.dew.ui.store, app.dew.root, app.dew.width, app.dew.height);
        app.frame(0);
        auto rep = auditLayout(app.dew.ui.store, app.dew.root, app.dew.list);
        int severe = 0;
        foreach (iss; rep)
            if (iss.kind == LayoutIssueKind.textOverflowRight || iss.kind == LayoutIssueKind.textOverflowBottom
                || iss.kind == LayoutIssueKind.childOverflowParent || iss.kind == LayoutIssueKind.zeroSizedVisible)
            {
                severe++;
                stderr.writefln("[SELF-TEST %s] kind=%s node=%s text=%s %s",
                    c.name, iss.kind, iss.nodeKind, iss.text, iss.detail);
            }
        totalSevere += severe;
        writefln("self-test %-24s issues=%d (severe=%d)", c.name, rep.length, severe);
    }
    stdout.flush();
    return totalSevere == 0 ? 0 : 1;
}

int dumpVisualShots(string outDir) @trusted
{
    version (Windows)
    {
        import dew.screenshot : encodeRgbaToPng;
        import keyward.win32_host : GdiBackend;
        import std.file : write;
        mkdirRecurse(outDir);
        GuiState st;
        st.cfg = loadConfig();
        st.dataDir = keywardDataDir();
        seedDemoState(st);
        auto backend = new GdiBackend();
        DuiApp app;
        auto sp = &st;
        auto ap = &app;
        app.init((ref UiBuilder ui) @trusted => buildRoot(*sp, ap.dew.width > 0 ? ap.dew.width : 1120f, () @safe {}), backend);
        initThemeSync(st, ap);
        void snap(string name, Screen scr, SettingsTab tab, bool dark)
        {
            st.screen = scr;
            st.settingsTab = tab;
            st.isDark = dark;
            app.theme.setMode(dark ? ThemeMode.dark : ThemeMode.light);
            if (st.themeSync !is null)
                app.theme.setTokens(resolvePresetTokens(dark ? defaultDarkThemeId : defaultLightThemeId, dark,
                    ChromaAccent(true, keywardCobalt, ChromaTarget.chromeOutline, 0.85f)),
                    dark ? ThemeMode.dark : ThemeMode.light, 0f);
            app.dew.syncFromFramebuffer(1120, 720, ScaleFactor(1, 1));
            backend.resize(1120, 720);
            app.requestRebuild();
            app.rebuild();
            fixIntrinsicSizes(app.dew.ui.store, app.dew.root);
            layoutTree(app.dew.ui.store, app.dew.root, 1120, 720);
            backend.clearColor = app.theme.current.colors.windowBackground;
            app.frame(0);
            ubyte[] rgba; uint pw, ph;
            if (backend.captureRgba(rgba, pw, ph))
            {
                auto p = buildPath(outDir, name);
                write(p, encodeRgbaToPng(rgba, pw, ph));
                writefln("shot: %s (%dx%d)", p, pw, ph);
            }
        }
        snap("overview_dark.png", Screen.overview, SettingsTab.appearance, true);
        snap("overview_light.png", Screen.overview, SettingsTab.appearance, false);
        snap("keys_dark.png", Screen.keys, SettingsTab.appearance, true);
        snap("hosts_dark.png", Screen.hosts, SettingsTab.appearance, true);
        snap("notify_dark.png", Screen.notifications, SettingsTab.appearance, true);
        snap("settings_dark.png", Screen.settings, SettingsTab.appearance, true);
        snap("settings_updates_light.png", Screen.settings, SettingsTab.updates, false);
        snap("whats_new_dark.png", Screen.settings, SettingsTab.whatsNew, true);
        stdout.flush();
        return 0;
    }
    else return 1;
}

int launchGui(Screen initialScreen = Screen.overview) @trusted
{
    version (Windows)
    {
        version (KeywardWindowed)
        {
            import keyward.win32_host : Win32HostWindow;
            GuiState st;
            st.cfg = loadConfig();
            st.dataDir = keywardDataDir();
            st.screen = initialScreen;
            st.ttlDraft = st.cfg.notificationTtlSec.to!string;
            st.cooldownDraft = st.cfg.notificationCooldownSec.to!string;
            st.pollDraft = st.cfg.pollIntervalSec.to!string;
            st.endpointDraft = st.cfg.ipcEndpoint;
            st.notifyOnHealthy = st.cfg.notifyOnHealthyShellStart;
            st.startWithOs = isDaemonStartupEnabled();
            st.showWhatsNewOnUpdate = st.cfg.showWhatsNewAfterUpdate;

            st.client = new KeywardClient(st.cfg.ipcEndpoint);
            st.client.ensureDaemonRunning(800);
            refreshData(st, false);

            // Fresh-install silent init / upgrade one-shot What's new.
            if (!st.cfg.lastSeenChangelogVersion.length)
            {
                st.cfg.lastSeenChangelogVersion = keywardVersion;
                saveConfig(st.cfg);
            }
            else if (st.cfg.lastSeenChangelogVersion != keywardVersion && st.cfg.showWhatsNewAfterUpdate)
            {
                st.screen = Screen.settings;
                st.settingsTab = SettingsTab.whatsNew;
                st.cfg.lastSeenChangelogVersion = keywardVersion;
                saveConfig(st.cfg);
            }

            DuiApp app;
            auto sp = &st;
            auto ap = &app;
            auto host = new Win32HostWindow(ap);
            st.onHostInvalidate = () @trusted { host.invalidate(); };
            st.onHostWakePacer = () @trusted { host.syncFramePacer(); };
            initThemeSync(st, ap, (bool dark) @trusted {
                sp.cfg.isDark = dark;
                host.syncThemeChrome();
                ap.requestRebuild();
            });
            app.init((ref UiBuilder ui) @trusted {
                auto r = buildRoot(*sp, ap.dew.width > 0 ? ap.dew.width : 1120f, () @safe {
                    if (sp.themeSync !is null) sp.themeSync.toggleGlobalLightDark();
                    sp.tick = sp.tick.value + 1;
                });
                fixIntrinsicSizes(ap.dew.ui.store, r.id);
                return r;
            }, null);
            host.onCustomMessage = (uint msg, size_t wp, ptrdiff_t lp) @trusted =>
                sp.themeSync !is null && sp.themeSync.handleWin32Message(msg, wp, lp);
            host.onThemeAnimationState = (bool anim) @trusted {
                if (sp.themeSync !is null) sp.themeSync.updateAnimationState(anim);
            };
            if (!host.create(appName, 1120, 720)) return 1;
            if (sp.themeSync !is null)
                sp.themeSync.attachWindow(cast(void*) host.hwnd);
            host.show();
            st.hostHwnd = cast(void*) host.hwnd;
            import core.runtime : Runtime;
            signalAppReadyFromArgs(Runtime.args);
            return host.run();
        }
        else { stderr.writeln("Rebuild with `-c windowed`."); return 1; }
    }
    else { stderr.writeln("Rebuild with `-c windowed`."); return 1; }
}
