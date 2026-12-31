/// Typed Protobuf binary wire contract for Keyward daemon <-> GUI/CLI IPC (`protorpc`).
module keyward.proto;

import protorpc.codec : protoField, validateProtoSchema;

/// Canonical RPC service method paths (`keyward.v1.AgentService/*`).
enum Method : string
{
    getStatus = "keyward.v1.AgentService/GetStatus",
    refreshStatus = "keyward.v1.AgentService/RefreshStatus",
    listKeys = "keyward.v1.AgentService/ListKeys",
    addKey = "keyward.v1.AgentService/AddKey",
    removeKey = "keyward.v1.AgentService/RemoveKey",
    removeAllKeys = "keyward.v1.AgentService/RemoveAllKeys",
    listHosts = "keyward.v1.AgentService/ListHosts",
    upsertHost = "keyward.v1.AgentService/UpsertHost",
    deleteHost = "keyward.v1.AgentService/DeleteHost",
    testHost = "keyward.v1.AgentService/TestHost",
    startAgent = "keyward.v1.AgentService/StartAgent",
    notifyStatus = "keyward.v1.AgentService/NotifyStatus",
    shellPing = "keyward.v1.AgentService/ShellPing",
    listNotifications = "keyward.v1.AgentService/ListNotifications",
    shutdown = "keyward.v1.AgentService/Shutdown",
}

struct EmptyReq
{
    @protoField(1) uint reserved = 0;
}

struct StatusResp
{
    @protoField(1) bool agentRunning;
    @protoField(2) bool pipeReachable;
    @protoField(3) string serviceState;   // "running", "stopped", "missing", "unix"
    @protoField(4) string startType;      // "auto", "manual", "disabled", "n/a"
    @protoField(5) string agentPath;
    @protoField(6) string socketPath;
    @protoField(7) int loadedKeyCount;
    @protoField(8) int discoveredKeyCount;
    @protoField(9) int hostCount;
    @protoField(10) string healthLevel;   // "ok", "warn", "error"
    @protoField(11) string headline;
    @protoField(12) string detail;
    @protoField(13) long checkedAtUnix;
    @protoField(14) string daemonVersion;
    @protoField(15) long daemonPid;
    @protoField(16) long daemonStartedAtUnix;
    @protoField(17) int notificationTtlSec;
    @protoField(18) string ipcEndpoint;
    @protoField(19) int shellPingCount;
}

struct KeyEntry
{
    @protoField(1) string algorithm;     // "ED25519", "RSA", "ECDSA"
    @protoField(2) int bits;
    @protoField(3) string fingerprint;   // "SHA256:..."
    @protoField(4) string comment;
    @protoField(5) string filePath;      // private key path (never key contents!)
    @protoField(6) string pubKeyPath;
    @protoField(7) bool loadedInAgent;
    @protoField(8) string source;        // "agent", "ssh-dir", "ssh-config"
}

struct ListKeysResp
{
    @protoField(1) KeyEntry[] loadedKeys;
    @protoField(2) KeyEntry[] discoveredKeys;
}

struct AddKeyReq
{
    @protoField(1) string filePath;
    @protoField(2) int lifetimeSec;
}

struct RemoveKeyReq
{
    @protoField(1) string filePathOrPub;
}

struct ActionResp
{
    @protoField(1) bool ok;
    @protoField(2) string message;
    @protoField(3) int exitCode;
}

struct HostEntry
{
    @protoField(1) string hostAlias;
    @protoField(2) string hostName;
    @protoField(3) string user;
    @protoField(4) int port;
    @protoField(5) string identityFile;
    @protoField(6) bool identitiesOnly;
    @protoField(7) string extraLines;    // preserved non-standard directives
}

struct ListHostsResp
{
    @protoField(1) HostEntry[] hosts;
    @protoField(2) string configPath;
}

struct UpsertHostReq
{
    @protoField(1) HostEntry host;
    @protoField(2) string originalAlias; // empty for new host
}

struct DeleteHostReq
{
    @protoField(1) string hostAlias;
}

struct TestHostReq
{
    @protoField(1) string hostAlias;
}

struct TestHostResp
{
    @protoField(1) bool ok;
    @protoField(2) string hostAlias;
    @protoField(3) string resolvedHost;
    @protoField(4) int resolvedPort;
    @protoField(5) string resolvedUser;
    @protoField(6) string identityFile;
    @protoField(7) long tcpLatencyMs;
    @protoField(8) string message;
}

struct NotifyReq
{
    @protoField(1) string title;
    @protoField(2) string body;
    @protoField(3) string level;         // "ok", "warn", "error", "info"
    @protoField(4) int ttlSec;           // 0 => default 600s
    @protoField(5) bool force;           // bypass cooldown
    @protoField(6) bool dryRun;
}

struct NotifyRecord
{
    @protoField(1) string id;
    @protoField(2) string title;
    @protoField(3) string body;
    @protoField(4) string level;
    @protoField(5) long sentAtUnix;
    @protoField(6) long expiresAtUnix;
    @protoField(7) int ttlSec;
    @protoField(8) bool delivered;
    @protoField(9) bool suppressed;
    @protoField(10) string note;
}

struct ListNotificationsResp
{
    @protoField(1) NotifyRecord[] records;
    @protoField(2) int defaultTtlSec;
    @protoField(3) int cooldownSec;
}

struct ShellPingReq
{
    @protoField(1) string shellName;
    @protoField(2) long clientPid;
    @protoField(3) bool notifyIfHealthy;
    @protoField(4) int ttlSec;
    @protoField(5) bool dryRun;
}

// Compile-time Protobuf schema validation for every RPC message.
static assert(validateProtoSchema!EmptyReq().length == 0);
static assert(validateProtoSchema!StatusResp().length == 0);
static assert(validateProtoSchema!KeyEntry().length == 0);
static assert(validateProtoSchema!ListKeysResp().length == 0);
static assert(validateProtoSchema!AddKeyReq().length == 0);
static assert(validateProtoSchema!RemoveKeyReq().length == 0);
static assert(validateProtoSchema!ActionResp().length == 0);
static assert(validateProtoSchema!HostEntry().length == 0);
static assert(validateProtoSchema!ListHostsResp().length == 0);
static assert(validateProtoSchema!UpsertHostReq().length == 0);
static assert(validateProtoSchema!DeleteHostReq().length == 0);
static assert(validateProtoSchema!TestHostReq().length == 0);
static assert(validateProtoSchema!TestHostResp().length == 0);
static assert(validateProtoSchema!NotifyReq().length == 0);
static assert(validateProtoSchema!NotifyRecord().length == 0);
static assert(validateProtoSchema!ListNotificationsResp().length == 0);
static assert(validateProtoSchema!ShellPingReq().length == 0);

unittest
{
    import protorpc.codec : decodeMessage, encodeMessage;
    import protorpc.wire : WireError;

    StatusResp s;
    s.agentRunning = true;
    s.pipeReachable = true;
    s.serviceState = "running";
    s.loadedKeyCount = 2;
    s.headline = "ssh-agent healthy";
    s.notificationTtlSec = 600;
    auto raw = encodeMessage(s);
    StatusResp decoded;
    assert(decodeMessage(raw, decoded) == WireError.none);
    assert(decoded.agentRunning && decoded.loadedKeyCount == 2 && decoded.notificationTtlSec == 600);
    assert(decoded.headline == "ssh-agent healthy");
}
