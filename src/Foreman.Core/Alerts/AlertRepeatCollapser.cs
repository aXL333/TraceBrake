using Foreman.Core.Models;
using System.Text.RegularExpressions;

namespace Foreman.Core.Alerts;

/// <summary>Config for detection-level repeat collapsing of command alerts.</summary>
public sealed class RepeatCollapseSettings
{
    /// <summary>Collapse repeats of the SAME command alert (rule + normalized command line + harness tree) into
    /// the existing alert instead of raising a new one each time the process respawns. Off = every hit is a new alert.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Sliding window (seconds): a hit arriving within this long of the previous hit of the same key is a repeat.
    /// A supervisor respawning a tunnel every 16s therefore stays ONE alert for as long as it keeps respawning;
    /// once it has been quiet for the full window, the next hit raises a fresh alert.
    /// </summary>
    public int WindowSeconds { get; set; } = 600;

    /// <summary>Clamped window every consumer must use (30s .. 24h).</summary>
    public int EffectiveWindowSeconds => Math.Clamp(WindowSeconds, 30, 86_400);
}

/// <summary>What the collapser decided for one observed command alert.</summary>
public enum RepeatDecision
{
    /// <summary>First sighting of this key in the window (or collapsing is off / the hit is Critical / an escalation): raise it.</summary>
    Raise,
    /// <summary>A repeat of an alert still inside the window: the existing alert was updated, do NOT publish a new one.</summary>
    Collapsed,
}

/// <summary>One entry of a periodic rollup: what was folded into an existing alert since the last flush.</summary>
public sealed record RepeatRollup(
    string AlertId,
    string RuleId,
    string Key,
    int RepeatsSinceLastFlush,
    int TotalRepeats,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen,
    int LastPid,
    bool Acknowledged);

/// <summary>
/// DETECTION-level repeat collapse for command alerts. The notification governor (<see cref="AlertCadenceGovernor"/>)
/// quiets only the popup — a benign loop (a supervisor respawning the same <c>ssh -R</c> tunnel every 16 s) still
/// became a new alert per process, so the active-alert count, the tray status and the event log all drowned in one
/// condition (3,448 <c>net-013</c> events in a day from one command line). This sits in front of publish:
///
///   • Key = rule id + normalized command line (pids / timestamps / nonces stripped, see
///     <see cref="NormalizeCommandLine"/>) + the harness tree the process belongs to. A different tunnel, a different
///     rule or a different harness instance is a different alert — one flood can never absorb another signal.
///   • A hit within <see cref="RepeatCollapseSettings.WindowSeconds"/> (sliding, measured from the LAST hit) of the
///     existing alert increments <see cref="ForemanEvent.RepeatCount"/> / <see cref="ForemanEvent.LastSeen"/> on
///     that alert and is NOT published. The existing alert keeps its id, so operator acknowledgement sticks: once
///     acknowledged, the respawning tunnel stays quiet (no new event, no toast) for as long as it keeps respawning.
///   • Severity always wins: a Critical hit is never collapsed, and a repeat whose severity is HIGHER than the alert
///     it would fold into (an escalated detection) raises on its own.
///   • Nothing is erased: <see cref="Flush"/> hands the periodic rollup the counts (alert id, ×N, first/last seen,
///     last pid) so the event log carries a compact "repeat ×N" record instead of N copies.
///
/// Stateful + thread-safe; clock injected for tests.
/// </summary>
public sealed class AlertRepeatCollapser
{
    private sealed class Entry
    {
        public required CommandAlertEvent Alert;
        public required DateTimeOffset FirstSeen;
        public DateTimeOffset LastSeen;
        public int PendingRepeats;
        public int LastPid;
    }

    private readonly RepeatCollapseSettings _settings;
    private readonly Func<DateTimeOffset> _now;
    private readonly object _lock = new();
    private readonly Dictionary<string, Entry> _open = new(StringComparer.Ordinal);

    public AlertRepeatCollapser(RepeatCollapseSettings settings, Func<DateTimeOffset>? now = null)
    {
        _settings = settings;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>The collapse key for a rule + command line + harness tree. Public so tests and diagnostics can reason about it.</summary>
    public static string BuildKey(string ruleId, string commandLine, string? harnessTreeKey)
        => $"{ruleId.Trim().ToLowerInvariant()}|{NormalizeCommandLine(commandLine)}|{(string.IsNullOrWhiteSpace(harnessTreeKey) ? "unattributed" : harnessTreeKey.Trim())}";

    /// <summary>
    /// Decide whether <paramref name="candidate"/> (a freshly detected, NOT yet published command alert) is a repeat
    /// of an alert still open in the window. On <see cref="RepeatDecision.Collapsed"/> the existing alert has been
    /// updated in place (repeat count, last-seen) and the caller must not publish the candidate.
    /// </summary>
    public RepeatDecision Observe(CommandAlertEvent candidate, string? harnessTreeKey)
    {
        if (!_settings.Enabled) return RepeatDecision.Raise;
        if (candidate.Severity >= ForemanSeverity.Critical) return RepeatDecision.Raise;   // never collapse a Critical

        var key = BuildKey(candidate.RuleId, candidate.CommandLine, harnessTreeKey);
        var window = TimeSpan.FromSeconds(_settings.EffectiveWindowSeconds);
        lock (_lock)
        {
            var now = _now();
            if (_open.TryGetValue(key, out var entry) && now - entry.LastSeen <= window)
            {
                // An escalated repeat (higher severity than the alert it would fold into) must surface on its own —
                // collapsing it would hide the escalation behind a lower-severity alert.
                if (candidate.Severity > entry.Alert.Severity)
                {
                    _open[key] = NewEntry(candidate, now);
                    return RepeatDecision.Raise;
                }

                entry.LastSeen = now;
                entry.PendingRepeats++;
                entry.LastPid = candidate.ProcessId;
                entry.Alert.RepeatCount = (entry.Alert.RepeatCount ?? 0) + 1;
                entry.Alert.LastSeen = candidate.Timestamp;
                return RepeatDecision.Collapsed;
            }

            _open[key] = NewEntry(candidate, now);
            return RepeatDecision.Raise;
        }
    }

    private static Entry NewEntry(CommandAlertEvent alert, DateTimeOffset now)
        => new() { Alert = alert, FirstSeen = now, LastSeen = now, LastPid = alert.ProcessId };

    /// <summary>
    /// Per-alert repeat counts folded since the last flush (and resets the per-flush counters). Also drops entries
    /// that have aged past the window so a long-lived process doesn't accrue every transient command forever.
    /// </summary>
    public IReadOnlyList<RepeatRollup> Flush()
    {
        lock (_lock)
        {
            var now = _now();
            var window = TimeSpan.FromSeconds(_settings.EffectiveWindowSeconds);
            var result = new List<RepeatRollup>();
            foreach (var (key, entry) in _open.ToList())
            {
                if (entry.PendingRepeats > 0)
                {
                    result.Add(new RepeatRollup(
                        entry.Alert.Id, entry.Alert.RuleId, key, entry.PendingRepeats,
                        entry.Alert.RepeatCount ?? 0, entry.FirstSeen, entry.LastSeen, entry.LastPid,
                        entry.Alert.Acknowledged));
                    entry.PendingRepeats = 0;
                }
                if (now - entry.LastSeen > window) _open.Remove(key);
            }
            return result;
        }
    }

    /// <summary>Diagnostic: number of keys currently tracked.</summary>
    public int OpenKeyCount { get { lock (_lock) return _open.Count; } }

    // ── Command-line normalization ────────────────────────────────────────────────────────────────────────────
    //
    // Strips the parts of a command line that change on every respawn but don't change WHAT it does, so a
    // supervisor loop keys to one alert. Deliberately conservative: ports, hosts, paths and flags are kept (a
    // different tunnel endpoint IS a different alert). Stripped: ISO/clock timestamps, epoch-ish integers (10+
    // digits), GUIDs, long hex nonces, and explicit pid-style arguments.

    private static readonly Regex _isoTimestamp = new(
        @"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?)?\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _clockTime = new(@"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b", RegexOptions.Compiled);
    private static readonly Regex _guid = new(
        @"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _longHex = new(
        @"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{16,}\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _epochish = new(@"\b\d{10,}\b", RegexOptions.Compiled);
    private static readonly Regex _pidArg = new(
        @"(?<=(?:^|[\s""'])(?:--?|/)(?:pid|ppid|parent-?pid|process-?id|parent-?process-?id)(?:[=:]|\s+))\d+\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _pidKv = new(@"\bpid\s*(?:[=:]\s*|\s+)\d+\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _whitespace = new(@"\s+", RegexOptions.Compiled);

    public static string NormalizeCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return "";
        var s = commandLine.Trim();
        s = _pidArg.Replace(s, "<pid>");
        s = _pidKv.Replace(s, "pid=<pid>");
        s = _isoTimestamp.Replace(s, "<ts>");
        s = _clockTime.Replace(s, "<ts>");
        s = _guid.Replace(s, "<guid>");
        s = _longHex.Replace(s, "<hex>");
        s = _epochish.Replace(s, "<num>");
        s = _whitespace.Replace(s, " ");
        return s.ToLowerInvariant();
    }
}
