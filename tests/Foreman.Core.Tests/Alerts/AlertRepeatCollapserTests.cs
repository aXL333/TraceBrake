using Foreman.Core.Alerts;
using Foreman.Core.Events;
using Foreman.Core.Models;
using System.Text.Json;

namespace Foreman.Core.Tests.Alerts;

public sealed class AlertRepeatCollapserTests
{
    private sealed class Clock
    {
        public DateTimeOffset Now = DateTimeOffset.UnixEpoch;
        public DateTimeOffset Read() => Now;
        public void Advance(TimeSpan d) => Now += d;
    }

    // The real flood: a hidden supervisor respawning the same reverse tunnel every ~16s (3,448 net-013 events/day).
    private const string Tunnel =
        "\"C:\\Windows\\System32\\OpenSSH\\ssh.exe\" -N -T -o ServerAliveInterval=15 -R 127.0.0.1:18768:127.0.0.1:18769 root@192.168.0.183";

    private static (AlertRepeatCollapser c, Clock clk) Make(int window = 600, bool enabled = true)
    {
        var clk = new Clock();
        var c = new AlertRepeatCollapser(new RepeatCollapseSettings { Enabled = enabled, WindowSeconds = window }, clk.Read);
        return (c, clk);
    }

    private static CommandAlertEvent Hit(Clock clk, int pid, string cmd = Tunnel, string rule = "net-013",
        ForemanSeverity sev = ForemanSeverity.Medium)
        => new(clk.Now, sev, $"ssh.exe (pid {pid})", $"[{rule}] ssh tunnel or port forward established: {cmd}",
            cmd, rule, "ssh tunnel or port forward established", "desc", "guidance", pid);

    [Fact]   // the headline case: a respawn loop inside the window is ONE alert, with the count on it
    public void Respawn_Loop_Collapses_Into_The_First_Alert()
    {
        var (c, clk) = Make();
        var first = Hit(clk, 100);
        Assert.Equal(RepeatDecision.Raise, c.Observe(first, "codex-pid:1"));

        for (var i = 1; i <= 50; i++)
        {
            clk.Advance(TimeSpan.FromSeconds(16));
            Assert.Equal(RepeatDecision.Collapsed, c.Observe(Hit(clk, 100 + i), "codex-pid:1"));
        }

        Assert.Equal(50, first.RepeatCount);
        Assert.Equal(clk.Now, first.LastSeen);
        Assert.Equal(1, c.OpenKeyCount);
    }

    [Fact]   // the window SLIDES from the last hit: 16s respawns never let it expire, however long they go on
    public void Window_Slides_From_Last_Hit()
    {
        var (c, clk) = Make(window: 60);
        c.Observe(Hit(clk, 1), null);
        for (var i = 0; i < 20; i++)        // 20 × 50s = 1000s of continuous respawn, each inside 60s of the last
        {
            clk.Advance(TimeSpan.FromSeconds(50));
            Assert.Equal(RepeatDecision.Collapsed, c.Observe(Hit(clk, 2 + i), null));
        }
        clk.Advance(TimeSpan.FromSeconds(61));   // quiet for a full window → the next hit is a fresh alert
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 99), null));
    }

    [Fact]   // Critical is NEVER collapsed, even for an identical key already open
    public void Critical_Repeat_Is_Never_Collapsed()
    {
        var (c, clk) = Make();
        var first = Hit(clk, 1, sev: ForemanSeverity.Critical);
        Assert.Equal(RepeatDecision.Raise, c.Observe(first, null));
        clk.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 2, sev: ForemanSeverity.Critical), null));
        Assert.Null(first.RepeatCount);
    }

    [Fact]   // an ESCALATED repeat (higher severity than the open alert) raises on its own; later equal hits fold into IT
    public void Escalated_Repeat_Raises_And_Becomes_The_Open_Alert()
    {
        var (c, clk) = Make();
        var medium = Hit(clk, 1, sev: ForemanSeverity.Medium);
        Assert.Equal(RepeatDecision.Raise, c.Observe(medium, null));
        clk.Advance(TimeSpan.FromSeconds(10));
        var high = Hit(clk, 2, sev: ForemanSeverity.High);
        Assert.Equal(RepeatDecision.Raise, c.Observe(high, null));
        clk.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(RepeatDecision.Collapsed, c.Observe(Hit(clk, 3, sev: ForemanSeverity.High), null));
        Assert.Null(medium.RepeatCount);
        Assert.Equal(1, high.RepeatCount);
    }

    [Fact]   // a lower-severity repeat still folds into a higher-severity open alert (it adds nothing new)
    public void Lower_Severity_Repeat_Folds_Into_Higher_Open_Alert()
    {
        var (c, clk) = Make();
        var high = Hit(clk, 1, sev: ForemanSeverity.High);
        c.Observe(high, null);
        clk.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(RepeatDecision.Collapsed, c.Observe(Hit(clk, 2, sev: ForemanSeverity.Medium), null));
        Assert.Equal(1, high.RepeatCount);
    }

    [Fact]   // the key is PER harness tree: the same tunnel from two harness instances is two alerts
    public void Key_Is_Per_Harness_Tree()
    {
        var (c, clk) = Make();
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 1), "codex:111"));
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 2), "claude-code:222"));
        Assert.Equal(RepeatDecision.Collapsed, c.Observe(Hit(clk, 3), "codex:111"));
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 4), null));    // unattributed is its own tree
        Assert.Equal(RepeatDecision.Collapsed, c.Observe(Hit(clk, 5), ""));  // "" == null == unattributed
    }

    [Fact]   // a DIFFERENT tunnel (other port / host) or a different rule is a different alert — ports are kept
    public void Different_Rule_Or_Endpoint_Is_A_Different_Alert()
    {
        var (c, clk) = Make();
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 1), null));
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 2, cmd: Tunnel.Replace("18768", "18770")), null));
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 3, cmd: Tunnel.Replace("192.168.0.183", "192.168.0.184")), null));
        Assert.Equal(RepeatDecision.Raise, c.Observe(Hit(clk, 4, rule: "net-014"), null));
        Assert.Equal(4, c.OpenKeyCount);
    }

    [Fact]   // acknowledged alerts keep absorbing repeats: no new event → no re-toast while the loop keeps respawning
    public void Acknowledged_Alert_Keeps_Absorbing_Repeats_Silently()
    {
        var (c, clk) = Make();
        var first = Hit(clk, 1);
        c.Observe(first, null);
        first.Acknowledged = true;                 // operator dismissed it
        for (var i = 0; i < 10; i++)
        {
            clk.Advance(TimeSpan.FromSeconds(16));
            Assert.Equal(RepeatDecision.Collapsed, c.Observe(Hit(clk, 2 + i), null));
        }
        Assert.True(first.Acknowledged);           // still acked — inactive for tray/dashboard/MCP
        Assert.False(AlertActivity.IsActive(first));
        var roll = Assert.Single(c.Flush());
        Assert.True(roll.Acknowledged);
        Assert.Equal(10, roll.RepeatsSinceLastFlush);
    }

    [Fact]   // Flush is the compact "repeat ×N" record: per-alert counts since last flush + running totals, then resets
    public void Flush_Reports_Counts_And_Resets()
    {
        var (c, clk) = Make();
        var first = Hit(clk, 100);
        c.Observe(first, "codex:1");
        clk.Advance(TimeSpan.FromSeconds(16)); c.Observe(Hit(clk, 101), "codex:1");
        clk.Advance(TimeSpan.FromSeconds(16)); c.Observe(Hit(clk, 102), "codex:1");

        var r = Assert.Single(c.Flush());
        Assert.Equal(first.Id, r.AlertId);
        Assert.Equal("net-013", r.RuleId);
        Assert.Equal(2, r.RepeatsSinceLastFlush);
        Assert.Equal(2, r.TotalRepeats);
        Assert.Equal(102, r.LastPid);
        Assert.Equal(DateTimeOffset.UnixEpoch, r.FirstSeen);
        Assert.Equal(clk.Now, r.LastSeen);
        Assert.False(r.Acknowledged);

        Assert.Empty(c.Flush());                   // drained

        clk.Advance(TimeSpan.FromSeconds(16)); c.Observe(Hit(clk, 103), "codex:1");
        var r2 = Assert.Single(c.Flush());
        Assert.Equal(1, r2.RepeatsSinceLastFlush);
        Assert.Equal(3, r2.TotalRepeats);          // running total survives the flush
    }

    [Fact]   // Flush GC: a key that has been quiet for a full window is dropped (no unbounded growth)
    public void Flush_Drops_Expired_Keys()
    {
        var (c, clk) = Make(window: 60);
        c.Observe(Hit(clk, 1), null);
        c.Observe(Hit(clk, 2, rule: "net-014"), null);
        Assert.Equal(2, c.OpenKeyCount);
        clk.Advance(TimeSpan.FromSeconds(61));
        c.Flush();
        Assert.Equal(0, c.OpenKeyCount);
    }

    [Fact]   // disabled → every hit raises, nothing is mutated
    public void Disabled_Always_Raises()
    {
        var (c, clk) = Make(enabled: false);
        var first = Hit(clk, 1);
        for (var i = 0; i < 5; i++) Assert.Equal(RepeatDecision.Raise, c.Observe(i == 0 ? first : Hit(clk, i), null));
        Assert.Null(first.RepeatCount);
        Assert.Empty(c.Flush());
    }

    [Theory]   // normalization strips what changes per respawn (pids, timestamps, nonces) and keeps what identifies the action
    [InlineData("foo --pid 1234 --log 2026-10-09T21:14:03.123Z", "foo --pid <pid> --log <ts>")]
    [InlineData("foo --pid=1234 /ppid:77 -ProcessId 9", "foo --pid=<pid> /ppid:<pid> -processid <pid>")]
    [InlineData("worker pid=4521 started 21:14:03", "worker pid=<pid> started <ts>")]
    [InlineData("job --id 3f2504e0-4f89-11d3-9a0c-0305e82c3301 --nonce deadbeefcafebabe01", "job --id <guid> --nonce <hex>")]
    [InlineData("run --epoch 1760044443123", "run --epoch <num>")]
    [InlineData("  ssh   -R  127.0.0.1:18768:127.0.0.1:18769   root@192.168.0.183 ", "ssh -r 127.0.0.1:18768:127.0.0.1:18769 root@192.168.0.183")]
    [InlineData("curl -p 8080 http://host:3000/v1", "curl -p 8080 http://host:3000/v1")]   // ports are NOT pids
    public void NormalizeCommandLine_Strips_Volatile_Parts_Only(string raw, string expected)
        => Assert.Equal(expected, AlertRepeatCollapser.NormalizeCommandLine(raw));

    [Fact]   // two respawns of the real tunnel with different parent-pid / timestamp decorations key identically
    public void BuildKey_Is_Stable_Across_Respawns()
    {
        var a = AlertRepeatCollapser.BuildKey("net-013", Tunnel + " # spawned 2026-10-09T21:14:03Z by pid 4521", "codex:1");
        var b = AlertRepeatCollapser.BuildKey("NET-013", Tunnel + "  # spawned 2026-10-10T03:40:19Z by pid 9988", " codex:1 ");
        Assert.Equal(a, b);
    }

    [Fact]   // the new fields must not disturb the log chain: an unrepeated event canonicalizes WITHOUT them
    public void Unrepeated_Event_Canonicalizes_Without_Repeat_Fields()
    {
        var clk = new Clock();
        var evt = Hit(clk, 1);
        var canonical = LogChain.Canonicalize(evt, new JsonSerializerOptions { WriteIndented = false });
        Assert.DoesNotContain("RepeatCount", canonical);
        Assert.DoesNotContain("LastSeen", canonical);

        // ...and a repeated one round-trips the fields through the polymorphic serializer.
        evt.RepeatCount = 7;
        evt.LastSeen = clk.Now;
        var json = JsonSerializer.Serialize<ForemanEvent>(evt);
        var back = JsonSerializer.Deserialize<ForemanEvent>(json)!;
        Assert.Equal(7, back.RepeatCount);
        Assert.Equal(clk.Now, back.LastSeen);
    }

    [Fact]   // the new setting must not trip the deny-by-default settings seal on upgrade: defaults add no key
    public void RepeatCollapse_Defaults_Do_Not_Add_Keys_To_Sealed_Projection()
    {
        var defaults = new Foreman.Core.Settings.ForemanSettings();
        var projection = Foreman.Core.Settings.SettingsSeal.SecurityProjection(defaults);
        Assert.DoesNotContain("RepeatCollapse", projection);
        Assert.DoesNotContain("RepeatCollapse", JsonSerializer.Serialize(defaults));
        var restored = JsonSerializer.Deserialize<Foreman.Core.Settings.ForemanSettings>(projection)!;
        Assert.Equal(projection, Foreman.Core.Settings.SettingsSeal.SecurityProjection(restored));
        Assert.Equal(Foreman.Core.Settings.SettingsSealVerdict.Sealed,
            Foreman.Core.Settings.SettingsSeal.Verify(restored, Foreman.Core.Settings.SettingsSeal.Compute(defaults, "test-secret"), "test-secret"));

        // ...while an operator-set value IS sealed (persisted + projected) like every other setting.
        defaults.RepeatCollapse = new RepeatCollapseSettings { WindowSeconds = 1200 };
        Assert.Contains("RepeatCollapse", Foreman.Core.Settings.SettingsSeal.SecurityProjection(defaults));
    }

    [Fact]   // concurrency: the WMI callback runs detections on the thread pool — parallel repeats must count exactly
    public void Observe_Is_Thread_Safe()
    {
        var (c, clk) = Make();
        var first = Hit(clk, 1);
        c.Observe(first, null);
        Parallel.For(0, 500, i => c.Observe(Hit(clk, 10 + i), null));
        Assert.Equal(500, first.RepeatCount);
        Assert.Equal(500, Assert.Single(c.Flush()).RepeatsSinceLastFlush);
    }
}
