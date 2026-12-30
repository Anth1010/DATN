// DATN Privacy Lightweight Gate V2
// .NET Framework 4.x executable built once on Windows PowerShell 5.1.
// IMPORTANT: this gate is ONLY a launch decision. V1 Coordinator alone runs Backup V4
// and owns the mutex, transaction state, five-minute clock, and durable event queue.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;

internal static class DatnPrivacyBackupGateV2
{
    private const string Root = @"C:\DATN-Backup";
    private const string Queue = @"C:\DATN-Backup\state\privacy_backup_events";
    private const string Clock = @"C:\DATN-Backup\state\privacy_backup_clock_v1.json";
    private const string Coordinator = @"C:\DATN-Backup\datn_privacy_backup_coordinator_v1.ps1";
    private const string Schema = "DATN_PRIVACY_BACKUP_CLOCK_V1";
    private const double PeriodSeconds = 300.0;

    private static bool TryReadJsonField(string json, string field, out string value)
    {
        value = null;
        Match m = Regex.Match(json, "\"" + Regex.Escape(field) + "\"\\s*:\\s*\"([^\"]+)\"", RegexOptions.CultureInvariant);
        if (!m.Success) return false;
        value = m.Groups[1].Value;
        return true;
    }

    private static bool TryParseUtc(string raw, out DateTimeOffset value)
    {
        return DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out value);
    }

    // False only when a fully valid clock proves that the backup is not due.
    // Every missing/invalid/unsafe state is fail-open to the existing Coordinator.
    private static bool ClockRequiresRun(string json, DateTimeOffset now, out string reason)
    {
        string schema, lastRaw, nextRaw;
        if (!TryReadJsonField(json, "schema", out schema) || schema != Schema ||
            !TryReadJsonField(json, "last_success_utc", out lastRaw) ||
            !TryReadJsonField(json, "next_due_utc", out nextRaw))
        {
            reason = "INVALID_CLOCK_FORMAT";
            return true;
        }
        DateTimeOffset last, next;
        if (!TryParseUtc(lastRaw, out last) || !TryParseUtc(nextRaw, out next) ||
            Math.Abs((next - last).TotalSeconds - PeriodSeconds) > 1.0 ||
            last > now.AddMinutes(1))
        {
            reason = "INVALID_CLOCK_VALUES";
            return true;
        }
        if (now >= next)
        {
            reason = "PERIODIC_DUE";
            return true;
        }
        reason = "NOT_DUE";
        return false;
    }

    private static bool ShouldRun(out string reason)
    {
        if (!File.Exists(Coordinator))
        {
            reason = "COORDINATOR_MISSING";
            return true;
        }
        if (!Directory.Exists(Queue))
        {
            reason = "EVENT_QUEUE_MISSING";
            return true;
        }
        // Never consume events here. Coordinator controls event archiving after V4 success.
        using (System.Collections.Generic.IEnumerator<string> e =
            Directory.EnumerateFiles(Queue, "*.json", SearchOption.TopDirectoryOnly).GetEnumerator())
        {
            if (e.MoveNext())
            {
                reason = "FIM_EVENT_PENDING";
                return true;
            }
        }
        if (!File.Exists(Clock))
        {
            reason = "CLOCK_MISSING";
            return true;
        }
        FileInfo info = new FileInfo(Clock);
        if (info.Length > 16384)
        {
            reason = "CLOCK_TOO_LARGE";
            return true;
        }
        return ClockRequiresRun(File.ReadAllText(Clock), DateTimeOffset.UtcNow, out reason);
    }

    private static int RunCoordinator()
    {
        ProcessStartInfo psi = new ProcessStartInfo();
        psi.FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            @"System32\WindowsPowerShell\v1.0\powershell.exe");
        psi.Arguments = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + Coordinator + "\"";
        psi.CreateNoWindow = true;
        psi.UseShellExecute = false;
        psi.WorkingDirectory = Root;
        using (Process child = Process.Start(psi))
        {
            if (child == null) return 12;
            child.WaitForExit();
            return child.ExitCode;
        }
    }

    private static int SelfTest()
    {
        DateTimeOffset t = new DateTimeOffset(2026, 11, 3, 4, 0, 0, TimeSpan.Zero);
        string good = "{\"schema\":\"DATN_PRIVACY_BACKUP_CLOCK_V1\",\"last_success_utc\":\"2026-11-03T04:00:00Z\",\"next_due_utc\":\"2026-11-03T04:05:00Z\"}";
        string reason;
        if (ClockRequiresRun(good, t.AddMinutes(4), out reason) || reason != "NOT_DUE") return 31;
        if (!ClockRequiresRun(good, t.AddMinutes(5), out reason) || reason != "PERIODIC_DUE") return 32;
        if (!ClockRequiresRun("{}", t.AddMinutes(4), out reason) || reason != "INVALID_CLOCK_FORMAT") return 33;
        string broken = good.Replace("04:05:00Z", "04:08:00Z");
        if (!ClockRequiresRun(broken, t.AddMinutes(4), out reason) || reason != "INVALID_CLOCK_VALUES") return 34;
        Console.WriteLine("GATE_SELF_TEST=PASS");
        Console.WriteLine("BACKUP_EXECUTED=NO");
        return 0;
    }

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 1 && args[0] == "--self-test") return SelfTest();
            if (args.Length > 1 || (args.Length == 1 && args[0] != "--probe")) return 2;
            string reason;
            bool due = ShouldRun(out reason);
            if (args.Length == 1)
            {
                Console.WriteLine("GATE_DECISION=" + (due ? "RUN" : "SKIP"));
                Console.WriteLine("GATE_REASON=" + reason);
                Console.WriteLine("COORDINATOR_EXECUTED=NO");
                return 0;
            }
            if (!due) return 0;
            return RunCoordinator();
        }
        catch (Exception ex)
        {
            // Fail open: Coordinator owns validation, mutex and authoritative audit.
            try
            {
                Console.Error.WriteLine("GATE_FALLBACK=" + ex.GetType().Name);
                if (args.Length == 0) return RunCoordinator();
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("GATE_COORDINATOR_FAILED=" + e.GetType().Name);
            }
            return 20;
        }
    }
}
