// DATN Privacy Lightweight Wakeup V2.
// Windows .NET Framework 4.x console executable compiled once at install time.
// Replaces ONLY the PowerShell Wazuh AR wakeup. Does NOT change V4 Backup,
// Coordinator V1, Gate V2, Manager rules, SMTP, or backup state.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

internal static class DatnPrivacyBackupWakeupV2
{
    private const string Root = @"C:\DATN-Backup";
    private const string Queue = @"C:\DATN-Backup\state\privacy_backup_events";
    private const string Log = @"C:\DATN-Backup\logs\privacy_backup_wakeup_v1.jsonl";
    private const string TaskName = "DATN-Privacy-AutoBackup";
    private const int MaxLine = 1048576;

    private static JavaScriptSerializer Json()
    {
        JavaScriptSerializer s = new JavaScriptSerializer();
        s.MaxJsonLength = MaxLine;
        s.RecursionLimit = 32;
        return s;
    }

    private static Dictionary<string, object> Obj(object val, string name)
    {
        Dictionary<string, object> data = val as Dictionary<string, object>;
        if (data == null) throw new InvalidDataException("MISSING_OR_BAD_" + name);
        return data;
    }

    private static object Field(Dictionary<string, object> data, string key)
    {
        object value;
        if (!data.TryGetValue(key, out value)) throw new InvalidDataException("MISSING_" + key);
        return value;
    }

    private static string FieldString(Dictionary<string, object> data, string key)
    {
        object value = Field(data, key);
        string str = value as string;
        if (str != null) return str;
        if (value is int || value is long || value is double)
            return Convert.ToString(value, CultureInfo.InvariantCulture);
        throw new InvalidDataException("BAD_TYPE_" + key);
    }

    private class Decision
    {
        public string Kind;
        public string AlertId;
        public string RuleId;
    }

    private static Decision Evaluate(string raw)
    {
        if (String.IsNullOrWhiteSpace(raw) || raw.Length > MaxLine)
            throw new InvalidDataException("INVALID_ACTIVE_RESPONSE_INPUT");
        Dictionary<string, object> message = Obj(Json().DeserializeObject(raw), "MESSAGE");
        string command = FieldString(message, "command");
        if (command != "add") return new Decision { Kind = "IGNORED_NON_ADD" };

        Dictionary<string, object> parameters = Obj(Field(message, "parameters"), "PARAMETERS");
        Dictionary<string, object> alert = Obj(Field(parameters, "alert"), "ALERT");
        Dictionary<string, object> rule = Obj(Field(alert, "rule"), "RULE");
        Dictionary<string, object> agent = Obj(Field(alert, "agent"), "AGENT");
        Dictionary<string, object> syscheck = Obj(Field(alert, "syscheck"), "SYSCHECK");
        string ruleId = FieldString(rule, "id");
        string agentId = FieldString(agent, "id");
        string alertId = FieldString(alert, "id");
        string path = FieldString(syscheck, "path");
        if (agentId != "001") return new Decision { Kind = "IGNORED_OTHER_AGENT" };
        if (ruleId != "554" && ruleId != "100420")
            return new Decision { Kind = "IGNORED_OTHER_RULE" };
        if (!Regex.IsMatch(path, @"^c:\\fim-lab\\privacy\\[^\r\n]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            return new Decision { Kind = "IGNORED_OUTSIDE_PRIVACY" };
        if (Regex.IsMatch(path, @"(?:^|\\)\.\.(?:\\|$)", RegexOptions.CultureInvariant))
            return new Decision { Kind = "IGNORED_OUTSIDE_PRIVACY" };
        if (!Regex.IsMatch(alertId, @"^[0-9]+\.[0-9]+$", RegexOptions.CultureInvariant))
            throw new InvalidDataException("INVALID_ALERT_ID");
        return new Decision { Kind = "QUEUE", AlertId = alertId, RuleId = ruleId };
    }

    private static string ReadInput()
    {
        StringBuilder buffer = new StringBuilder();
        for (int i = 0; i <= MaxLine; ++i)
        {
            int next = Console.In.Read();
            if (next == -1 || next == '\n') return buffer.ToString().TrimEnd('\r');
            buffer.Append((char)next);
        }
        throw new InvalidDataException("ACTIVE_RESPONSE_INPUT_TOO_LARGE");
    }

    private static string UtcNow()
    {
        return DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
    }

    private static void Record(string status, string detail)
    {
        try
        {
            var item = new Dictionary<string, object>();
            item["time_utc"] = UtcNow();
            item["status"] = status;
            item["detail"] = detail;
            string line = Json().Serialize(item) + "\n";
            File.AppendAllText(Log, line, new UTF8Encoding(false));
        }
        catch { /* diagnostics must not modify the outcome of a durable request */ }
    }

    private static void CheckQueue()
    {
        if (!Directory.Exists(Queue)) throw new DirectoryNotFoundException("BACKUP_EVENT_QUEUE_NOT_INSTALLED");
        if ((File.GetAttributes(Queue) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("EVENT_QUEUE_REPARSE_POINT");
        if (!File.Exists(Path.Combine(Root, "datn_privacy_backup_gate_v2.exe")))
            throw new FileNotFoundException("LIGHTWEIGHT_GATE_V2_MISSING");
    }

    private static bool StoreEvent(Decision decision)
    {
        string target = Path.Combine(Queue, decision.AlertId + ".json");
        var payload = new Dictionary<string, object>();
        payload["alert_id"] = decision.AlertId;
        payload["rule_id"] = decision.RuleId;
        payload["received_utc"] = UtcNow();
        byte[] bytes = new UTF8Encoding(false).GetBytes(Json().Serialize(payload));
        try
        {
            using (FileStream file = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes, 0, bytes.Length);
                file.Flush(true);
            }
            return true;
        }
        catch (IOException)
        {
            if (!File.Exists(target)) throw;
            // Same-id collision is allowed ONLY if it is the same alert and rule.
            if ((File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("DUPLICATE_REPARSE_POINT");
            FileInfo info = new FileInfo(target);
            if (info.Length > 4096) throw new IOException("DUPLICATE_REQUEST_TOO_LARGE");
            Dictionary<string, object> prior = Obj(Json().DeserializeObject(File.ReadAllText(target)), "PRIOR_REQUEST");
            if (FieldString(prior, "alert_id") != decision.AlertId ||
                FieldString(prior, "rule_id") != decision.RuleId)
                throw new IOException("DUPLICATE_REQUEST_CONTENT_MISMATCH");
            return false;
        }
    }

    private static int WakeTask()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        ProcessStartInfo psi = new ProcessStartInfo();
        psi.FileName = Path.Combine(windows, @"System32\schtasks.exe");
        psi.Arguments = "/run /tn \"" + TaskName + "\"";
        psi.WorkingDirectory = Root;
        psi.CreateNoWindow = true;
        psi.UseShellExecute = false;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        using (Process child = Process.Start(psi))
        {
            if (child == null) throw new IOException("SCHTASKS_PROCESS_NOT_STARTED");
            // Small schtasks output; drain both streams before waiting.
            child.StandardOutput.ReadToEnd();
            child.StandardError.ReadToEnd();
            child.WaitForExit();
            return child.ExitCode;
        }
    }

    private static int SelfTest()
    {
        string valid = "{\"command\":\"add\",\"parameters\":{\"alert\":{\"id\":\"123456.789\",\"rule\":{\"id\":\"100420\"},\"agent\":{\"id\":\"001\"},\"syscheck\":{\"path\":\"c:\\\\fim-lab\\\\privacy\\\\test.txt\"}}}}";
        Decision d = Evaluate(valid);
        if (d.Kind != "QUEUE" || d.AlertId != "123456.789") return 31;
        if (Evaluate(valid.Replace("\"add\"", "\"delete\"")).Kind != "IGNORED_NON_ADD") return 32;
        if (Evaluate(valid.Replace("\"100420\"", "\"100421\"")).Kind != "IGNORED_OTHER_RULE") return 33;
        if (Evaluate(valid.Replace("privacy", "elsewhere")).Kind != "IGNORED_OUTSIDE_PRIVACY") return 34;
        Console.WriteLine("WAKEUP_V2_SELF_TEST=PASS");
        Console.WriteLine("EVENT_QUEUED=NO");
        Console.WriteLine("BACKUP_EXECUTED=NO");
        return 0;
    }

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 1 && args[0] == "--self-test") return SelfTest();
            if (args.Length > 1 || (args.Length == 1 && args[0] != "--validate")) return 2;
            Decision decision = Evaluate(ReadInput());
            if (args.Length == 1)
            {
                Console.WriteLine("WAKEUP_V2_VALIDATION=" + decision.Kind);
                Console.WriteLine("EVENT_QUEUED=NO");
                Console.WriteLine("BACKUP_EXECUTED=NO");
                return 0;
            }
            if (decision.Kind != "QUEUE")
            {
                Console.WriteLine(decision.Kind + "=YES");
                return 0;
            }
            CheckQueue();
            if (!StoreEvent(decision))
            {
                Record("DUPLICATE", decision.AlertId);
                Console.WriteLine("ALERT_ALREADY_QUEUED=YES");
                return 0;
            }
            int code = WakeTask();
            if (code != 0)
            {
                Record("QUEUED_WAKEUP_FAILED", decision.AlertId);
                Console.WriteLine("BACKUP_EVENT_DURABLY_QUEUED=YES");
                return 1;
            }
            Record("QUEUED_AND_TRIGGERED", decision.AlertId);
            Console.WriteLine("BACKUP_TASK_WAKEUP=PASS");
            return 0;
        }
        catch (Exception ex)
        {
            Record("ERROR", ex.GetType().Name + ":" + ex.Message);
            Console.Error.WriteLine("WAZUH_BACKUP_WAKEUP_FAILED: " + ex.GetType().Name + ":" + ex.Message);
            return 1;
        }
    }
}
