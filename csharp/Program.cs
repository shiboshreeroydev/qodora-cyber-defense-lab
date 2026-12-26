// Qodora Cyber Defense Lab - C# Windows/system audit (no NuGet packages)
// Usage: dotnet run --project csharp
// Lists listening TCP ports, running process count, and flags known
// remote-access / suspicious process names for defender review.
// Designed and developed by Shiboshree Roy.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.IO;
using System.Text;

class Program
{
    static void Main(string[] args)
    {
        var listeners = new SortedSet<int>();
        try
        {
            foreach (var ep in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners())
                listeners.Add(ep.Port);
        }
        catch (Exception ex) { Console.Error.WriteLine("listener audit unavailable: " + ex.Message); }

        var watch = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "mimikatz", "psexec", "nc", "ncat", "anydesk", "teamviewer", "ngrok" };
        var flagged = new List<string>();
        int processCount = 0;
        foreach (var p in Process.GetProcesses())
        {
            processCount++;
            try { if (watch.Contains(p.ProcessName)) flagged.Add(p.ProcessName + " (pid " + p.Id + ")"); }
            catch { /* process exited */ }
        }

        string selfHash = "";
        try
        {
            using var sha = SHA256.Create();
            using var fs = File.OpenRead(typeof(Program).Assembly.Location);
            selfHash = Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
        }
        catch { selfHash = "unavailable"; }

        Console.WriteLine("{");
        Console.WriteLine("  \"engine\": \"csharp\",");
        Console.WriteLine("  \"os\": \"" + Environment.OSVersion + "\",");
        Console.WriteLine("  \"machine\": \"" + Environment.MachineName + "\",");
        Console.WriteLine("  \"process_count\": " + processCount + ",");
        Console.WriteLine("  \"listening_tcp_ports\": [" + string.Join(", ", listeners) + "],");
        Console.WriteLine("  \"flagged_processes_for_review\": [" +
            string.Join(", ", flagged.ConvertAll(f => "\"" + f + "\"")) + "],");
        Console.WriteLine("  \"self_sha256\": \"" + selfHash + "\"");
        Console.WriteLine("}");
    }
}
