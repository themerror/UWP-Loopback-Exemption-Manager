using System.ComponentModel;
using System.Runtime.InteropServices;
using Loopback.Models;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFirewall;
using Windows.Win32.Security;

namespace Loopback.Services;

/// <summary>
/// Reads and writes the Windows AppContainer loopback exemption list using
/// CsWin32-generated bindings from the official Windows SDK metadata.
/// </summary>
public sealed unsafe class LoopbackService
{
    public const uint ErrorSuccess = 0;
    private const uint ErrorInvalidParameter = 87;

    public IReadOnlyList<AppEntry> LoadApps()
    {
        var exemptSids = ReadExemptedSids();
        var apps = new List<AppEntry>();

        uint error = PInvoke.NetworkIsolationEnumAppContainers(
            0,
            out uint count,
            out INET_FIREWALL_APP_CONTAINER* containers);

        if (error != ErrorSuccess)
        {
            throw new Win32Exception((int)error, $"Enumerating AppContainers failed (Windows error {error}).");
        }

        try
        {
            if (containers == null || count == 0)
            {
                return apps;
            }

            for (uint i = 0; i < count; i++)
            {
                INET_FIREWALL_APP_CONTAINER native = containers[i];

                string? sid = TrySidToString(new PSID(native.appContainerSid));
                if (string.IsNullOrEmpty(sid))
                {
                    continue;
                }

                string appContainerName = ReadUnicodeString(native.appContainerName);
                string displayName = ResolveDisplayName(ReadUnicodeString(native.displayName), appContainerName);
                string workingDirectory = ReadUnicodeString(native.workingDirectory);

                apps.Add(new AppEntry(
                    sid,
                    appContainerName,
                    displayName,
                    workingDirectory,
                    exemptSids.Contains(sid)));
            }
        }
        finally
        {
            if (containers != null)
            {
                PInvoke.NetworkIsolationFreeAppContainers(containers);
            }
        }

        apps.Sort(static (left, right) =>
            string.Compare(left.DisplayName, right.DisplayName, StringComparison.OrdinalIgnoreCase));

        return apps;
    }

    public uint SaveExemptions(IEnumerable<AppEntry> apps)
    {
        var enabled = apps.Where(static app => app.IsExempted).ToList();
        var allocatedSids = new List<PSID>(enabled.Count);
        var entries = new SID_AND_ATTRIBUTES[enabled.Count];

        try
        {
            for (int i = 0; i < enabled.Count; i++)
            {
                if (!PInvoke.ConvertStringSidToSid(enabled[i].StringSid, out PSID sid) || sid.IsNull)
                {
                    uint lastError = (uint)Marshal.GetLastWin32Error();
                    return lastError == ErrorSuccess ? ErrorInvalidParameter : lastError;
                }

                allocatedSids.Add(sid);
                entries[i] = new SID_AND_ATTRIBUTES { Sid = sid, Attributes = 0 };
            }

            return PInvoke.NetworkIsolationSetAppContainerConfig(entries);
        }
        finally
        {
            foreach (PSID sid in allocatedSids)
            {
                PInvoke.LocalFree(new HLOCAL((void*)sid));
            }
        }
    }

    private static HashSet<string> ReadExemptedSids()
    {
        var exempt = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        uint error = PInvoke.NetworkIsolationGetAppContainerConfig(
            out uint count,
            out SID_AND_ATTRIBUTES* config);

        if (error != ErrorSuccess)
        {
            throw new Win32Exception((int)error, $"Reading the loopback exemption list failed (Windows error {error}).");
        }

        try
        {
            if (config == null || count == 0)
            {
                return exempt;
            }

            for (uint i = 0; i < count; i++)
            {
                string? sid = TrySidToString(config[i].Sid);
                if (!string.IsNullOrEmpty(sid))
                {
                    exempt.Add(sid);
                }
            }
        }
        finally
        {
            FreeAppContainerConfig(count, config);
        }

        return exempt;
    }

    private static void FreeAppContainerConfig(uint count, SID_AND_ATTRIBUTES* config)
    {
        if (config == null)
        {
            return;
        }

        // Per the NetworkIsolationGetAppContainerConfig documentation, the returned buffer and
        // each SID are allocated from the process heap and must be released with HeapFree.
        HANDLE heap = PInvoke.GetProcessHeap();

        for (uint i = 0; i < count; i++)
        {
            PSID sid = config[i].Sid;
            if (!sid.IsNull)
            {
                PInvoke.HeapFree(heap, default, sid);
            }
        }

        PInvoke.HeapFree(heap, default, config);
    }

    private static string? TrySidToString(PSID sid)
    {
        if (sid.IsNull)
        {
            return null;
        }

        if (!PInvoke.ConvertSidToStringSid(sid, out PWSTR stringSid) || stringSid.Value == null)
        {
            return null;
        }

        try
        {
            return stringSid.ToString();
        }
        finally
        {
            PInvoke.LocalFree(new HLOCAL(stringSid.Value));
        }
    }

    private static string ReadUnicodeString(PWSTR value) =>
        value.Value == null ? string.Empty : value.ToString() ?? string.Empty;

    private static string ResolveDisplayName(string displayName, string fallback)
    {
        if (string.IsNullOrWhiteSpace(displayName))
        {
            return fallback;
        }

        if (!displayName.StartsWith('@'))
        {
            return displayName;
        }

        Span<char> buffer = stackalloc char[512];
        buffer.Clear();

        HRESULT hr = PInvoke.SHLoadIndirectString(displayName, buffer);
        if (hr.Succeeded)
        {
            int length = buffer.IndexOf('\0');
            if (length < 0)
            {
                length = buffer.Length;
            }

            if (length > 0)
            {
                return new string(buffer[..length]);
            }
        }

        return fallback;
    }
}
