using CommunityToolkit.Mvvm.ComponentModel;

namespace Loopback.Models;

/// <summary>
/// Represents a single Windows AppContainer and its current loopback exemption state.
/// </summary>
public sealed partial class AppEntry : ObservableObject
{
    public AppEntry(
        string stringSid,
        string appContainerName,
        string displayName,
        string workingDirectory,
        bool isExempted)
    {
        StringSid = stringSid;
        AppContainerName = appContainerName;
        DisplayName = string.IsNullOrWhiteSpace(displayName) ? appContainerName : displayName;
        WorkingDirectory = workingDirectory;
        IsExempted = isExempted;
    }

    public string StringSid { get; }

    public string AppContainerName { get; }

    public string DisplayName { get; }

    public string WorkingDirectory { get; }

    public ColumnLayout Columns { get; set; } = new();

    public string CopyButtonName => $"Copy details for {DisplayName}";

    [ObservableProperty]
    public partial bool IsExempted { get; set; }

    public string BuildClipboardText() =>
        $"Display Name: {DisplayName}{Environment.NewLine}" +
        $"App Container Name: {AppContainerName}{Environment.NewLine}" +
        $"Working Directory: {WorkingDirectory}{Environment.NewLine}" +
        $"SID: {StringSid}";

    public override string ToString() => DisplayName;
}
