using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Security.Principal;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Loopback.Models;
using Loopback.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Loopback.ViewModels;

public enum AppFilter
{
    All,
    Exempted,
    NotExempted,
}

public sealed partial class MainViewModel : ObservableObject
{
    private readonly LoopbackService _service = new();
    private readonly List<AppEntry> _allApps = [];
    private bool _isLoading;

    public MainViewModel()
    {
        IsElevated = IsCurrentProcessElevated();
        Columns.PropertyChanged += Columns_PropertyChanged;
        LoadApps();
    }

    public ObservableCollection<AppEntry> FilteredApps { get; } = [];

    public ColumnLayout Columns { get; } = new();

    public GridLength DisplayNameColumnWidth => Columns.DisplayNameWidth;

    public GridLength AppContainerNameColumnWidth => Columns.AppContainerNameWidth;

    public GridLength WorkingDirectoryColumnWidth => Columns.WorkingDirectoryWidth;

    public bool IsElevated { get; }

    public bool ShowElevationWarning => !IsElevated;

    [ObservableProperty]
    public partial string SearchText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial AppFilter Filter { get; set; } = AppFilter.All;

    [ObservableProperty]
    public partial bool IsDirty { get; set; }

    [ObservableProperty]
    public partial bool HasNoResults { get; set; }

    [ObservableProperty]
    public partial bool IsStatusOpen { get; set; }

    [ObservableProperty]
    public partial string StatusMessage { get; set; } = string.Empty;

    [ObservableProperty]
    public partial InfoBarSeverity StatusSeverity { get; set; } = InfoBarSeverity.Informational;

    [ObservableProperty]
    public partial string SummaryText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string SelectAllButtonText { get; set; } = "Select All";

    [ObservableProperty]
    public partial string SelectAllButtonToolTip { get; set; } = "Exempt every app in the list";

    partial void OnSearchTextChanged(string value) => ApplyFilter();

    partial void OnFilterChanged(AppFilter value) => ApplyFilter();

    [RelayCommand]
    private void Refresh()
    {
        SearchText = string.Empty;
        Filter = AppFilter.All;
        LoadApps();
        IsDirty = false;
        SetStatus("Refreshed app container list.", InfoBarSeverity.Informational);
    }

    [RelayCommand]
    private void ToggleSelectAll()
    {
        if (_allApps.Count == 0)
        {
            SetStatus("No app containers to select.", InfoBarSeverity.Informational);
            return;
        }

        bool selectAll = _allApps.Any(static app => !app.IsExempted);
        bool changed = false;

        _isLoading = true;
        try
        {
            foreach (AppEntry app in _allApps)
            {
                if (app.IsExempted != selectAll)
                {
                    app.IsExempted = selectAll;
                    changed = true;
                }
            }
        }
        finally
        {
            _isLoading = false;
        }

        if (changed)
        {
            IsDirty = true;
        }

        UpdateSummary();
        string action = selectAll ? $"Selected all {_allApps.Count} app containers." : "Cleared all selections.";
        SetStatus(changed ? $"{action} Save to apply changes." : "Nothing to change.", InfoBarSeverity.Informational);
    }

    [RelayCommand]
    private void Save()
    {
        if (!IsDirty)
        {
            SetStatus("Nothing to save.", InfoBarSeverity.Informational);
            return;
        }

        try
        {
            uint error = _service.SaveExemptions(_allApps);
            if (error == LoopbackService.ErrorSuccess)
            {
                IsDirty = false;
                SetStatus("Loopback exemptions saved.", InfoBarSeverity.Success);
            }
            else
            {
                SetStatus($"Save failed (Windows error {error}).", InfoBarSeverity.Error);
            }
        }
        catch (Exception ex)
        {
            SetStatus($"Save failed: {ex.Message}", InfoBarSeverity.Error);
        }
    }

    private void LoadApps()
    {
        _isLoading = true;
        try
        {
            foreach (AppEntry app in _allApps)
            {
                app.PropertyChanged -= OnAppPropertyChanged;
            }

            _allApps.Clear();
            foreach (AppEntry app in _service.LoadApps())
            {
                app.Columns = Columns;
                app.PropertyChanged += OnAppPropertyChanged;
                _allApps.Add(app);
            }

            ApplyFilter();
        }
        catch (Exception ex)
        {
            ApplyFilter();
            SetStatus($"Failed to load app containers: {ex.Message}", InfoBarSeverity.Error);
        }
        finally
        {
            _isLoading = false;
        }
    }

    private void OnAppPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_isLoading || e.PropertyName != nameof(AppEntry.IsExempted))
        {
            return;
        }

        IsDirty = true;
        UpdateSummary();
        if (Filter != AppFilter.All)
        {
            ApplyFilter();
        }
    }

    private void ApplyFilter()
    {
        string query = SearchText.Trim();

        var matches = new List<AppEntry>();
        foreach (AppEntry app in _allApps)
        {
            if (Filter == AppFilter.Exempted && !app.IsExempted)
            {
                continue;
            }

            if (Filter == AppFilter.NotExempted && app.IsExempted)
            {
                continue;
            }

            if (query.Length > 0 && !MatchesQuery(app, query))
            {
                continue;
            }

            matches.Add(app);
        }

        FilteredApps.Clear();
        foreach (AppEntry app in matches)
        {
            FilteredApps.Add(app);
        }

        HasNoResults = FilteredApps.Count == 0;
        UpdateSummary();
    }

    private void UpdateSummary()
    {
        int exemptCount = _allApps.Count(static app => app.IsExempted);
        SummaryText = $"{FilteredApps.Count} of {_allApps.Count} apps shown \u00B7 {exemptCount} exempted";

        bool allSelected = _allApps.Count > 0 && exemptCount == _allApps.Count;
        SelectAllButtonText = allSelected ? "Deselect All" : "Select All";
        SelectAllButtonToolTip = allSelected
            ? "Clear every exemption selection"
            : "Exempt every app in the list";
    }

    public void NotifyCopied(string displayName) =>
        SetStatus($"Copied details for {displayName}.", InfoBarSeverity.Success);

    public void NotifyCopyFailed(string message) =>
        SetStatus($"Copy failed: {message}", InfoBarSeverity.Error);

    private void Columns_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ColumnLayout.DisplayNameWidth))
        {
            OnPropertyChanged(nameof(DisplayNameColumnWidth));
        }
        else if (e.PropertyName == nameof(ColumnLayout.AppContainerNameWidth))
        {
            OnPropertyChanged(nameof(AppContainerNameColumnWidth));
        }
        else if (e.PropertyName == nameof(ColumnLayout.WorkingDirectoryWidth))
        {
            OnPropertyChanged(nameof(WorkingDirectoryColumnWidth));
        }
    }

    private void SetStatus(string message, InfoBarSeverity severity)
    {
        StatusMessage = message;
        StatusSeverity = severity;
        IsStatusOpen = true;
    }

    private static bool MatchesQuery(AppEntry app, string query) =>
        app.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase)
        || app.AppContainerName.Contains(query, StringComparison.OrdinalIgnoreCase)
        || app.WorkingDirectory.Contains(query, StringComparison.OrdinalIgnoreCase);

    private static bool IsCurrentProcessElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}
