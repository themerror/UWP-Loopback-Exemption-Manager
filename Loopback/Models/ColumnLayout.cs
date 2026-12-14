using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;

namespace Loopback.Models;

/// <summary>
/// Holds the shared column widths for the header and every row so columns stay aligned
/// and can be resized by dragging the header splitters.
/// </summary>
public sealed partial class ColumnLayout : ObservableObject
{
    private const double MinimumColumnWidth = 100;

    private double _displayNameWidth = 300;
    private double _appContainerNameWidth = 320;
    private double _workingDirectoryWidth = 320;
    private double _availableWidth;

    [ObservableProperty]
    public partial GridLength DisplayNameWidth { get; set; } = new(300);

    [ObservableProperty]
    public partial GridLength AppContainerNameWidth { get; set; } = new(320);

    [ObservableProperty]
    public partial GridLength WorkingDirectoryWidth { get; set; } = new(320);

    public void SetAvailableWidth(double availableWidth)
    {
        if (availableWidth <= 0 || Math.Abs(availableWidth - _availableWidth) < 0.01)
        {
            return;
        }

        if (_availableWidth <= 0)
        {
            _displayNameWidth = availableWidth * 0.30;
            _appContainerNameWidth = availableWidth * 0.35;
            _workingDirectoryWidth = availableWidth - _displayNameWidth - _appContainerNameWidth;
        }
        else
        {
            double total = _displayNameWidth + _appContainerNameWidth + _workingDirectoryWidth;
            if (total <= 0)
            {
                _displayNameWidth = availableWidth / 3;
                _appContainerNameWidth = availableWidth / 3;
                _workingDirectoryWidth = availableWidth - _displayNameWidth - _appContainerNameWidth;
            }
            else
            {
                double scale = availableWidth / total;
                _displayNameWidth *= scale;
                _appContainerNameWidth *= scale;
                _workingDirectoryWidth = availableWidth - _displayNameWidth - _appContainerNameWidth;
            }
        }

        _availableWidth = availableWidth;
        UpdateWidths();
    }

    public void ResizeDisplayNameColumn(double delta)
    {
        double max = _displayNameWidth + _appContainerNameWidth - MinimumColumnWidth;
        double next = Math.Clamp(_displayNameWidth + delta, MinimumColumnWidth, Math.Max(MinimumColumnWidth, max));
        double applied = next - _displayNameWidth;
        if (Math.Abs(applied) < 0.01)
        {
            return;
        }

        _displayNameWidth = next;
        _appContainerNameWidth -= applied;
        UpdateWidths();
    }

    public void ResizeAppContainerNameColumn(double delta)
    {
        double max = _appContainerNameWidth + _workingDirectoryWidth - MinimumColumnWidth;
        double next = Math.Clamp(_appContainerNameWidth + delta, MinimumColumnWidth, Math.Max(MinimumColumnWidth, max));
        double applied = next - _appContainerNameWidth;
        if (Math.Abs(applied) < 0.01)
        {
            return;
        }

        _appContainerNameWidth = next;
        _workingDirectoryWidth -= applied;
        UpdateWidths();
    }

    private void UpdateWidths()
    {
        DisplayNameWidth = new GridLength(Math.Round(Math.Max(0, _displayNameWidth), 2));
        AppContainerNameWidth = new GridLength(Math.Round(Math.Max(0, _appContainerNameWidth), 2));
        WorkingDirectoryWidth = new GridLength(Math.Round(Math.Max(0, _workingDirectoryWidth), 2));
    }
}
